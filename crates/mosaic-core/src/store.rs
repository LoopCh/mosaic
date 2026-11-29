//! Persistence: one JSON file in the user's profile.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::model::State;

pub fn data_dir() -> PathBuf {
    if let Ok(d) = std::env::var("MOSAIC_HOME") {
        return PathBuf::from(d);
    }
    #[cfg(windows)]
    {
        if let Ok(a) = std::env::var("APPDATA") {
            return PathBuf::from(a).join("Mosaic");
        }
    }
    if let Ok(x) = std::env::var("XDG_CONFIG_HOME") {
        return PathBuf::from(x).join("mosaic");
    }
    if let Ok(h) = std::env::var("HOME") {
        return PathBuf::from(h).join(".config").join("mosaic");
    }
    PathBuf::from(".mosaic")
}

pub fn load_state(dir: &Path) -> State {
    let path = dir.join("state.json");
    match std::fs::read(&path) {
        Ok(bytes) => match serde_json::from_slice::<State>(&bytes) {
            Ok(s) => s,
            Err(_) => {
                // Keep the broken file for inspection, start clean.
                let _ = std::fs::rename(&path, dir.join("state.broken.json"));
                State::default()
            }
        },
        Err(_) => State::default(),
    }
}

pub fn save_state(dir: &Path, st: &State) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(st).map_err(|e| e.to_string())?;
    write_private(&dir.join("state.json"), &bytes).map_err(|e| e.to_string())
}

pub(crate) fn protect_data(dir: &Path) -> io::Result<()> {
    private_dir(dir)?;
    #[cfg(unix)]
    {
        restrict_file(&dir.join("state.json"))?;
        restrict_file(&dir.join("state.broken.json"))?;
        restrict_file(&dir.join("state.json.tmp"))?;
        let run = dir.join("run");
        if run.symlink_metadata().is_ok() {
            private_dir(&run)?;
            for entry in std::fs::read_dir(run)? {
                let path = entry?.path();
                if path.extension().is_some_and(|ext| ext == "json") {
                    restrict_file(&path)?;
                }
            }
        }
    }
    Ok(())
}

fn private_dir(dir: &Path) -> io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

        builder.mode(0o700);
        builder.create(dir)?;
        let meta = dir.symlink_metadata()?;
        if !meta.is_dir() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "Mosaic data directory must be a directory"));
        }
        if meta.permissions().mode() & 0o777 != 0o700 {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    }
    #[cfg(not(unix))]
    builder.create(dir)
}

#[cfg(unix)]
fn restrict_file(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    match std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path) {
        Ok(file) if file.metadata()?.is_file() => file.set_permissions(std::fs::Permissions::from_mode(0o600)),
        Ok(_) => Err(io::Error::new(io::ErrorKind::InvalidInput, "Mosaic state must be a regular file")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);

    let dir = path.parent().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing parent directory"))?;
    private_dir(dir)?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let (tmp, mut file) = loop {
        let tmp = dir.join(format!(".mosaic-{}-{}.tmp", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        match options.open(&tmp) {
            Ok(file) => break (tmp, file),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    };
    let result = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    let result = result.and_then(|()| std::fs::rename(&tmp, path));
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn secrets_are_private_on_creation_and_upgrade() {
        let dir = std::env::temp_dir().join(format!("mosaic-test-private-{}", std::process::id()));
        let state = dir.join("state.json");
        let run = dir.join("run").join("test.json");
        save_state(&dir, &State::default()).unwrap();
        write_private(&run, b"engine-config").unwrap();

        for path in [&state, &run] {
            assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        for path in [dir.as_path(), run.parent().unwrap()] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        protect_data(&dir).unwrap();
        for path in [&state, &run] {
            assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        }
        for path in [dir.as_path(), run.parent().unwrap()] {
            assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o700);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
