//! OS integration: system proxy and elevation check.

/// Returns Ok(true) if the system proxy was set, Ok(false) if this OS is not
/// supported yet (the hub still listens and can be configured manually).
pub fn set_system_proxy(port: u16) -> Result<bool, String> {
    #[cfg(windows)]
    {
        win::set(port).map(|_| true)
    }
    #[cfg(target_os = "linux")]
    {
        crate::linux::set_system_proxy(port)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = port;
        Ok(false)
    }
}

pub fn unset_system_proxy() -> Result<(), String> {
    #[cfg(windows)]
    {
        win::unset()
    }
    #[cfg(target_os = "linux")]
    {
        crate::linux::unset_system_proxy()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Ok(())
    }
}

/// Start Mosaic with Windows. When running elevated, a scheduled task with
/// highest privileges is used (so TUN works at logon); otherwise the
/// per-user Run key. `enable = false` removes both.
pub fn set_autostart(enable: bool, exe: &std::path::Path, elevated: bool) -> Result<(), String> {
    #[cfg(windows)]
    {
        win::set_autostart(enable, exe, elevated)
    }
    #[cfg(target_os = "linux")]
    {
        let _ = elevated;
        crate::linux::set_autostart(enable, exe)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (exe, elevated);
        if enable {
            Err("autostart is not available on this OS yet".into())
        } else {
            Ok(())
        }
    }
}

/// True if the OS user interface language is Russian (for the tray menu).
pub fn ui_lang_is_ru() -> bool {
    #[cfg(windows)]
    {
        win::ui_lang_is_ru()
    }
    #[cfg(not(windows))]
    {
        std::env::var("LANG").map(|l| l.starts_with("ru")).unwrap_or(false)
    }
}

pub fn is_admin() -> bool {
    #[cfg(windows)]
    {
        win::is_admin()
    }
    #[cfg(unix)]
    {
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(any(windows, unix)))]
    {
        false
    }
}

#[cfg(windows)]
pub(crate) fn trusted_install_dir() -> Result<std::path::PathBuf, String> {
    win::trusted_install_dir()
}

#[cfg(windows)]
pub(crate) fn protected_run_dir() -> Result<std::path::PathBuf, String> {
    win::protected_run_dir()
}

#[cfg(windows)]
pub(crate) fn system_command(name: &str) -> std::path::PathBuf {
    win::system_command(name)
}

#[cfg(windows)]
pub(crate) fn powershell() -> std::process::Command {
    let path = system_command("powershell");
    let mut command = std::process::Command::new(&path);
    if let Some(dir) = path.parent() {
        command.current_dir(dir).env("PSModulePath", dir.join("Modules"));
    }
    command
}

#[cfg(windows)]
mod win {
    use std::ffi::c_void;
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    use std::os::windows::ffi::OsStringExt;
    use std::path::{Path, PathBuf};

    #[repr(C)]
    struct Guid(u32, u16, u16, [u8; 8]);

    #[link(name = "shell32")]
    extern "system" {
        fn SHGetKnownFolderPath(id: *const Guid, flags: u32, token: *mut c_void, out: *mut *mut u16) -> i32;
    }

    #[link(name = "ole32")]
    extern "system" {
        fn CoTaskMemFree(p: *mut c_void);
    }

    #[repr(C)]
    struct SecurityAttributes {
        len: u32,
        descriptor: *mut c_void,
        inherit: i32,
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl: *const u16, revision: u32, descriptor: *mut *mut c_void, size: *mut u32) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateDirectoryW(path: *const u16, attributes: *const SecurityAttributes) -> i32;
        fn LocalFree(value: *mut c_void) -> *mut c_void;
        fn GetSystemDirectoryW(out: *mut u16, len: u32) -> u32;
    }

    pub(super) fn trusted_install_dir() -> Result<PathBuf, String> {
        const PROGRAM_FILES: Guid = Guid(0x905e63b6, 0xc1bf, 0x494e, [0xb2, 0x9c, 0x65, 0xb7, 0x32, 0xd3, 0xd2, 0x1a]);
        let mut raw = std::ptr::null_mut();
        if unsafe { SHGetKnownFolderPath(&PROGRAM_FILES, 0, std::ptr::null_mut(), &mut raw) } < 0 || raw.is_null() {
            return Err("Could not locate Program Files".into());
        }
        let path = unsafe {
            let len = (0..).take_while(|i| *raw.add(*i) != 0).count();
            let path = std::ffi::OsString::from_wide(std::slice::from_raw_parts(raw, len));
            CoTaskMemFree(raw.cast());
            path
        };
        let expected = PathBuf::from(path).join("Mosaic");
        let root = expected.parent().ok_or("Program Files has no parent")?.canonicalize().map_err(|e| e.to_string())?;
        let expected = expected.canonicalize().map_err(|_| "Install Mosaic in Program Files to run it as administrator")?;
        let exe = std::env::current_exe().and_then(|p| p.canonicalize()).map_err(|e| e.to_string())?;
        if expected.parent() != Some(root.as_path()) || expected.file_name() != Some(std::ffi::OsStr::new("Mosaic"))
            || exe.parent() != Some(expected.as_path()) {
            return Err("Install Mosaic in Program Files to run it as administrator".into());
        }
        Ok(expected)
    }

    pub(super) fn protected_run_dir() -> Result<PathBuf, String> {
        use std::os::windows::ffi::OsStrExt;

        let path = trusted_install_dir()?.join("private-run");
        // Inherit this ACL onto engine configs. Standard users cannot read or replace them.
        let sddl: Vec<u16> = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)".encode_utf16().chain([0]).collect();
        let mut descriptor = std::ptr::null_mut();
        if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), 1, &mut descriptor, std::ptr::null_mut()) } == 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let attributes = SecurityAttributes { len: std::mem::size_of::<SecurityAttributes>() as u32, descriptor, inherit: 0 };
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        let created = unsafe { CreateDirectoryW(wide.as_ptr(), &attributes) };
        let error = std::io::Error::last_os_error();
        unsafe { LocalFree(descriptor) };
        if created == 0 && error.kind() != std::io::ErrorKind::AlreadyExists {
            return Err(format!("Cannot create the private Mosaic runtime directory: {error}"));
        }
        if path.canonicalize().map_err(|e| e.to_string())? != path || !path.is_dir() {
            return Err("Invalid private Mosaic runtime directory".into());
        }
        Ok(path)
    }

    pub(super) fn system_command(name: &str) -> PathBuf {
        let mut buf = vec![0u16; 32768];
        let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
        if len == 0 || len >= buf.len() {
            return PathBuf::new();
        }
        let dir = PathBuf::from(std::ffi::OsString::from_wide(&buf[..len]));
        if name == "powershell" {
            dir.join(Path::new(r"WindowsPowerShell1.0\powershell.exe"))
        } else {
            dir.join(format!("{name}.exe"))
        }
    }

    const KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    const BYPASS: &str = "localhost;127.*;10.*;192.168.*;172.16.*;172.17.*;172.18.*;172.19.*;172.2*;172.30.*;172.31.*;<local>";
    const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;
    const INTERNET_OPTION_REFRESH: u32 = 37;

    #[link(name = "wininet")]
    extern "system" {
        fn InternetSetOptionW(h: *mut c_void, option: u32, buffer: *mut c_void, len: u32) -> i32;
    }

    #[link(name = "shell32")]
    extern "system" {
        fn IsUserAnAdmin() -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetUserDefaultUILanguage() -> u16;
    }

    const RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
    const TASK: &str = "Mosaic";

    fn run_quiet(cmd: &str, args: &[&str]) -> Result<(), String> {
        let out = Command::new(system_command(cmd))
            .args(args)
            .creation_flags(0x0800_0000)
            .output()
            .map_err(|e| format!("{cmd}: {e}"))?;
        if out.status.success() {
            Ok(())
        } else {
            let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
            Err(format!("{cmd}: {}", text.trim()))
        }
    }

    pub fn set_autostart(enable: bool, exe: &std::path::Path, elevated: bool) -> Result<(), String> {
        if enable && elevated {
            trusted_install_dir()?;
        }
        let _ = run_quiet("reg", &["delete", RUN_KEY, "/v", TASK, "/f"]);
        let removed_task = run_quiet("schtasks", &["/Delete", "/TN", TASK, "/F"]);
        if !enable {
            if let Err(e) = removed_task {
                // Only a problem if the task exists and we lack the rights to delete it.
                if run_quiet("schtasks", &["/Query", "/TN", TASK]).is_ok() {
                    return Err(format!("run Mosaic as administrator to remove the elevated autostart task ({e})"));
                }
            }
            return Ok(());
        }
        let command = format!("\"{}\" --minimized", exe.display());
        if elevated {
            let user = format!(
                "{}\\{}",
                std::env::var("USERDOMAIN").unwrap_or_default(),
                std::env::var("USERNAME").unwrap_or_default()
            );
            run_quiet(
                "schtasks",
                &["/Create", "/F", "/TN", TASK, "/SC", "ONLOGON", "/RL", "HIGHEST", "/IT", "/RU", &user, "/DELAY", "0000:10", "/TR", &command],
            )
        } else {
            run_quiet("reg", &["add", RUN_KEY, "/v", TASK, "/t", "REG_SZ", "/d", &command, "/f"])
        }
    }

    pub fn ui_lang_is_ru() -> bool {
        (unsafe { GetUserDefaultUILanguage() } & 0x3ff) == 0x19
    }

    fn reg(args: &[&str]) -> Result<(), String> {
        let out = Command::new(system_command("reg"))
            .args(args)
            .creation_flags(0x0800_0000)
            .output()
            .map_err(|e| format!("reg.exe: {e}"))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(format!("reg.exe: {}", String::from_utf8_lossy(&out.stderr).trim()))
        }
    }

    fn refresh() {
        unsafe {
            InternetSetOptionW(std::ptr::null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, std::ptr::null_mut(), 0);
            InternetSetOptionW(std::ptr::null_mut(), INTERNET_OPTION_REFRESH, std::ptr::null_mut(), 0);
        }
    }

    pub fn set(port: u16) -> Result<(), String> {
        let server = format!("127.0.0.1:{port}");
        reg(&["add", KEY, "/v", "ProxyServer", "/t", "REG_SZ", "/d", &server, "/f"])?;
        reg(&["add", KEY, "/v", "ProxyOverride", "/t", "REG_SZ", "/d", BYPASS, "/f"])?;
        reg(&["add", KEY, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "1", "/f"])?;
        refresh();
        Ok(())
    }

    pub fn unset() -> Result<(), String> {
        reg(&["add", KEY, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "0", "/f"])?;
        refresh();
        Ok(())
    }

    pub fn is_admin() -> bool {
        unsafe { IsUserAnAdmin() != 0 }
    }
}
