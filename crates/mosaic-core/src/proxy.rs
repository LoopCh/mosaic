//! Persist the original proxy before writing anything. Restore only values still
//! owned by Mosaic; a user or another network manager may have changed them.
use crate::store;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Serialize, Deserialize)]
enum Backend {
    #[cfg(target_os = "linux")]
    Gnome,
    #[cfg(target_os = "linux")]
    Kde5,
    #[cfg(target_os = "linux")]
    Kde6,
    #[cfg(windows)]
    Windows,
}

type Values = Vec<Option<String>>;

#[derive(Serialize, Deserialize)]
struct Backup {
    backend: Backend,
    original: Values,
    applied: Values,
}

fn path() -> std::path::PathBuf {
    store::data_dir().join("proxy-backup.json")
}

pub fn pending() -> bool {
    path().exists()
}

fn restored(current: &Values, saved: &Backup) -> Result<Values, String> {
    if current.len() != saved.original.len() || current.len() != saved.applied.len() {
        return Err("Invalid system proxy backup".into());
    }
    Ok(current
        .iter()
        .enumerate()
        .map(|(i, value)| {
            if *value == saved.applied[i] {
                saved.original[i].clone()
            } else {
                value.clone()
            }
        })
        .collect())
}

pub fn enable(port: u16) -> Result<bool, String> {
    if pending() {
        restore()?;
    }
    let mut backups = Vec::new();
    for backend in available() {
        let original = backend.read()?;
        backups.push(Backup {
            backend,
            original,
            applied: backend.desired(port),
        });
    }
    if backups.is_empty() {
        return Ok(false);
    }
    let bytes = serde_json::to_vec(&backups).map_err(|e| e.to_string())?;
    store::write_private(&path(), &bytes).map_err(|e| e.to_string())?;
    for b in &backups {
        if let Err(e) = b.backend.write(&b.original, &b.applied) {
            restore().map_err(|r| format!("{e}; rollback: {r}"))?;
            return Err(e);
        }
    }
    Ok(true)
}

pub fn restore() -> Result<(), String> {
    let file = path();
    let data = std::fs::read(&file).map_err(|e| e.to_string())?;
    let backups: Vec<Backup> = serde_json::from_slice(&data).map_err(|e| e.to_string())?;
    let mut errors = Vec::new();
    for b in backups {
        let result = b.backend.read().and_then(|current| {
            let values = restored(&current, &b)?;
            b.backend.write(&current, &values)
        });
        if let Err(e) = result {
            errors.push(e);
        }
    }
    if !errors.is_empty() {
        return Err(errors.join("; "));
    }
    std::fs::remove_file(file).map_err(|e| e.to_string())
}

#[cfg(target_os = "linux")]
fn available() -> Vec<Backend> {
    use crate::linux::which;
    let mut result = Vec::new();
    if which("gsettings").is_some() && Backend::Gnome.read().is_ok() {
        result.push(Backend::Gnome);
    }
    if which("kwriteconfig6").is_some() && which("kreadconfig6").is_some() {
        result.push(Backend::Kde6);
    } else if which("kwriteconfig5").is_some() && which("kreadconfig5").is_some() {
        result.push(Backend::Kde5);
    }
    result
}

#[cfg(target_os = "linux")]
impl Backend {
    // Enable last, after all addresses have been installed.
    fn fields(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::Gnome => &[
                (".http", "host"),
                (".http", "port"),
                (".https", "host"),
                (".https", "port"),
                (".socks", "host"),
                (".socks", "port"),
                ("", "ignore-hosts"),
                ("", "mode"),
            ],
            _ => &[
                ("", "httpProxy"),
                ("", "httpsProxy"),
                ("", "socksProxy"),
                ("", "NoProxyFor"),
                ("", "ProxyType"),
            ],
        }
    }

    fn desired(self, port: u16) -> Values {
        let url = format!("http://127.0.0.1 {port}");
        self.fields()
            .iter()
            .map(|&(_, key)| {
                Some(match key {
                    "host" => "'127.0.0.1'".into(),
                    "port" => port.to_string(),
                    "ignore-hosts" => crate::linux::IGNORE.into(),
                    "mode" => "'manual'".into(),
                    "ProxyType" => "1".into(),
                    "NoProxyFor" => "localhost,127.0.0.1,::1,.local".into(),
                    "socksProxy" => format!("socks://127.0.0.1 {port}"),
                    _ => url.clone(),
                })
            })
            .collect()
    }

    fn command(self, suffix: &str, key: &str, write: bool) -> std::process::Command {
        use std::process::Command;
        if matches!(self, Self::Gnome) {
            let mut c = Command::new("gsettings");
            c.args([
                if write { "set" } else { "get" },
                &format!("org.gnome.system.proxy{suffix}"),
                key,
            ]);
            c
        } else {
            let v = if matches!(self, Self::Kde6) { 6 } else { 5 };
            let op = if write { "write" } else { "read" };
            let mut c = Command::new(format!("k{op}config{v}"));
            c.args([
                "--file",
                "kioslaverc",
                "--group",
                "Proxy Settings",
                "--key",
                key,
            ]);
            if !write {
                c.args(["--default", "__MOSAIC_UNSET__"]);
            }
            c
        }
    }

    fn read(self) -> Result<Values, String> {
        self.fields()
            .iter()
            .map(|&(suffix, key)| {
                let out = self
                    .command(suffix, key, false)
                    .output()
                    .map_err(|e| e.to_string())?;
                if !out.status.success() {
                    return Err(format!("Cannot read proxy setting {key}"));
                }
                let value = String::from_utf8(out.stdout).map_err(|e| e.to_string())?;
                let value = value.trim_end_matches('\n');
                Ok((value != "__MOSAIC_UNSET__").then(|| value.to_owned()))
            })
            .collect()
    }

    fn write(self, current: &Values, values: &Values) -> Result<(), String> {
        for (i, &(suffix, key)) in self.fields().iter().enumerate() {
            if current[i] == values[i] {
                continue;
            }
            let mut cmd = self.command(suffix, key, true);
            match values[i].as_deref() {
                Some(value) => {
                    cmd.arg(value);
                }
                None if !matches!(self, Self::Gnome) => {
                    cmd.arg("--delete");
                }
                None => return Err(format!("Missing proxy setting {key}")),
            }
            let out = cmd.output().map_err(|e| e.to_string())?;
            if !out.status.success() {
                return Err(format!("Cannot write proxy setting {key}"));
            }
        }
        if !matches!(self, Self::Gnome) {
            crate::linux::kde_notify();
        }
        if self.read()? != *values {
            return Err("Desktop did not apply proxy settings".into());
        }
        Ok(())
    }
}

#[cfg(windows)]
fn available() -> Vec<Backend> {
    vec![Backend::Windows]
}

#[cfg(windows)]
impl Backend {
    fn desired(self, port: u16) -> Values {
        vec![
            Some(format!("127.0.0.1:{port}")),
            Some(crate::sys::win::BYPASS.into()),
            Some("1".into()),
        ]
    }

    fn registry(self, changes: Option<(&Values, &Values)>) -> Result<Values, String> {
        use std::os::windows::process::CommandExt;
        // Keep values out of the command/script. Only fixed HKCU names are touched.
        let script = r#"
          $ErrorActionPreference='Stop'
          [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
          $k=[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Software\Microsoft\Windows\CurrentVersion\Internet Settings',$true)
          $names=@('ProxyServer','ProxyOverride','ProxyEnable')
          $values=@($null,$null,$null)
          $changes=ConvertFrom-Json -InputObject $env:MOSAIC_PROXY_CHANGES
          for($i=0;$i -lt 3;$i++) {
            $n=$names[$i]
            $kind=if($i -eq 2){'DWord'}else{'String'}
            $v=$k.GetValue($n,$null,'DoNotExpandEnvironmentNames')
            if($null -ne $v) {
              if($k.GetValueKind($n).ToString() -ne $kind){throw 'Unexpected registry type'}
              $v=[string]$v
            }
            if($null -ne $changes -and $v -ceq $changes[0][$i] -and $v -cne $changes[1][$i]) {
              $v=$changes[1][$i]
              if($null -eq $v){$k.DeleteValue($n,$false)}else{$k.SetValue($n,$v,$kind)}
            }
            $values[$i]=$v
          }
          $k.Close()
          ConvertTo-Json -Compress -InputObject $values
        "#;
        let out = crate::sys::powershell()
            .creation_flags(0x0800_0000)
            .env(
                "MOSAIC_PROXY_CHANGES",
                serde_json::to_string(&changes).map_err(|e| e.to_string())?,
            )
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err("Windows proxy registry operation failed".into());
        }
        let values: Values = serde_json::from_slice(&out.stdout).map_err(|e| e.to_string())?;
        if values.len() != 3 {
            return Err("Invalid proxy settings".into());
        }
        Ok(values)
    }

    fn read(self) -> Result<Values, String> {
        self.registry(None)
    }

    fn write(self, current: &Values, values: &Values) -> Result<(), String> {
        if current == values {
            return Ok(());
        }
        let actual = self.registry(Some((current, values)))?;
        crate::sys::win::refresh();
        if actual != *values {
            return Err("Windows proxy changed during update".into());
        }
        Ok(())
    }
}

#[test]
fn restore_preserves_external_changes_and_missing_keys() {
    let saved = Backup {
        #[cfg(windows)]
        backend: Backend::Windows,
        #[cfg(target_os = "linux")]
        backend: Backend::Kde6,
        original: vec![Some("old".into()), None, Some("0".into())],
        applied: vec![
            Some("local".into()),
            Some("override".into()),
            Some("1".into()),
        ],
    };
    let mut current = saved.applied.clone();
    current[0] = Some("external".into());
    let result = restored(&current, &saved).unwrap();
    assert_eq!(
        result,
        vec![Some("external".into()), None, Some("0".into())]
    );
    assert_eq!(restored(&result, &saved).unwrap(), result);
}
