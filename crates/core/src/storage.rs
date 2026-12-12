//! Persistent application directories, config file load/save, and OS auto-start helpers.

use crate::config::Config;
use directories::ProjectDirs;
use std::io;
use std::path::PathBuf;

/// Returns the standard OS-specific configuration/data directory for ByeDPI:
/// - Windows: `%APPDATA%\byedpi\config`
/// - Linux: `~/.config/byedpi`
/// - macOS: `~/Library/Application Support/com.byedpi.app`
pub fn app_data_dir() -> PathBuf {
    if let Some(dirs) = ProjectDirs::from("com", "byedpi", "byedpi") {
        dirs.config_dir().to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(".byedpi")
    }
}

pub fn default_config_path() -> PathBuf {
    app_data_dir().join("config.toml")
}

pub fn default_cache_path() -> PathBuf {
    app_data_dir().join("learned_domains.json")
}

pub fn sysproxy_backup_path() -> PathBuf {
    app_data_dir().join("sysproxy_backup.json")
}

/// Loads saved TOML config from the default path, falling back to `Config::default()`.
pub fn load_saved_config() -> Config {
    let path = default_config_path();
    if let Ok(text) = std::fs::read_to_string(&path) {
        if let Ok(cfg) = toml::from_str::<Config>(&text) {
            return cfg;
        }
    }
    Config::default()
}

/// Atomically persists `Config` to the default OS config path.
pub fn save_config(config: &Config) -> io::Result<PathBuf> {
    let dir = app_data_dir();
    std::fs::create_dir_all(&dir)?;
    let path = default_config_path();
    let tmp = dir.join("config.toml.tmp");
    let toml_text = toml::to_string_pretty(config)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    std::fs::write(&tmp, toml_text)?;
    let _ = std::fs::remove_file(&path);
    std::fs::rename(&tmp, &path)?;
    Ok(path)
}

/// Checks whether ByeDPI auto-start on login is currently enabled on this OS.
pub fn is_autostart_enabled() -> bool {
    #[cfg(windows)]
    {
        use winreg::enums::*;
        use winreg::RegKey;
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        if let Ok(key) = hkcu.open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Run") {
            return key.get_value::<String, _>("ByeDpiRust").is_ok();
        }
        false
    }
    #[cfg(target_os = "linux")]
    {
        linux_autostart_file().exists()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        false
    }
}

/// Enables or disables starting the given executable automatically at user login.
pub fn set_autostart(enabled: bool, exe_path: &std::path::Path, args: &str) -> io::Result<()> {
    #[cfg(windows)]
    {
        use winreg::enums::*;
        use winreg::RegKey;
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let key = hkcu.open_subkey_with_flags(
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            KEY_WRITE,
        )?;
        if enabled {
            let cmd = if args.trim().is_empty() {
                format!("\"{}\"", exe_path.display())
            } else {
                format!("\"{}\" {}", exe_path.display(), args.trim())
            };
            key.set_value("ByeDpiRust", &cmd)?;
        } else {
            let _ = key.delete_value("ByeDpiRust");
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        let desktop_path = linux_autostart_file();
        if enabled {
            if let Some(parent) = desktop_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let exec = if args.trim().is_empty() {
                format!("\"{}\"", exe_path.display())
            } else {
                format!("\"{}\" {}", exe_path.display(), args.trim())
            };
            let content = format!(
                "[Desktop Entry]\nType=Application\nName=ByeDPI Rust\nExec={exec}\nX-GNOME-Autostart-enabled=true\n"
            );
            std::fs::write(desktop_path, content)?;
        } else {
            let _ = std::fs::remove_file(desktop_path);
        }
        Ok(())
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (enabled, exe_path, args);
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn linux_autostart_file() -> PathBuf {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("autostart").join("byedpi.desktop")
}
