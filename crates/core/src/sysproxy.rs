//! Crash-safe, cross-platform OS system proxy integration (Windows WinINET + Linux GNOME).
//!
//! Safety guarantees:
//! 1. Before enabling, persists the user's original proxy settings to `sysproxy_backup.json`.
//! 2. If a prior run crashed (power loss / Task Manager kill / clicking terminal `X`),
//!    calling `recover_stale_proxy()` or `enable()` detects the leftover backup and restores
//!    the true original settings rather than overwriting the backup with `127.0.0.1:1080`.
//! 3. Registers a Windows `SetConsoleCtrlHandler` (`CTRL_CLOSE_EVENT`, `CTRL_SHUTDOWN_EVENT`,
//!    `CTRL_LOGOFF_EVENT`) and panic hook so closing the console with `X` ALWAYS restores
//!    the system proxy cleanly.

use crate::storage::sysproxy_backup_path;
use serde::{Deserialize, Serialize};
use std::io;
use std::net::SocketAddr;
use std::sync::{Mutex, OnceLock};
use tracing::info;
#[cfg(not(windows))]
use tracing::warn;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProxyBackup {
    proxy_addr: String,
    #[cfg(windows)]
    prev_enable: u32,
    #[cfg(windows)]
    prev_server: Option<String>,
    #[cfg(windows)]
    prev_override: Option<String>,
    #[cfg(target_os = "linux")]
    prev_mode: Option<String>,
}

static ACTIVE_BACKUP: OnceLock<Mutex<Option<ProxyBackup>>> = OnceLock::new();

fn global_backup() -> &'static Mutex<Option<ProxyBackup>> {
    ACTIVE_BACKUP.get_or_init(|| Mutex::new(None))
}

/// Restores any leftover proxy settings from a previous unclean crash/termination.
/// Safe to call unconditionally at startup or via `--restore-proxy`.
pub fn recover_stale_proxy() -> bool {
    let path = sysproxy_backup_path();
    let Ok(text) = std::fs::read_to_string(&path) else {
        return false;
    };
    let Ok(backup) = serde_json::from_str::<ProxyBackup>(&text) else {
        let _ = std::fs::remove_file(&path);
        return false;
    };
    apply_restore(&backup);
    let _ = std::fs::remove_file(&path);
    info!("Önceki oturumdan kalan sistem proxy ayarı güvenle geri yüklendi");
    true
}

/// Immediately restores the active system proxy if currently managed by this process.
pub fn restore_global_now() {
    if let Ok(mut guard) = global_backup().lock() {
        if let Some(backup) = guard.take() {
            apply_restore(&backup);
            let _ = std::fs::remove_file(sysproxy_backup_path());
        }
    }
}

/// Installs OS close/shutdown hooks + panic hook so the system proxy is never left stuck
/// even if the user closes the console window with `X` or the process panics.
pub fn install_crash_safety_hooks() {
    static INSTALLED: OnceLock<()> = OnceLock::new();
    INSTALLED.get_or_init(|| {
        let prev_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            restore_global_now();
            prev_hook(info);
        }));

        #[cfg(windows)]
        unsafe {
            use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
            SetConsoleCtrlHandler(Some(windows_console_handler), 1);
        }
    });
}

#[cfg(windows)]
unsafe extern "system" fn windows_console_handler(ctrl_type: u32) -> i32 {
    use windows_sys::Win32::System::Console::{
        CTRL_BREAK_EVENT, CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT,
    };
    // On window X close, logoff, or shutdown, synchronously restore Windows proxy before OS kills us!
    if matches!(
        ctrl_type,
        CTRL_CLOSE_EVENT | CTRL_LOGOFF_EVENT | CTRL_SHUTDOWN_EVENT | CTRL_BREAK_EVENT
    ) {
        restore_global_now();
    }
    // Return 0 (FALSE) so default / tokio ctrl_c handler can continue normal shutdown
    0
}

/// RAII guard that enables OS system proxy and guarantees restoration on drop.
pub struct SystemProxyGuard {
    active: bool,
}

impl SystemProxyGuard {
    pub fn enable(addr: SocketAddr) -> io::Result<Self> {
        install_crash_safety_hooks();

        // If a previous run crashed, recover its backup first so we capture true original settings
        let existing_backup = read_backup_file();
        let backup = match existing_backup {
            Some(b) => b,
            None => capture_current_settings(addr)?,
        };

        write_backup_file(&backup);
        apply_enable(addr)?;

        if let Ok(mut guard) = global_backup().lock() {
            *guard = Some(backup);
        }

        Ok(Self { active: true })
    }

    pub fn restore(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        restore_global_now();
    }
}

impl Drop for SystemProxyGuard {
    fn drop(&mut self) {
        self.restore();
    }
}

fn read_backup_file() -> Option<ProxyBackup> {
    let text = std::fs::read_to_string(sysproxy_backup_path()).ok()?;
    serde_json::from_str(&text).ok()
}

fn write_backup_file(backup: &ProxyBackup) {
    let path = sysproxy_backup_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string_pretty(backup) {
        let _ = std::fs::write(path, json);
    }
}

#[cfg(windows)]
fn capture_current_settings(addr: SocketAddr) -> io::Result<ProxyBackup> {
    use winreg::enums::*;
    use winreg::RegKey;

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let key = hkcu.open_subkey_with_flags(
        r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        KEY_READ,
    )?;

    let prev_enable: u32 = key.get_value("ProxyEnable").unwrap_or(0);
    let prev_server: Option<String> = key.get_value("ProxyServer").ok();
    let prev_override: Option<String> = key.get_value("ProxyOverride").ok();

    let proxy_str = format!("{}:{}", addr.ip(), addr.port());
    // Defensive check: if Windows was already pointing at our own loopback proxy from an untracked crash,
    // treat original state as disabled so we never restore back to a dead loopback proxy!
    let (clean_enable, clean_server) = if prev_server.as_deref() == Some(proxy_str.as_str()) {
        (0u32, None)
    } else {
        (prev_enable, prev_server)
    };

    Ok(ProxyBackup {
        proxy_addr: proxy_str,
        prev_enable: clean_enable,
        prev_server: clean_server,
        prev_override,
    })
}

#[cfg(windows)]
fn apply_enable(addr: SocketAddr) -> io::Result<()> {
    use winreg::enums::*;
    use winreg::RegKey;

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let key = hkcu.open_subkey_with_flags(
        r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        KEY_WRITE,
    )?;

    let proxy_server = format!("{}:{}", addr.ip(), addr.port());
    let bypass = "<local>;localhost;127.*;10.*;192.168.*;172.16.*;*.local";

    key.set_value("ProxyEnable", &1u32)?;
    key.set_value("ProxyServer", &proxy_server)?;
    key.set_value("ProxyOverride", &bypass)?;

    notify_windows_inet_refresh();
    info!(proxy = %proxy_server, "Windows sistem proxy'si aktif edildi (çökme/kapatma korumalı)");
    Ok(())
}

#[cfg(windows)]
fn apply_restore(backup: &ProxyBackup) {
    use winreg::enums::*;
    use winreg::RegKey;

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    if let Ok(key) = hkcu.open_subkey_with_flags(
        r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        KEY_WRITE,
    ) {
        let _ = key.set_value("ProxyEnable", &backup.prev_enable);
        match &backup.prev_server {
            Some(s) => {
                let _ = key.set_value("ProxyServer", s);
            }
            None => {
                let _ = key.delete_value("ProxyServer");
            }
        }
        match &backup.prev_override {
            Some(o) => {
                let _ = key.set_value("ProxyOverride", o);
            }
            None => {
                let _ = key.delete_value("ProxyOverride");
            }
        }
        notify_windows_inet_refresh();
        info!("Windows sistem proxy ayarları eski haline geri yüklendi");
    }
}

#[cfg(windows)]
fn notify_windows_inet_refresh() {
    use windows_sys::Win32::Networking::WinInet::{
        InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
    };
    unsafe {
        InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_SETTINGS_CHANGED,
            std::ptr::null_mut(),
            0,
        );
        InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_REFRESH,
            std::ptr::null_mut(),
            0,
        );
    }
}

#[cfg(target_os = "linux")]
fn capture_current_settings(addr: SocketAddr) -> io::Result<ProxyBackup> {
    use std::process::Command;
    let prev_mode = Command::new("gsettings")
        .args(["get", "org.gnome.system.proxy", "mode"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
    Ok(ProxyBackup {
        proxy_addr: addr.to_string(),
        prev_mode,
    })
}

#[cfg(target_os = "linux")]
fn apply_enable(addr: SocketAddr) -> io::Result<()> {
    use std::process::Command;
    let host = addr.ip().to_string();
    let port = addr.port().to_string();
    let status = Command::new("gsettings")
        .args(["set", "org.gnome.system.proxy", "mode", "'manual'"])
        .status();
    if status.is_err() {
        warn!("gsettings bulunamadı; Linux sistem proxy'si manuel ayarlanabilir: {addr}");
        return Ok(());
    }
    for proto in ["http", "https", "socks"] {
        let schema = format!("org.gnome.system.proxy.{proto}");
        let _ = Command::new("gsettings")
            .args(["set", &schema, "host", &host])
            .status();
        let _ = Command::new("gsettings")
            .args(["set", &schema, "port", &port])
            .status();
    }
    info!(proxy = %addr, "Linux (GNOME) sistem proxy'si aktif edildi");
    Ok(())
}

#[cfg(target_os = "linux")]
fn apply_restore(backup: &ProxyBackup) {
    use std::process::Command;
    if let Some(mode) = &backup.prev_mode {
        let _ = Command::new("gsettings")
            .args(["set", "org.gnome.system.proxy", "mode", mode])
            .status();
        info!("Linux (GNOME) sistem proxy ayarları geri yüklendi");
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
fn capture_current_settings(addr: SocketAddr) -> io::Result<ProxyBackup> {
    Ok(ProxyBackup {
        proxy_addr: addr.to_string(),
    })
}

#[cfg(not(any(windows, target_os = "linux")))]
fn apply_enable(_addr: SocketAddr) -> io::Result<()> {
    warn!("Otomatik sistem proxy bu işletim sisteminde desteklenmiyor.");
    Ok(())
}

#[cfg(not(any(windows, target_os = "linux")))]
fn apply_restore(_backup: &ProxyBackup) {}
