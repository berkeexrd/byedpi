//! C ABI and Android JNI bridge for `byedpi-core` (supports BOTH SOCKS5/HTTP proxy mode
//! and full rootless Android `VpnService` TUN mode via `startVpn(tunFd, configJson)`).

use byedpi_core::config::Config;
use byedpi_core::diagnostic::run_diagnostics;
use byedpi_core::{start_engine, EngineHandle};
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int};
use std::sync::{Mutex, OnceLock};
use tokio::runtime::Runtime;

struct RunningInstance {
    runtime: Runtime,
    handle: EngineHandle,
}

static INSTANCE: OnceLock<Mutex<Option<RunningInstance>>> = OnceLock::new();

fn state() -> &'static Mutex<Option<RunningInstance>> {
    INSTANCE.get_or_init(|| Mutex::new(None))
}

fn parse_config(config_json: Option<&str>) -> Result<Config, i32> {
    match config_json {
        Some(s) if !s.trim().is_empty() => serde_json::from_str(s).map_err(|_| -1),
        _ => Ok(Config::default()),
    }
}

fn start_proxy_internal(config_json: Option<&str>) -> i32 {
    let config = match parse_config(config_json) {
        Ok(c) => c,
        Err(rc) => return rc,
    };

    let mut guard = match state().lock() {
        Ok(g) => g,
        Err(_) => return -2,
    };
    if guard.is_some() {
        return 1;
    }

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(_) => return -2,
    };

    let handle = runtime.block_on(async move { start_engine(config) });
    *guard = Some(RunningInstance { runtime, handle });
    0
}

#[cfg(unix)]
fn start_vpn_internal(tun_fd: i32, config_json: Option<&str>) -> i32 {
    if tun_fd < 0 {
        return -3;
    }
    let config = match parse_config(config_json) {
        Ok(c) => c,
        Err(rc) => return rc,
    };

    let mut guard = match state().lock() {
        Ok(g) => g,
        Err(_) => return -2,
    };
    if guard.is_some() {
        return 1;
    }

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(_) => return -2,
    };

    let handle = runtime.block_on(async move { byedpi_core::start_tun_vpn(tun_fd, config) });
    *guard = Some(RunningInstance { runtime, handle });
    0
}

fn stop_internal() -> i32 {
    let Ok(mut guard) = state().lock() else {
        return -1;
    };
    let Some(inst) = guard.take() else {
        return 1;
    };
    inst.handle.signal_shutdown();
    let _ = inst.runtime.block_on(inst.handle.stop());
    drop(inst.runtime);
    0
}

fn is_running_internal() -> bool {
    state().lock().map(|g| g.is_some()).unwrap_or(false)
}

fn stats_json_internal() -> Option<String> {
    let guard = state().lock().ok()?;
    let inst = guard.as_ref()?;
    serde_json::to_string(&inst.handle.stats()).ok()
}

#[allow(dead_code)]
fn diagnostics_json_internal(config_json: Option<&str>) -> String {
    let cfg = parse_config(config_json).unwrap_or_default();
    let domains = vec![
        "cloudflare.com".to_string(),
        "discord.com".to_string(),
        "roblox.com".to_string(),
    ];
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(_) => return "{}".to_string(),
    };
    let report = rt.block_on(run_diagnostics(&cfg, &domains));
    serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string())
}

// -----------------------------------------------------------------------------
// C ABI Exports
// -----------------------------------------------------------------------------

#[unsafe(no_mangle)]
pub unsafe extern "C" fn byedpi_start(config_json: *const c_char) -> c_int {
    let cfg_str = if config_json.is_null() {
        None
    } else {
        let raw = unsafe { CStr::from_ptr(config_json) };
        match raw.to_str() {
            Ok(s) => Some(s),
            Err(_) => return -1,
        }
    };
    start_proxy_internal(cfg_str) as c_int
}

#[cfg(unix)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn byedpi_start_vpn(tun_fd: c_int, config_json: *const c_char) -> c_int {
    let cfg_str = if config_json.is_null() {
        None
    } else {
        let raw = unsafe { CStr::from_ptr(config_json) };
        match raw.to_str() {
            Ok(s) => Some(s),
            Err(_) => return -1,
        }
    };
    start_vpn_internal(tun_fd as i32, cfg_str) as c_int
}

#[unsafe(no_mangle)]
pub extern "C" fn byedpi_stop() -> c_int {
    stop_internal() as c_int
}

#[unsafe(no_mangle)]
pub extern "C" fn byedpi_is_running() -> c_int {
    if is_running_internal() { 1 } else { 0 }
}

#[unsafe(no_mangle)]
pub extern "C" fn byedpi_stats_json() -> *mut c_char {
    stats_json_internal()
        .and_then(|j| CString::new(j).ok())
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn byedpi_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        unsafe {
            let _ = CString::from_raw(ptr);
        }
    }
}

// -----------------------------------------------------------------------------
// Android JNI Exports (`com.byedpi.app.ByeDpiNative`)
// -----------------------------------------------------------------------------
#[cfg(target_os = "android")]
mod android_jni {
    use super::*;
    use jni::objects::{JClass, JString};
    use jni::sys::{jboolean, jint, jstring, JNI_FALSE, JNI_TRUE};
    use jni::JNIEnv;

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_byedpi_app_ByeDpiNative_startVpn(
        mut env: JNIEnv,
        _class: JClass,
        tun_fd: jint,
        config_json: JString,
    ) -> jint {
        let cfg: Option<String> = if config_json.is_null() {
            None
        } else {
            env.get_string(&config_json).ok().map(|s| s.into())
        };
        start_vpn_internal(tun_fd as i32, cfg.as_deref()) as jint
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_byedpi_app_ByeDpiNative_start(
        mut env: JNIEnv,
        _class: JClass,
        config_json: JString,
    ) -> jint {
        let cfg: Option<String> = if config_json.is_null() {
            None
        } else {
            env.get_string(&config_json).ok().map(|s| s.into())
        };
        start_proxy_internal(cfg.as_deref()) as jint
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_byedpi_app_ByeDpiNative_stop(
        _env: JNIEnv,
        _class: JClass,
    ) -> jint {
        stop_internal() as jint
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_byedpi_app_ByeDpiNative_isRunning(
        _env: JNIEnv,
        _class: JClass,
    ) -> jboolean {
        if is_running_internal() {
            JNI_TRUE
        } else {
            JNI_FALSE
        }
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_byedpi_app_ByeDpiNative_getStatsJson(
        env: JNIEnv,
        _class: JClass,
    ) -> jstring {
        let json = stats_json_internal().unwrap_or_else(|| "{}".to_string());
        env.new_string(json)
            .map(|s| s.into_raw())
            .unwrap_or(std::ptr::null_mut())
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_com_byedpi_app_ByeDpiNative_runDiagnosticsJson(
        mut env: JNIEnv,
        _class: JClass,
        config_json: JString,
    ) -> jstring {
        let cfg: Option<String> = if config_json.is_null() {
            None
        } else {
            env.get_string(&config_json).ok().map(|s| s.into())
        };
        let json = diagnostics_json_internal(cfg.as_deref());
        env.new_string(json)
            .map(|s| s.into_raw())
            .unwrap_or(std::ptr::null_mut())
    }
}
