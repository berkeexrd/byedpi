//! Windows native window polish: DWM rounded corners + dynamic hide-from-taskbar (`WS_EX_TOOLWINDOW`).
//! Clean no-op stubs on Linux/macOS so cross-platform compilation works seamlessly.

#[cfg(windows)]
pub fn apply_window_style(hide_from_taskbar: bool) {
    use windows_sys::Win32::Graphics::Dwm::DwmSetWindowAttribute;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        FindWindowW, GetWindowLongPtrW, SetWindowLongPtrW, SetWindowPos, ShowWindow,
        GWL_EXSTYLE, SWP_FRAMECHANGED, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER,
        SW_HIDE, SW_SHOW, WS_EX_APPWINDOW, WS_EX_TOOLWINDOW,
    };

    let title: Vec<u16> = "ByeDPI\0".encode_utf16().collect();
    unsafe {
        let hwnd = FindWindowW(std::ptr::null(), title.as_ptr());
        if hwnd.is_null() {
            return;
        }

        // 1. Enable Windows 11 native rounded corners (DWMWA_WINDOW_CORNER_PREFERENCE = 33, DWMWCP_ROUND = 2)
        let corner_pref: u32 = 2;
        let _ = DwmSetWindowAttribute(
            hwnd,
            33,
            &corner_pref as *const u32 as *const _,
            std::mem::size_of::<u32>() as u32,
        );

        // 2. Toggle taskbar visibility dynamically via WS_EX_TOOLWINDOW / WS_EX_APPWINDOW
        let ex_style = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
        let is_currently_hidden = (ex_style & (WS_EX_TOOLWINDOW as isize)) != 0;
        if is_currently_hidden != hide_from_taskbar {
            let new_style = if hide_from_taskbar {
                (ex_style | (WS_EX_TOOLWINDOW as isize)) & !(WS_EX_APPWINDOW as isize)
            } else {
                (ex_style & !(WS_EX_TOOLWINDOW as isize)) | (WS_EX_APPWINDOW as isize)
            };
            // Windows requires hiding & re-showing the window for Shell taskbar to update immediately
            ShowWindow(hwnd, SW_HIDE);
            SetWindowLongPtrW(hwnd, GWL_EXSTYLE, new_style);
            SetWindowPos(
                hwnd,
                std::ptr::null_mut(),
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
            );
            ShowWindow(hwnd, SW_SHOW);
        }
    }
}

#[cfg(not(windows))]
pub fn apply_window_style(_hide_from_taskbar: bool) {}
