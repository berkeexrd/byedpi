//! Windows System Tray integration (Show/Hide, Toggle Protection, Safe Quit).
//! Compiles as a clean no-op stub on non-Windows targets so Linux builds need zero extra libs.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    ShowWindow,
    ToggleProtection,
    Quit,
}

#[cfg(windows)]
pub struct AppTray {
    _tray: tray_icon::TrayIcon,
    id_show: tray_icon::menu::MenuId,
    id_toggle: tray_icon::menu::MenuId,
    id_quit: tray_icon::menu::MenuId,
}

#[cfg(windows)]
impl AppTray {
    pub fn try_new() -> Option<Self> {
        use tray_icon::menu::{Menu, MenuItem, PredefinedMenuItem};
        use tray_icon::{Icon, TrayIconBuilder};

        let (rgba, w, h) = crate::theme::generate_icon_rgba(false);
        let icon = Icon::from_rgba(rgba, w, h).ok()?;

        let menu = Menu::new();
        let item_show = MenuItem::new("Pencereyi Göster", true, None);
        let item_toggle = MenuItem::new("Korumayı Aç / Kapat", true, None);
        let item_quit = MenuItem::new("Çıkış (Proxy'yi Geri Yükle)", true, None);

        let id_show = item_show.id().clone();
        let id_toggle = item_toggle.id().clone();
        let id_quit = item_quit.id().clone();

        let _ = menu.append(&item_show);
        let _ = menu.append(&item_toggle);
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&item_quit);

        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip("ByeDPI Rust — RFC-Güvenli DPI Bypass")
            .with_icon(icon)
            .build()
            .ok()?;

        Some(Self {
            _tray: tray,
            id_show,
            id_toggle,
            id_quit,
        })
    }

    pub fn set_active_icon(&self, active: bool) {
        let (rgba, w, h) = crate::theme::generate_icon_rgba(active);
        if let Ok(icon) = tray_icon::Icon::from_rgba(rgba, w, h) {
            let _ = self._tray.set_icon(Some(icon));
        }
        let tip = if active {
            "ByeDPI Rust — KORUMA AKTİF"
        } else {
            "ByeDPI Rust — Beklemede"
        };
        let _ = self._tray.set_tooltip(Some(tip));
    }

    pub fn poll_action(&self) -> Option<TrayAction> {
        use tray_icon::menu::MenuEvent;
        use tray_icon::TrayIconEvent;

        if let Ok(ev) = MenuEvent::receiver().try_recv() {
            if ev.id == self.id_show {
                return Some(TrayAction::ShowWindow);
            } else if ev.id == self.id_toggle {
                return Some(TrayAction::ToggleProtection);
            } else if ev.id == self.id_quit {
                return Some(TrayAction::Quit);
            }
        }

        if let Ok(TrayIconEvent::DoubleClick { .. }) = TrayIconEvent::receiver().try_recv() {
            return Some(TrayAction::ShowWindow);
        }

        None
    }
}

#[cfg(not(windows))]
pub struct AppTray;

#[cfg(not(windows))]
impl AppTray {
    pub fn try_new() -> Option<Self> {
        None
    }
    pub fn set_active_icon(&self, _active: bool) {}
    pub fn poll_action(&self) -> Option<TrayAction> {
        None
    }
}
