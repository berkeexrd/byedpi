//! React / shadcn-ui / Linear inspired frameless dark desktop UI for ByeDPI.
//! Pure neutral zinc-950 surfaces, bundled Inter typography, zero orb, zero log bloat.

use crate::theme::*;
use crate::tray::{AppTray, TrayAction};
use crate::widgets::*;
use crate::win32::apply_window_style;
use byedpi_core::config::{
    default_exempt_domains, default_tr_known_blocked, BypassMode, Config, DohProvider, IspProfile,
};
use byedpi_core::diagnostic::{run_diagnostics, DiagnosticReport};
use byedpi_core::stats::StatsSnapshot;
use byedpi_core::storage::{is_autostart_enabled, load_saved_config, save_config, set_autostart};
use byedpi_core::sysproxy::{recover_stale_proxy, SystemProxyGuard};
use byedpi_core::{start_engine, EngineHandle};
use egui::{
    vec2, Align, Color32, CornerRadius, Frame, Layout, Margin, RichText, ScrollArea, Stroke, Ui,
};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::runtime::Runtime;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Overview,
    Sites,
    Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SiteListKind {
    ForceBypass,
    Exempt,
}

#[derive(Debug, Clone)]
struct Toast {
    text: String,
    accent: Color32,
    until: Instant,
}

struct ScreenshotSequence {
    out_dir: PathBuf,
    step: usize,
    frame_wait: u8,
    requested: bool,
}

pub struct ByeDpiApp {
    runtime: Runtime,
    config: Config,
    engine: Option<EngineHandle>,
    started_at: Option<Instant>,
    sysproxy_guard: Option<SystemProxyGuard>,

    autostart_enabled: bool,
    tray: Option<AppTray>,
    style_applied: bool,

    tab: Tab,
    site_kind: SiteListKind,
    domain_input: String,
    listen_input: String,
    dns_input: String,

    show_diag_sheet: bool,
    diag_running: Arc<Mutex<bool>>,
    diag_report: Arc<Mutex<Option<DiagnosticReport>>>,

    toast: Option<Toast>,
    force_quit: bool,
    screenshot_seq: Option<ScreenshotSequence>,
}

impl ByeDpiApp {
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        auto_start: bool,
        dump_dir: Option<PathBuf>,
    ) -> Self {
        apply_theme(&cc.egui_ctx);
        let _ = recover_stale_proxy();

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("Tokio runtime");

        let config = load_saved_config();
        let listen_input = config.listen_addr.to_string();
        let dns_input = config
            .dns_listen_addr
            .map(|a| a.to_string())
            .unwrap_or_default();

        let autostart_enabled = is_autostart_enabled();
        let tray = AppTray::try_new();

        let screenshot_seq = dump_dir.map(|out_dir| ScreenshotSequence {
            out_dir,
            step: 0,
            frame_wait: 4,
            requested: false,
        });

        let mut app = Self {
            runtime,
            config,
            engine: None,
            started_at: None,
            sysproxy_guard: None,
            autostart_enabled,
            tray,
            style_applied: false,
            tab: Tab::Overview,
            site_kind: SiteListKind::ForceBypass,
            domain_input: String::new(),
            listen_input,
            dns_input,
            show_diag_sheet: false,
            diag_running: Arc::new(Mutex::new(false)),
            diag_report: Arc::new(Mutex::new(None)),
            toast: None,
            force_quit: false,
            screenshot_seq,
        };

        if auto_start {
            app.start_protection();
        }
        app
    }

    fn is_running(&self) -> bool {
        self.engine.is_some()
    }

    fn toast(&mut self, text: impl Into<String>, accent: Color32) {
        self.toast = Some(Toast {
            text: text.into(),
            accent,
            until: Instant::now() + Duration::from_secs(2),
        });
    }

    fn start_protection(&mut self) {
        if self.engine.is_some() {
            return;
        }
        let cfg = self.config.clone();
        let handle = self.runtime.block_on(async { start_engine(cfg.clone()) });

        if self.config.auto_system_proxy {
            match SystemProxyGuard::enable(cfg.listen_addr) {
                Ok(g) => self.sysproxy_guard = Some(g),
                Err(_) => self.toast("Sistem proxy ayarlanamadı", DANGER),
            }
        }

        self.engine = Some(handle);
        self.started_at = Some(Instant::now());
        if let Some(t) = &self.tray {
            t.set_active_icon(true);
        }
    }

    fn stop_protection(&mut self) {
        if let Some(mut g) = self.sysproxy_guard.take() {
            g.restore();
        }
        if let Some(h) = self.engine.take() {
            h.signal_shutdown();
            let _ = self.runtime.block_on(h.stop());
        }
        self.started_at = None;
        if let Some(t) = &self.tray {
            t.set_active_icon(false);
        }
    }

    fn restart_if_running(&mut self) {
        if self.is_running() {
            self.stop_protection();
            self.start_protection();
        }
    }

    fn launch_diagnostics(&mut self) {
        self.show_diag_sheet = true;
        if let Ok(mut busy) = self.diag_running.lock() {
            if *busy {
                return;
            }
            *busy = true;
        }
        if let Ok(mut rep) = self.diag_report.lock() {
            *rep = None;
        }

        let cfg = self.config.clone();
        let domains = vec![
            "cloudflare.com".to_string(),
            "discord.com".to_string(),
            "roblox.com".to_string(),
        ];
        let flag = Arc::clone(&self.diag_running);
        let out = Arc::clone(&self.diag_report);

        self.runtime.spawn(async move {
            let report = run_diagnostics(&cfg, &domains).await;
            if let Ok(mut slot) = out.lock() {
                *slot = Some(report);
            }
            if let Ok(mut r) = flag.lock() {
                *r = false;
            }
        });
    }

    fn handle_tray(&mut self, ctx: &egui::Context) {
        match self.tray.as_ref().and_then(|t| t.poll_action()) {
            Some(TrayAction::ShowWindow) => {
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                apply_window_style(self.config.hide_from_taskbar);
            }
            Some(TrayAction::ToggleProtection) => {
                if self.is_running() {
                    self.stop_protection();
                } else {
                    self.start_protection();
                }
            }
            Some(TrayAction::Quit) => {
                self.force_quit = true;
                self.stop_protection();
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            None => {}
        }
    }

    fn request_minimize(&mut self, ctx: &egui::Context) {
        if self.config.hide_from_taskbar && self.tray.is_some() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        } else {
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
        }
    }

    fn request_close(&mut self, ctx: &egui::Context) {
        if !self.force_quit
            && (self.config.minimize_to_tray || self.config.hide_from_taskbar)
            && self.tray.is_some()
            && self.is_running()
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        } else {
            self.force_quit = true;
            self.stop_protection();
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    fn drive_screenshot_qa(&mut self, ctx: &egui::Context) {
        let Some(seq) = self.screenshot_seq.as_mut() else {
            return;
        };
        ctx.request_repaint();

        let captured = ctx.input(|i| {
            i.events.iter().find_map(|ev| {
                if let egui::Event::Screenshot { image, .. } = ev {
                    Some(Arc::clone(image))
                } else {
                    None
                }
            })
        });

        if let Some(img) = captured {
            let filename = match seq.step {
                0 => "shadcn_overview.bmp",
                1 => "shadcn_sites.bmp",
                _ => "shadcn_settings.bmp",
            };
            let _ = std::fs::create_dir_all(&seq.out_dir);
            let _ = save_color_image_bmp(&seq.out_dir.join(filename), &img);
            seq.step += 1;
            seq.requested = false;
            seq.frame_wait = 4;

            match seq.step {
                1 => self.tab = Tab::Sites,
                2 => self.tab = Tab::Settings,
                _ => {
                    self.force_quit = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    return;
                }
            }
            return;
        }

        if seq.frame_wait > 0 {
            seq.frame_wait -= 1;
        } else if !seq.requested {
            seq.requested = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(Default::default()));
        }
    }
}

impl Drop for ByeDpiApp {
    fn drop(&mut self) {
        self.stop_protection();
    }
}

impl eframe::App for ByeDpiApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if !self.style_applied {
            self.style_applied = true;
            apply_window_style(self.config.hide_from_taskbar);
        }

        self.handle_tray(ctx);

        if ctx.input(|i| i.viewport().close_requested()) {
            if !self.force_quit
                && (self.config.minimize_to_tray || self.config.hide_from_taskbar)
                && self.tray.is_some()
                && self.is_running()
            {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            } else {
                self.stop_protection();
            }
        }

        let diag_busy = self.diag_running.lock().map(|g| *g).unwrap_or(false);
        if self.is_running() || diag_busy || self.tray.is_some() {
            ctx.request_repaint_after(Duration::from_millis(350));
        }

        if let Some(t) = &self.toast {
            if Instant::now() >= t.until {
                self.toast = None;
            }
        }

        let running = self.is_running();

        egui::CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(BG_CANVAS)
                    .stroke(Stroke::new(1.0, BORDER_OUTER))
                    .inner_margin(Margin::same(0)),
            )
            .show(ctx, |ui| {
                // 1. Clean 46px Vercel/Linear Header (zero ugly pills)
                let mut do_min = false;
                let mut do_close = false;
                header_bar(ui, running, || do_min = true, || do_close = true);
                if do_min {
                    self.request_minimize(ctx);
                }
                if do_close {
                    self.request_close(ctx);
                }

                // 2. Crisp Underline Navigation Bar
                if underline_tabs(
                    ui,
                    "main_nav",
                    &mut self.tab,
                    &[
                        (Tab::Overview, "Genel"),
                        (Tab::Sites, "Siteler"),
                        (Tab::Settings, "Ayarlar"),
                    ],
                ) {
                    self.show_diag_sheet = false;
                }

                // 3. Padded Main Content Area
                Frame::new()
                    .fill(Color32::TRANSPARENT)
                    .inner_margin(Margin::symmetric(20, 16))
                    .show(ui, |ui| {
                        if self.show_diag_sheet {
                            self.render_diagnostics_sheet(ui);
                        } else {
                            match self.tab {
                                Tab::Overview => self.render_overview(ui),
                                Tab::Sites => self.render_sites(ui),
                                Tab::Settings => self.render_settings(ui),
                            }
                        }
                    });

                // Minimal shadcn bottom toast
                if let Some(toast) = &self.toast {
                    egui::Area::new(egui::Id::new("shadcn_toast"))
                        .anchor(egui::Align2::CENTER_BOTTOM, vec2(0.0, -14.0))
                        .show(ctx, |ui| {
                            Frame::new()
                                .fill(BG_ELEVATED)
                                .stroke(Stroke::new(1.0, BORDER_STRONG))
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(Margin::symmetric(14, 7))
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        let (r, _) = ui.allocate_exact_size(
                                            vec2(6.0, 12.0),
                                            egui::Sense::hover(),
                                        );
                                        ui.painter()
                                            .circle_filled(r.center(), 3.0, toast.accent);
                                        ui.label(
                                            RichText::new(&toast.text)
                                                .font(font_medium(12.0))
                                                .color(TEXT_PRIMARY),
                                        );
                                    });
                                });
                        });
                }
            });

        self.drive_screenshot_qa(ctx);
    }
}

impl ByeDpiApp {
    fn render_overview(&mut self, ui: &mut Ui) {
        let running = self.is_running();

        // 1. Clean Hero Connection Card (shadcn/Vercel style — ZERO orb!)
        card(ui, |ui| {
            ui.horizontal(|ui| {
                let (dot_r, _) = ui.allocate_exact_size(vec2(10.0, 18.0), egui::Sense::hover());
                let dot_col = if running {
                    EMERALD
                } else {
                    Color32::from_rgb(82, 82, 91)
                };
                ui.painter().circle_filled(dot_r.center(), 4.2, dot_col);
                ui.add_space(2.0);
                ui.label(
                    RichText::new(if running {
                        "Koruma Aktif"
                    } else {
                        "Koruma Kapalı"
                    })
                    .font(font_semibold(15.5))
                    .color(TEXT_PRIMARY),
                );

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let meta = if running {
                        self.started_at
                            .map(|s| format_uptime(s.elapsed().as_secs()))
                            .unwrap_or_else(|| "00:00:00".into())
                    } else {
                        self.config.listen_addr.to_string()
                    };
                    ui.label(
                        RichText::new(meta)
                            .font(font_mono(11.5))
                            .color(TEXT_MUTED),
                    );
                });
            });

            ui.add_space(4.0);
            let subtitle = if running {
                format!(
                    "{}  •  {} DoH  •  RFC-uyumlu TLS bölme aktif",
                    self.config.listen_addr,
                    doh_short(&self.config.doh_provider)
                )
            } else {
                format!(
                    "{} DoH ve akıllı DPI bypass başlatılmaya hazır.",
                    doh_short(&self.config.doh_provider)
                )
            };
            ui.label(
                RichText::new(subtitle)
                    .font(font_regular(12.2))
                    .color(TEXT_SECONDARY),
            );

            ui.add_space(14.0);

            let btn_w = ui.available_width();
            if running {
                if stop_button(ui, "Korumayı Durdur", btn_w, 40.0).clicked() {
                    self.stop_protection();
                }
            } else if primary_button(ui, "Korumayı Başlat", btn_w, 40.0).clicked() {
                self.start_protection();
            }
        });

        ui.add_space(12.0);

        // 2. 3-Card Minimal Vercel KPI Row
        let stats = self.engine.as_ref().map(|e| e.stats()).unwrap_or(StatsSnapshot {
            active_connections: 0,
            total_connections: 0,
            direct_connections: 0,
            bypassed_connections: 0,
            auto_rescued_connections: 0,
            failed_connections: 0,
            doh_queries: 0,
            dns_cache_hits: 0,
            quic_blocked: 0,
            bytes_tx: 0,
            bytes_rx: 0,
        });

        kpi_cards_row(
            ui,
            [
                ("Bypass", stats.bypassed_connections.to_string()),
                ("Direkt", stats.direct_connections.to_string()),
                ("Trafik", format_bytes(stats.bytes_tx + stats.bytes_rx)),
            ],
        );

        ui.add_space(12.0);

        // 3. Quick Controls Card
        card(ui, |ui| {
            let mut sp = self.config.auto_system_proxy;
            setting_row(
                ui,
                "Sistem Proxy",
                "Tarayıcı ve uygulamaları otomatik bağla",
                44.0,
                |ui| {
                    if toggle_switch(ui, &mut sp).changed() {
                        self.config.auto_system_proxy = sp;
                        let _ = save_config(&self.config);
                        if self.is_running() {
                            if sp {
                                match SystemProxyGuard::enable(self.config.listen_addr) {
                                    Ok(g) => self.sysproxy_guard = Some(g),
                                    Err(_) => self.toast("Sistem proxy açılamadı", DANGER),
                                }
                            } else if let Some(mut g) = self.sysproxy_guard.take() {
                                g.restore();
                            }
                        }
                    }
                },
            );

            hairline(ui);

            ui.label(
                RichText::new("ISS Profili")
                    .font(font_medium(12.0))
                    .color(TEXT_SECONDARY),
            );
            ui.add_space(6.0);

            let mut quick_prof = self.config.profile;
            if segmented_control(
                ui,
                "quick_isp_bar",
                32.0,
                11.8,
                &mut quick_prof,
                &[
                    (IspProfile::Auto, "Otomatik"),
                    (IspProfile::TurkTelekom, "TTNet"),
                    (IspProfile::Superonline, "Superonline"),
                    (IspProfile::TurkNet, "TurkNet"),
                ],
            ) {
                self.config.profile = quick_prof;
                let _ = save_config(&self.config);
                self.restart_if_running();
            }
        });

        ui.add_space(12.0);

        // 4. Clean Action Row for Live DPI & DoH Diagnostics
        if action_row_card(
            ui,
            "Bağlantı ve DPI Testi",
            "ISS engelini ve şifreli DNS durumunu 5 sn'de test et",
            "Test Et",
        )
        .clicked()
        {
            self.launch_diagnostics();
        }
    }

    fn render_diagnostics_sheet(&mut self, ui: &mut Ui) {
        let busy = self.diag_running.lock().map(|g| *g).unwrap_or(false);
        let report_opt = self.diag_report.lock().ok().and_then(|g| g.clone());

        card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("ISS & DPI Tanı Testi")
                        .font(font_semibold(14.5))
                        .color(TEXT_PRIMARY),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if outline_button(ui, "Kapat", 66.0, 28.0).clicked() {
                        self.show_diag_sheet = false;
                    }
                });
            });

            hairline(ui);

            if busy {
                ui.add_space(40.0);
                ui.vertical_centered(|ui| {
                    ui.spinner();
                    ui.add_space(10.0);
                    ui.label(
                        RichText::new("DoH ve DPI stratejileri canlı test ediliyor...")
                            .font(font_regular(12.5))
                            .color(TEXT_SECONDARY),
                    );
                });
                ui.add_space(40.0);
                return;
            }

            if let Some(report) = report_opt {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("Şifreli DNS")
                            .font(font_medium(12.0))
                            .color(TEXT_SECONDARY),
                    );
                    if report.doh_working {
                        status_tag(ui, "ÇALIŞIYOR", EMERALD_TEXT, EMERALD_SOFT);
                    } else {
                        status_tag(ui, "HATA", DANGER_TEXT, DANGER_SOFT);
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        status_tag(
                            ui,
                            profile_short(report.recommended_profile),
                            TEXT_PRIMARY,
                            BG_ELEVATED,
                        );
                    });
                });

                ui.add_space(10.0);

                ScrollArea::vertical().max_height(280.0).show(ui, |ui| {
                    for dom in &report.results {
                        ui.label(
                            RichText::new(&dom.domain)
                                .font(font_semibold(12.5))
                                .color(TEXT_PRIMARY),
                        );
                        ui.add_space(4.0);
                        for p in &dom.probes {
                            ui.horizontal(|ui| {
                                if p.success {
                                    status_tag(ui, "OK", EMERALD_TEXT, EMERALD_SOFT);
                                } else {
                                    status_tag(ui, "ENGEL", DANGER_TEXT, DANGER_SOFT);
                                }
                                ui.label(
                                    RichText::new(p.strategy.to_string())
                                        .font(font_mono(11.3))
                                        .color(TEXT_SECONDARY),
                                );
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.label(
                                        RichText::new(format!("{} ms", p.latency_ms))
                                            .font(font_mono(11.0))
                                            .color(TEXT_MUTED),
                                    );
                                });
                            });
                            ui.add_space(2.0);
                        }
                        hairline(ui);
                    }
                });

                ui.add_space(8.0);
                let w = ui.available_width();
                if primary_button(
                    ui,
                    &format!(
                        "Önerilen Profili Uygula ({})",
                        profile_short(report.recommended_profile)
                    ),
                    w,
                    36.0,
                )
                .clicked()
                {
                    self.config.profile = report.recommended_profile;
                    let _ = save_config(&self.config);
                    self.restart_if_running();
                    self.show_diag_sheet = false;
                    self.toast("Önerilen profil uygulandı", EMERALD);
                }
            }
        });
    }

    fn render_sites(&mut self, ui: &mut Ui) {
        segmented_control(
            ui,
            "site_subtab",
            34.0,
            12.2,
            &mut self.site_kind,
            &[
                (SiteListKind::ForceBypass, "Hızlı Bypass"),
                (SiteListKind::Exempt, "Muaf (Direkt)"),
            ],
        );

        ui.add_space(8.0);

        let hint = match self.site_kind {
            SiteListKind::ForceBypass => {
                "İlk bağlantıda beklemeden bypass uygulanır. Diğer engelli siteler otomatik kurtarılır."
            }
            SiteListKind::Exempt => {
                "Bu sitelere hiçbir zaman dokunulmaz (e-Devlet, banka, yerel ağ vb.)."
            }
        };
        ui.label(
            RichText::new(hint)
                .font(font_regular(11.8))
                .color(TEXT_MUTED),
        );
        ui.add_space(10.0);

        let mut changed = false;
        card(ui, |ui| {
            let input_w = ui.available_width() - 78.0;
            ui.horizontal(|ui| {
                let resp = styled_input(ui, &mut self.domain_input, "domain.com ekle...", input_w);
                let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if primary_button(ui, "Ekle", 70.0, 34.0).clicked() || enter {
                    let clean = self.domain_input.trim().to_ascii_lowercase();
                    if !clean.is_empty() {
                        let list = match self.site_kind {
                            SiteListKind::ForceBypass => &mut self.config.force_bypass_domains,
                            SiteListKind::Exempt => &mut self.config.exempt_domains,
                        };
                        if !list.contains(&clean) {
                            list.push(clean);
                            changed = true;
                        }
                        self.domain_input.clear();
                    }
                }
            });

            hairline(ui);

            ScrollArea::vertical().max_height(265.0).show(ui, |ui| {
                let list = match self.site_kind {
                    SiteListKind::ForceBypass => &mut self.config.force_bypass_domains,
                    SiteListKind::Exempt => &mut self.config.exempt_domains,
                };
                if list.is_empty() {
                    ui.label(
                        RichText::new("Liste boş.")
                            .font(font_regular(12.0))
                            .color(TEXT_MUTED),
                    );
                } else {
                    let mut remove_idx = None;
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = vec2(6.0, 6.0);
                        for (idx, domain) in list.iter().enumerate() {
                            if domain_badge(ui, domain) {
                                remove_idx = Some(idx);
                            }
                        }
                    });
                    if let Some(i) = remove_idx {
                        list.remove(i);
                        changed = true;
                    }
                }
            });
        });

        ui.add_space(10.0);
        let w = ui.available_width();
        if outline_button(ui, "Varsayılan Listelere Sıfırla", w, 34.0).clicked() {
            self.config.force_bypass_domains = default_tr_known_blocked();
            self.config.exempt_domains = default_exempt_domains();
            changed = true;
        }

        if changed {
            let _ = save_config(&self.config);
            self.restart_if_running();
            self.toast("Liste güncellendi", EMERALD);
        }
    }

    fn render_settings(&mut self, ui: &mut Ui) {
        let footer_h = 56.0;
        let scroll_h = (ui.available_height() - footer_h).max(160.0);

        ScrollArea::vertical()
            .max_height(scroll_h)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                section_label(ui, "MOTOR & DNS");
                card(ui, |ui| {
                    ui.label(
                        RichText::new("Çalışma Modu")
                            .font(font_medium(12.0))
                            .color(TEXT_SECONDARY),
                    );
                    ui.add_space(6.0);
                    segmented_control(
                        ui,
                        "mode_seg",
                        32.0,
                        11.8,
                        &mut self.config.mode,
                        &[
                            (BypassMode::SmartAuto, "Akıllı Oto"),
                            (BypassMode::AlwaysDesync, "Her Zaman"),
                            (BypassMode::ListOnly, "Liste"),
                        ],
                    );

                    hairline(ui);

                    ui.label(
                        RichText::new("Şifreli DNS (DoH)")
                            .font(font_medium(12.0))
                            .color(TEXT_SECONDARY),
                    );
                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = vec2(6.0, 6.0);
                        for p in [
                            DohProvider::Cloudflare,
                            DohProvider::Quad9,
                            DohProvider::Google,
                            DohProvider::AdGuard,
                            DohProvider::System,
                        ] {
                            if choice_chip(ui, doh_short(&p), self.config.doh_provider == p)
                                .clicked()
                            {
                                self.config.doh_provider = p;
                            }
                        }
                    });

                    hairline(ui);

                    ui.label(
                        RichText::new("Tüm ISS Profilleri")
                            .font(font_medium(12.0))
                            .color(TEXT_SECONDARY),
                    );
                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = vec2(6.0, 6.0);
                        for p in [
                            IspProfile::Auto,
                            IspProfile::TurkTelekom,
                            IspProfile::Superonline,
                            IspProfile::TurkNet,
                            IspProfile::Kablonet,
                            IspProfile::Vodafone,
                            IspProfile::Safe,
                        ] {
                            if choice_chip(ui, profile_short(p), self.config.profile == p).clicked()
                            {
                                self.config.profile = p;
                            }
                        }
                    });
                });

                ui.add_space(12.0);
                section_label(ui, "SİSTEM & AĞ");
                card(ui, |ui| {
                    setting_row(
                        ui,
                        "Görev Çubuğundan Gizle",
                        "Altta görünmez, sadece tepside çalışır",
                        44.0,
                        |ui| {
                            if toggle_switch(ui, &mut self.config.hide_from_taskbar).changed() {
                                apply_window_style(self.config.hide_from_taskbar);
                                let _ = save_config(&self.config);
                                self.toast(
                                    if self.config.hide_from_taskbar {
                                        "Görev çubuğundan gizlendi"
                                    } else {
                                        "Görev çubuğunda gösteriliyor"
                                    },
                                    EMERALD,
                                );
                            }
                        },
                    );

                    hairline(ui);

                    setting_row(
                        ui,
                        "QUIC → TCP Koruması",
                        "HTTP/3 takılmalarını önler",
                        44.0,
                        |ui| {
                            toggle_switch(ui, &mut self.config.block_quic);
                        },
                    );

                    hairline(ui);

                    setting_row(
                        ui,
                        "Windows ile Başlat",
                        "Açılışta arka planda sessiz başlar",
                        44.0,
                        |ui| {
                            let mut auto = self.autostart_enabled;
                            if toggle_switch(ui, &mut auto).changed() {
                                if let Ok(exe) = std::env::current_exe() {
                                    if set_autostart(auto, &exe, "--autostart-minimized").is_ok() {
                                        self.autostart_enabled = auto;
                                        self.toast(
                                            if auto {
                                                "Otomatik başlatma açık"
                                            } else {
                                                "Otomatik başlatma kapalı"
                                            },
                                            EMERALD,
                                        );
                                    }
                                }
                            }
                        },
                    );

                    if self.tray.is_some() {
                        hairline(ui);
                        setting_row(
                            ui,
                            "Kapatınca Tepside Çalış",
                            "X tuşu korumayı kesmez, sağ alta alır",
                            44.0,
                            |ui| {
                                toggle_switch(ui, &mut self.config.minimize_to_tray);
                            },
                        );
                    }

                    hairline(ui);

                    setting_row(ui, "Proxy Adresi", "SOCKS5 + HTTP tek port", 134.0, |ui| {
                        styled_input(ui, &mut self.listen_input, "127.0.0.1:1080", 134.0);
                    });

                    hairline(ui);

                    setting_row(ui, "Yerel UDP DNS", "Opsiyonel (boş = kapalı)", 134.0, |ui| {
                        styled_input(ui, &mut self.dns_input, "kapalı", 134.0);
                    });
                });

                ui.add_space(6.0);
            });

        // Sticky clean bottom action bar
        hairline(ui);
        let avail = ui.available_width();
        let reset_w = 118.0;
        let save_w = avail - reset_w - 8.0;
        ui.horizontal(|ui| {
            if primary_button(ui, "Kaydet ve Uygula", save_w, 36.0).clicked() {
                match self.listen_input.trim().parse::<SocketAddr>() {
                    Ok(addr) => self.config.listen_addr = addr,
                    Err(_) => {
                        self.toast("Geçersiz proxy adresi", DANGER);
                        return;
                    }
                }
                let dns_t = self.dns_input.trim();
                if dns_t.is_empty() {
                    self.config.dns_listen_addr = None;
                } else {
                    match dns_t.parse::<SocketAddr>() {
                        Ok(addr) => self.config.dns_listen_addr = Some(addr),
                        Err(_) => {
                            self.toast("Geçersiz UDP DNS adresi", DANGER);
                            return;
                        }
                    }
                }
                let _ = save_config(&self.config);
                self.restart_if_running();
                self.toast("Ayarlar kaydedildi", EMERALD);
            }

            if outline_button(ui, "Proxy Sıfırla", reset_w, 36.0).clicked() {
                if let Some(mut g) = self.sysproxy_guard.take() {
                    g.restore();
                }
                let _ = recover_stale_proxy();
                self.toast("Sistem proxy sıfırlandı", EMERALD);
            }
        });
    }
}

fn profile_short(p: IspProfile) -> &'static str {
    match p {
        IspProfile::Auto => "Otomatik",
        IspProfile::TurkTelekom => "Türk Telekom",
        IspProfile::Superonline => "Superonline",
        IspProfile::TurkNet => "TurkNet",
        IspProfile::Kablonet => "Kablonet",
        IspProfile::Vodafone => "Vodafone",
        IspProfile::Safe => "Güvenli",
    }
}

fn doh_short(d: &DohProvider) -> &'static str {
    match d {
        DohProvider::Cloudflare => "Cloudflare",
        DohProvider::Quad9 => "Quad9",
        DohProvider::Google => "Google",
        DohProvider::AdGuard => "AdGuard",
        DohProvider::System => "Sistem",
        DohProvider::Custom { .. } => "Özel",
    }
}

fn save_color_image_bmp(path: &std::path::Path, img: &egui::ColorImage) -> std::io::Result<()> {
    let w = img.size[0] as u32;
    let h = img.size[1] as u32;
    let row_stride = (w * 3 + 3) & !3;
    let pixel_bytes = row_stride * h;
    let file_size = 54 + pixel_bytes;

    let mut buf = Vec::with_capacity(file_size as usize);
    buf.extend_from_slice(b"BM");
    buf.extend_from_slice(&file_size.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&54u32.to_le_bytes());
    buf.extend_from_slice(&40u32.to_le_bytes());
    buf.extend_from_slice(&(w as i32).to_le_bytes());
    buf.extend_from_slice(&(h as i32).to_le_bytes());
    buf.extend_from_slice(&1u16.to_le_bytes());
    buf.extend_from_slice(&24u16.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&pixel_bytes.to_le_bytes());
    buf.extend_from_slice(&2835i32.to_le_bytes());
    buf.extend_from_slice(&2835i32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());

    let pad = (row_stride - w * 3) as usize;
    for y in (0..h as usize).rev() {
        for x in 0..w as usize {
            let c = img.pixels[y * (w as usize) + x];
            buf.push(c.b());
            buf.push(c.g());
            buf.push(c.r());
        }
        for _ in 0..pad {
            buf.push(0);
        }
    }
    std::fs::write(path, buf)
}
