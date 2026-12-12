//! Pure neutral Zinc-950 (shadcn/ui + Linear + Vercel) design system with bundled Inter 400/500/600 fonts.

use egui::{
    Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Stroke, TextStyle,
    Visuals,
};
use std::sync::Arc;

// Pure Neutral Zinc Palette (zero muddy navy-blue tint)
pub const BG_CANVAS: Color32 = Color32::from_rgb(9, 9, 11);       // zinc-950 (#09090B)
pub const BG_CARD: Color32 = Color32::from_rgb(17, 17, 20);       // zinc-900+ (#111114)
pub const BG_TRACK: Color32 = Color32::from_rgb(12, 12, 15);      // recessed track (#0C0C0F)
pub const BG_ELEVATED: Color32 = Color32::from_rgb(28, 28, 34);   // zinc-800 (#1C1C22)
pub const BG_HOVER: Color32 = Color32::from_rgb(35, 35, 42);      // hover (#23232A)
pub const BG_INPUT: Color32 = Color32::from_rgb(12, 12, 15);      // input (#0C0C0F)

// Razor-sharp Hairline Borders
pub const BORDER_OUTER: Color32 = Color32::from_rgb(38, 38, 45);  // window edge
pub const BORDER_CARD: Color32 = Color32::from_rgb(34, 34, 40);   // zinc-800 border (#222228)
pub const BORDER_STRONG: Color32 = Color32::from_rgb(52, 52, 62); // hover/focus edge
pub const BORDER_HAIRLINE: Color32 = Color32::from_rgb(28, 28, 34);

// High-Contrast Typography Hierarchy
pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(250, 250, 250);   // zinc-50 (#FAFAFA)
pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(161, 161, 170); // zinc-400 (#A1A1AA)
pub const TEXT_MUTED: Color32 = Color32::from_rgb(113, 113, 122);     // zinc-500 (#71717A)

// Signature Monochrome Primary CTA (shadcn/Vercel style)
pub const BTN_PRIMARY_BG: Color32 = Color32::from_rgb(250, 250, 250);
pub const BTN_PRIMARY_HOVER: Color32 = Color32::from_rgb(228, 228, 231);
pub const BTN_PRIMARY_FG: Color32 = Color32::from_rgb(9, 9, 11);

// Surgical Semantic Accents (only where status truly matters)
pub const EMERALD: Color32 = Color32::from_rgb(34, 197, 94);
pub const EMERALD_TEXT: Color32 = Color32::from_rgb(74, 222, 128);
pub const EMERALD_SOFT: Color32 = Color32::from_rgb(12, 36, 22);

pub const DANGER: Color32 = Color32::from_rgb(239, 68, 68);
pub const DANGER_TEXT: Color32 = Color32::from_rgb(248, 113, 113);
pub const DANGER_SOFT: Color32 = Color32::from_rgb(42, 18, 22);
pub const DANGER_BORDER: Color32 = Color32::from_rgb(92, 30, 36);

pub const RADIUS_CARD: u8 = 12;
pub const RADIUS_CTRL: u8 = 8;

pub fn font_regular(size: f32) -> FontId {
    FontId::new(size, FontFamily::Proportional)
}

pub fn font_medium(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("medium".into()))
}

pub fn font_semibold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("semibold".into()))
}

pub fn font_mono(size: f32) -> FontId {
    FontId::new(size, FontFamily::Monospace)
}

pub fn apply_theme(ctx: &egui::Context) {
    load_inter_fonts(ctx);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = egui::vec2(8.0, 8.0);
    style.spacing.button_padding = egui::vec2(10.0, 6.0);
    style.spacing.window_margin = egui::Margin::same(0);
    style.spacing.scroll.bar_width = 4.0;
    style.spacing.scroll.floating = true;

    style.text_styles = [
        (TextStyle::Heading, font_semibold(16.0)),
        (TextStyle::Body, font_regular(13.0)),
        (TextStyle::Button, font_medium(12.5)),
        (TextStyle::Small, font_regular(11.5)),
        (TextStyle::Monospace, font_mono(12.0)),
    ]
    .into();

    let mut v = Visuals::dark();
    v.panel_fill = BG_CANVAS;
    v.window_fill = BG_CARD;
    v.extreme_bg_color = BG_INPUT;
    v.faint_bg_color = BG_ELEVATED;
    v.override_text_color = Some(TEXT_PRIMARY);
    v.window_corner_radius = CornerRadius::same(RADIUS_CARD);
    v.menu_corner_radius = CornerRadius::same(RADIUS_CTRL);
    v.window_stroke = Stroke::new(1.0, BORDER_CARD);

    v.selection.bg_fill = Color32::from_rgb(48, 48, 58);
    v.selection.stroke = Stroke::new(1.0, TEXT_PRIMARY);

    v.widgets.noninteractive.bg_fill = BG_CARD;
    v.widgets.noninteractive.weak_bg_fill = BG_CARD;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER_CARD);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT_PRIMARY);
    v.widgets.noninteractive.corner_radius = CornerRadius::same(RADIUS_CTRL);

    v.widgets.inactive.bg_fill = BG_INPUT;
    v.widgets.inactive.weak_bg_fill = BG_INPUT;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER_CARD);
    v.widgets.inactive.fg_stroke = Stroke::new(1.0, TEXT_PRIMARY);
    v.widgets.inactive.corner_radius = CornerRadius::same(RADIUS_CTRL);

    v.widgets.hovered.bg_fill = BG_INPUT;
    v.widgets.hovered.weak_bg_fill = BG_INPUT;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, BORDER_STRONG);
    v.widgets.hovered.fg_stroke = Stroke::new(1.0, TEXT_PRIMARY);
    v.widgets.hovered.corner_radius = CornerRadius::same(RADIUS_CTRL);

    v.widgets.active.bg_fill = BG_INPUT;
    v.widgets.active.weak_bg_fill = BG_INPUT;
    v.widgets.active.bg_stroke = Stroke::new(1.0, TEXT_PRIMARY);
    v.widgets.active.fg_stroke = Stroke::new(1.0, TEXT_PRIMARY);
    v.widgets.active.corner_radius = CornerRadius::same(RADIUS_CTRL);

    style.visuals = v;
    ctx.set_style(style);
}

/// Embeds genuine static Inter 400/500/600 (Latin + Latin-Ext for full Turkish glyph fidelity)
/// plus Cascadia Mono on Windows so typography looks identical to a modern React/shadcn web app.
fn load_inter_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();

    fonts.font_data.insert(
        "inter_400_lat".to_owned(),
        Arc::new(FontData::from_static(include_bytes!(
            "../assets/fonts/Inter-Latin-400.ttf"
        ))),
    );
    fonts.font_data.insert(
        "inter_400_ext".to_owned(),
        Arc::new(FontData::from_static(include_bytes!(
            "../assets/fonts/Inter-Regular.ttf"
        ))),
    );
    fonts.font_data.insert(
        "inter_500_lat".to_owned(),
        Arc::new(FontData::from_static(include_bytes!(
            "../assets/fonts/Inter-Latin-500.ttf"
        ))),
    );
    fonts.font_data.insert(
        "inter_500_ext".to_owned(),
        Arc::new(FontData::from_static(include_bytes!(
            "../assets/fonts/Inter-Medium.ttf"
        ))),
    );
    fonts.font_data.insert(
        "inter_600_lat".to_owned(),
        Arc::new(FontData::from_static(include_bytes!(
            "../assets/fonts/Inter-Latin-600.ttf"
        ))),
    );
    fonts.font_data.insert(
        "inter_600_ext".to_owned(),
        Arc::new(FontData::from_static(include_bytes!(
            "../assets/fonts/Inter-SemiBold.ttf"
        ))),
    );

    let prop = fonts.families.entry(FontFamily::Proportional).or_default();
    prop.insert(0, "inter_400_ext".to_owned());
    prop.insert(0, "inter_400_lat".to_owned());

    fonts.families.insert(
        FontFamily::Name("medium".into()),
        vec![
            "inter_500_lat".to_owned(),
            "inter_500_ext".to_owned(),
            "inter_400_lat".to_owned(),
            "inter_400_ext".to_owned(),
        ],
    );
    fonts.families.insert(
        FontFamily::Name("semibold".into()),
        vec![
            "inter_600_lat".to_owned(),
            "inter_600_ext".to_owned(),
            "inter_500_lat".to_owned(),
            "inter_500_ext".to_owned(),
        ],
    );

    #[cfg(windows)]
    if let Ok(bytes) = std::fs::read(r"C:\Windows\Fonts\CascadiaMono.ttf") {
        fonts
            .font_data
            .insert("cascadia_mono".to_owned(), Arc::new(FontData::from_owned(bytes)));
        fonts
            .families
            .entry(FontFamily::Monospace)
            .or_default()
            .insert(0, "cascadia_mono".to_owned());
    }

    ctx.set_fonts(fonts);
}

/// Minimal crisp 32x32 RGBA app & tray icon (rounded dark square with crisp dot/ring).
pub fn generate_icon_rgba(active: bool) -> (Vec<u8>, u32, u32) {
    let size = 32u32;
    let mut rgba = vec![0u8; (size * size * 4) as usize];
    let (ar, ag, ab) = if active {
        (34u8, 197u8, 94u8)
    } else {
        (245u8, 245u8, 245u8)
    };

    for y in 0..size {
        for x in 0..size {
            let fx = x as f32 - 15.5;
            let fy = y as f32 - 15.5;
            // Rounded square SDF
            let qx = fx.abs() - 10.0;
            let qy = fy.abs() - 10.0;
            let sdf = qx.max(0.0).hypot(qy.max(0.0)) + qx.max(qy).min(0.0) - 4.5;
            let idx = ((y * size + x) * 4) as usize;
            if sdf <= 0.0 {
                rgba[idx] = 17;
                rgba[idx + 1] = 17;
                rgba[idx + 2] = 20;
                rgba[idx + 3] = 255;

                // Subtle border
                if sdf >= -1.2 {
                    rgba[idx] = 48;
                    rgba[idx + 1] = 48;
                    rgba[idx + 2] = 56;
                }

                // Clean centered dot
                let dist = fx.hypot(fy);
                if dist <= 5.2 {
                    rgba[idx] = ar;
                    rgba[idx + 1] = ag;
                    rgba[idx + 2] = ab;
                }
            }
        }
    }
    (rgba, size, size)
}
