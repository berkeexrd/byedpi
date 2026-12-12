//! React / shadcn-ui / Linear inspired custom egui component library.
//! Pure monochrome zinc surfaces, crisp 1px borders, clean underline tabs, monochrome CTAs,
//! rounded-md badges, and zero gimmicky orbs.

use crate::theme::*;
use egui::{
    pos2, vec2, Align, Color32, CornerRadius, Frame, Layout, Margin, Rect, Response, Sense, Stroke,
    StrokeKind, Ui, Vec2,
};

/// Clean 46px Vercel/Linear-style header bar (no ugly "HAZIR" pill).
pub fn header_bar(ui: &mut Ui, running: bool, on_minimize: impl FnOnce(), on_close: impl FnOnce()) {
    let total_w = ui.available_width();
    let (rect, bar_resp) = ui.allocate_exact_size(vec2(total_w, 46.0), Sense::click_and_drag());

    if bar_resp.drag_started_by(egui::PointerButton::Primary) {
        ui.ctx().send_viewport_cmd(egui::ViewportCommand::StartDrag);
    }

    let cy = rect.center().y;
    let painter = ui.painter();

    // Minimalist geometric 2-bar brand mark (Vercel/Linear feel)
    let bx = rect.left() + 20.0;
    painter.line_segment(
        [pos2(bx, cy + 5.0), pos2(bx + 4.5, cy - 5.0)],
        Stroke::new(2.0, TEXT_PRIMARY),
    );
    painter.line_segment(
        [pos2(bx + 6.0, cy + 5.0), pos2(bx + 10.5, cy - 5.0)],
        Stroke::new(2.0, if running { EMERALD } else { TEXT_MUTED }),
    );

    let title_g = painter.layout_no_wrap("ByeDPI".to_string(), font_semibold(14.0), TEXT_PRIMARY);
    let title_x = bx + 18.0;
    let title_w = title_g.size().x;
    painter.galley(pos2(title_x, cy - title_g.size().y * 0.5), title_g, TEXT_PRIMARY);

    // Only show a clean minimal green dot when actively protecting (zero clutter when idle)
    if running {
        painter.circle_filled(pos2(title_x + title_w + 10.0, cy), 3.5, EMERALD);
    }

    // Bottom full-width hairline divider
    painter.line_segment(
        [pos2(rect.left(), rect.bottom() - 0.5), pos2(rect.right(), rect.bottom() - 0.5)],
        Stroke::new(1.0, BORDER_HAIRLINE),
    );

    // Right-aligned crisp ghost window controls
    let close_rect = Rect::from_min_size(pos2(rect.right() - 38.0, cy - 13.0), vec2(26.0, 26.0));
    let min_rect = Rect::from_min_size(pos2(rect.right() - 68.0, cy - 13.0), vec2(26.0, 26.0));

    let min_resp = ui
        .interact(min_rect, ui.id().with("win_min"), Sense::click())
        .on_hover_cursor(egui::CursorIcon::PointingHand);
    let close_resp = ui
        .interact(close_rect, ui.id().with("win_close"), Sense::click())
        .on_hover_cursor(egui::CursorIcon::PointingHand);

    if min_resp.hovered() {
        ui.painter()
            .rect_filled(min_rect, CornerRadius::same(6), BG_ELEVATED);
    }
    let min_col = if min_resp.hovered() {
        TEXT_PRIMARY
    } else {
        TEXT_MUTED
    };
    let mc = min_rect.center();
    ui.painter().line_segment(
        [pos2(mc.x - 4.5, mc.y + 0.5), pos2(mc.x + 4.5, mc.y + 0.5)],
        Stroke::new(1.4, min_col),
    );

    if close_resp.hovered() {
        ui.painter()
            .rect_filled(close_rect, CornerRadius::same(6), DANGER_SOFT);
    }
    let close_col = if close_resp.hovered() {
        DANGER_TEXT
    } else {
        TEXT_MUTED
    };
    let cc = close_rect.center();
    let d = 3.8;
    ui.painter().line_segment(
        [pos2(cc.x - d, cc.y - d), pos2(cc.x + d, cc.y + d)],
        Stroke::new(1.4, close_col),
    );
    ui.painter().line_segment(
        [pos2(cc.x + d, cc.y - d), pos2(cc.x - d, cc.y + d)],
        Stroke::new(1.4, close_col),
    );

    if min_resp.clicked() {
        on_minimize();
    }
    if close_resp.clicked() {
        on_close();
    }
}

/// Clean Vercel / Next.js style underline navigation strip (`38px` height).
pub fn underline_tabs<T: Copy + PartialEq>(
    ui: &mut Ui,
    id_salt: &str,
    current: &mut T,
    items: &[(T, &str)],
) -> bool {
    let mut changed = false;
    let total_w = ui.available_width();
    let h = 38.0;
    let (rect, _) = ui.allocate_exact_size(vec2(total_w, h), Sense::hover());

    // Bottom hairline across full window
    ui.painter().line_segment(
        [pos2(rect.left(), rect.bottom() - 0.5), pos2(rect.right(), rect.bottom() - 0.5)],
        Stroke::new(1.0, BORDER_HAIRLINE),
    );

    let mut x = rect.left() + 20.0;
    for (idx, &(val, label)) in items.iter().enumerate() {
        let selected = *current == val;
        let font = if selected {
            font_medium(13.0)
        } else {
            font_regular(13.0)
        };
        let measure = ui.painter().layout_no_wrap(label.to_string(), font.clone(), TEXT_PRIMARY);
        let tab_w = measure.size().x + 20.0;
        let tab_rect = Rect::from_min_size(pos2(x, rect.top()), vec2(tab_w, h));
        let resp = ui
            .interact(tab_rect, ui.id().with(id_salt).with(idx), Sense::click())
            .on_hover_cursor(egui::CursorIcon::PointingHand);

        let col = if selected {
            TEXT_PRIMARY
        } else if resp.hovered() {
            Color32::from_rgb(212, 212, 216)
        } else {
            TEXT_MUTED
        };
        let g = ui.painter().layout_no_wrap(label.to_string(), font, col);
        ui.painter().galley(
            pos2(tab_rect.center().x - g.size().x * 0.5, tab_rect.center().y - g.size().y * 0.5),
            g,
            col,
        );

        if selected {
            let line_rect = Rect::from_min_size(
                pos2(tab_rect.left() + 4.0, rect.bottom() - 2.0),
                vec2(tab_w - 8.0, 2.0),
            );
            ui.painter()
                .rect_filled(line_rect, CornerRadius::same(1), TEXT_PRIMARY);
        }

        if resp.clicked() && !selected {
            *current = val;
            changed = true;
        }
        x += tab_w + 6.0;
    }

    changed
}

/// Clean shadcn/ui card surface (`#111114`, `1px` `#222228` border, `12px` radius).
pub fn card(ui: &mut Ui, add_contents: impl FnOnce(&mut Ui)) {
    Frame::new()
        .fill(BG_CARD)
        .stroke(Stroke::new(1.0, BORDER_CARD))
        .corner_radius(CornerRadius::same(RADIUS_CARD))
        .inner_margin(Margin::symmetric(16, 14))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add_contents(ui);
        });
}

/// Crisp 1px zinc divider line.
pub fn hairline(ui: &mut Ui) {
    ui.add_space(6.0);
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 1.0), Sense::hover());
    ui.painter()
        .rect_filled(rect, CornerRadius::ZERO, BORDER_HAIRLINE);
    ui.add_space(6.0);
}

/// Uppercase muted section label (`MOTOR & DNS`, `SİSTEM`) — signature Linear/Vercel hierarchy.
pub fn section_label(ui: &mut Ui, text: &str) {
    ui.label(
        egui::RichText::new(text)
            .font(font_semibold(10.5))
            .color(TEXT_MUTED),
    );
    ui.add_space(4.0);
}

/// Signature shadcn/Vercel monochrome primary button (`#FAFAFA` bg, `#09090B` dark text).
pub fn primary_button(ui: &mut Ui, label: &str, width: f32, height: f32) -> Response {
    let (rect, resp) = ui
        .allocate_exact_size(vec2(width, height), Sense::click());
    let fill = if resp.hovered() {
        BTN_PRIMARY_HOVER
    } else {
        BTN_PRIMARY_BG
    };
    ui.painter()
        .rect_filled(rect, CornerRadius::same(RADIUS_CTRL), fill);
    let g = ui
        .painter()
        .layout_no_wrap(label.to_string(), font_semibold(13.0), BTN_PRIMARY_FG);
    ui.painter()
        .galley(rect.center() - g.size() * 0.5, g, BTN_PRIMARY_FG);
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Destructive-hover stop button (`#18181D` surface, subtle crimson border/text on hover).
pub fn stop_button(ui: &mut Ui, label: &str, width: f32, height: f32) -> Response {
    let (rect, resp) = ui.allocate_exact_size(vec2(width, height), Sense::click());
    let (fill, border, fg) = if resp.hovered() {
        (DANGER_SOFT, DANGER_BORDER, DANGER_TEXT)
    } else {
        (BG_ELEVATED, BORDER_STRONG, TEXT_PRIMARY)
    };
    ui.painter().rect(
        rect,
        CornerRadius::same(RADIUS_CTRL),
        fill,
        Stroke::new(1.0, border),
        StrokeKind::Inside,
    );
    let g = ui
        .painter()
        .layout_no_wrap(label.to_string(), font_semibold(13.0), fg);
    ui.painter().galley(rect.center() - g.size() * 0.5, g, fg);
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Clean shadcn outline / secondary button.
pub fn outline_button(ui: &mut Ui, label: &str, width: f32, height: f32) -> Response {
    let (rect, resp) = ui.allocate_exact_size(vec2(width, height), Sense::click());
    let fill = if resp.hovered() { BG_ELEVATED } else { BG_CARD };
    let border = if resp.hovered() {
        BORDER_STRONG
    } else {
        BORDER_CARD
    };
    let fg = if resp.hovered() {
        TEXT_PRIMARY
    } else {
        TEXT_SECONDARY
    };
    ui.painter().rect(
        rect,
        CornerRadius::same(RADIUS_CTRL),
        fill,
        Stroke::new(1.0, border),
        StrokeKind::Inside,
    );
    let g = ui
        .painter()
        .layout_no_wrap(label.to_string(), font_medium(12.5), fg);
    ui.painter().galley(rect.center() - g.size() * 0.5, g, fg);
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Interactive card row button (used for Diagnostics action row).
pub fn action_row_card(ui: &mut Ui, title: &str, desc: &str, badge_label: &str) -> Response {
    let total_w = ui.available_width();
    let h = 58.0;
    let (rect, resp) = ui.allocate_exact_size(vec2(total_w, h), Sense::click());

    let fill = if resp.hovered() {
        Color32::from_rgb(22, 22, 27)
    } else {
        BG_CARD
    };
    let border = if resp.hovered() {
        BORDER_STRONG
    } else {
        BORDER_CARD
    };
    let painter = ui.painter();
    painter.rect(
        rect,
        CornerRadius::same(RADIUS_CARD),
        fill,
        Stroke::new(1.0, border),
        StrokeKind::Inside,
    );

    let g_title = painter.layout_no_wrap(title.to_string(), font_medium(13.0), TEXT_PRIMARY);
    let g_desc = painter.layout_no_wrap(desc.to_string(), font_regular(11.5), TEXT_MUTED);
    let text_x = rect.left() + 16.0;
    let top_y = rect.center().y - (g_title.size().y + 2.0 + g_desc.size().y) * 0.5;
    painter.galley(pos2(text_x, top_y), g_title, TEXT_PRIMARY);
    painter.galley(pos2(text_x, top_y + 18.0), g_desc, TEXT_MUTED);

    // Right shadcn mini badge
    let g_b = painter.layout_no_wrap(badge_label.to_string(), font_medium(11.5), TEXT_PRIMARY);
    let b_rect = Rect::from_min_size(
        pos2(rect.right() - g_b.size().x - 32.0, rect.center().y - 13.0),
        vec2(g_b.size().x + 18.0, 26.0),
    );
    painter.rect(
        b_rect,
        CornerRadius::same(6),
        if resp.hovered() { BG_HOVER } else { BG_ELEVATED },
        Stroke::new(1.0, BORDER_STRONG),
        StrokeKind::Inside,
    );
    painter.galley(b_rect.center() - g_b.size() * 0.5, g_b, TEXT_PRIMARY);

    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// 3-card minimal left-aligned Vercel KPI grid.
pub fn kpi_cards_row(ui: &mut Ui, items: [(&str, String); 3]) {
    let total_w = ui.available_width();
    let gap = 10.0;
    let card_w = (total_w - gap * 2.0) / 3.0;
    let h = 68.0;
    let (row_rect, _) = ui.allocate_exact_size(vec2(total_w, h), Sense::hover());

    let painter = ui.painter();
    for (i, (label, value)) in items.into_iter().enumerate() {
        let cr = Rect::from_min_size(
            pos2(row_rect.left() + (card_w + gap) * (i as f32), row_rect.top()),
            vec2(card_w, h),
        );
        painter.rect(
            cr,
            CornerRadius::same(10),
            BG_CARD,
            Stroke::new(1.0, BORDER_CARD),
            StrokeKind::Inside,
        );

        let g_lbl = painter.layout_no_wrap(label.to_string(), font_regular(11.5), TEXT_MUTED);
        let g_val = painter.layout_no_wrap(value, font_semibold(19.0), TEXT_PRIMARY);
        painter.galley(pos2(cr.left() + 13.0, cr.top() + 11.0), g_lbl, TEXT_MUTED);
        painter.galley(pos2(cr.left() + 13.0, cr.top() + 31.0), g_val, TEXT_PRIMARY);
    }
}

/// Clean shadcn TabsList segmented control (`#0C0C0F` track, `#222229` active pill).
pub fn segmented_control<T: Copy + PartialEq>(
    ui: &mut Ui,
    id_salt: &str,
    height: f32,
    font_size: f32,
    current: &mut T,
    items: &[(T, &str)],
) -> bool {
    let mut changed = false;
    let total_w = ui.available_width();
    let (track_rect, _) = ui.allocate_exact_size(vec2(total_w, height), Sense::hover());

    ui.painter().rect(
        track_rect,
        CornerRadius::same(8),
        BG_TRACK,
        Stroke::new(1.0, BORDER_CARD),
        StrokeKind::Inside,
    );

    let pad = 3.0;
    let seg_w = (total_w - pad * 2.0) / (items.len() as f32);

    for (idx, &(val, label)) in items.iter().enumerate() {
        let seg_rect = Rect::from_min_size(
            pos2(track_rect.left() + pad + seg_w * (idx as f32), track_rect.top() + pad),
            vec2(seg_w, height - pad * 2.0),
        );
        let resp = ui
            .interact(seg_rect, ui.id().with(id_salt).with(idx), Sense::click())
            .on_hover_cursor(egui::CursorIcon::PointingHand);
        let selected = *current == val;

        if selected {
            ui.painter().rect(
                seg_rect,
                CornerRadius::same(6),
                BG_ELEVATED,
                Stroke::new(1.0, Color32::from_rgb(48, 48, 56)),
                StrokeKind::Inside,
            );
        } else if resp.hovered() {
            ui.painter()
                .rect_filled(seg_rect, CornerRadius::same(6), Color32::from_rgb(20, 20, 25));
        }

        let col = if selected {
            TEXT_PRIMARY
        } else if resp.hovered() {
            Color32::from_rgb(212, 212, 216)
        } else {
            TEXT_MUTED
        };
        let font = if selected {
            font_medium(font_size)
        } else {
            font_regular(font_size)
        };
        let g = ui.painter().layout_no_wrap(label.to_string(), font, col);
        ui.painter().galley(seg_rect.center() - g.size() * 0.5, g, col);

        if resp.clicked() && !selected {
            *current = val;
            changed = true;
        }
    }

    changed
}

/// Crisp shadcn Switch (`38×21`, pure white thumb, `#27272A` off / `#22C55E` on).
pub fn toggle_switch(ui: &mut Ui, on: &mut bool) -> Response {
    let desired = Vec2::new(38.0, 21.0);
    let (rect, mut response) = ui.allocate_exact_size(desired, Sense::click());
    if response.clicked() {
        *on = !*on;
        response.mark_changed();
    }

    if ui.is_rect_visible(rect) {
        let t = ui.ctx().animate_bool_responsive(response.id, *on);
        let radius = rect.height() * 0.5;
        let bg = lerp_color(Color32::from_rgb(39, 39, 44), EMERALD, t);
        let border = if response.hovered() {
            lerp_color(Color32::from_rgb(72, 72, 82), EMERALD, t)
        } else {
            bg
        };

        ui.painter().rect(
            rect,
            CornerRadius::same(radius as u8),
            bg,
            Stroke::new(1.0, border),
            StrokeKind::Inside,
        );

        let knob_x = egui::lerp((rect.left() + radius)..=(rect.right() - radius), t);
        ui.painter()
            .circle_filled(pos2(knob_x, rect.center().y), radius - 2.6, Color32::WHITE);
    }

    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Pixel-exact setting row (zero overlap, right-anchored control).
pub fn setting_row(
    ui: &mut Ui,
    label: &str,
    desc: &str,
    control_width: f32,
    control: impl FnOnce(&mut Ui),
) {
    let total_w = ui.available_width();
    let row_h = if desc.is_empty() { 32.0 } else { 38.0 };
    let (row_rect, _) = ui.allocate_exact_size(vec2(total_w, row_h), Sense::hover());

    let left_w = (total_w - control_width - 12.0).max(40.0);
    let painter = ui
        .painter()
        .with_clip_rect(Rect::from_min_size(row_rect.min, vec2(left_w, row_h)));

    if desc.is_empty() {
        let g = painter.layout_no_wrap(label.to_string(), font_medium(13.0), TEXT_PRIMARY);
        painter.galley(
            pos2(row_rect.left(), row_rect.center().y - g.size().y * 0.5),
            g,
            TEXT_PRIMARY,
        );
    } else {
        let g_title = painter.layout_no_wrap(label.to_string(), font_medium(13.0), TEXT_PRIMARY);
        let g_desc = painter.layout_no_wrap(desc.to_string(), font_regular(11.3), TEXT_MUTED);
        let top_y = row_rect.center().y - (g_title.size().y + 2.0 + g_desc.size().y) * 0.5;
        painter.galley(pos2(row_rect.left(), top_y), g_title, TEXT_PRIMARY);
        painter.galley(pos2(row_rect.left(), top_y + 18.0), g_desc, TEXT_MUTED);
    }

    let ctrl_rect = Rect::from_min_size(
        pos2(row_rect.right() - control_width, row_rect.top()),
        vec2(control_width, row_h),
    );
    let mut child_ui = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(ctrl_rect)
            .layout(Layout::right_to_left(Align::Center)),
    );
    control(&mut child_ui);
}

/// Clean shadcn input box (`34px` height, `#0C0C0F` fill, crisp border).
pub fn styled_input(ui: &mut Ui, value: &mut String, hint: &str, width: f32) -> Response {
    let mut resp_out = None;
    Frame::new()
        .fill(BG_INPUT)
        .stroke(Stroke::new(1.0, BORDER_CARD))
        .corner_radius(CornerRadius::same(RADIUS_CTRL))
        .inner_margin(Margin::symmetric(10, 8))
        .show(ui, |ui| {
            let edit = egui::TextEdit::singleline(value)
                .frame(false)
                .font(font_regular(12.5))
                .hint_text(egui::RichText::new(hint).color(TEXT_MUTED))
                .desired_width((width - 22.0).max(40.0));
            resp_out = Some(ui.add(edit));
        });
    resp_out.unwrap()
}

/// Clean shadcn selectable option chip (active = crisp monochrome `#FAFAFA` fill + `#09090B` text).
pub fn choice_chip(ui: &mut Ui, label: &str, selected: bool) -> Response {
    let font = if selected {
        font_semibold(11.5)
    } else {
        font_regular(11.5)
    };
    let g_m = ui
        .painter()
        .layout_no_wrap(label.to_string(), font.clone(), TEXT_PRIMARY);
    let desired = vec2(g_m.size().x + 18.0, 27.0);
    let (rect, resp) = ui.allocate_exact_size(desired, Sense::click());

    let (fill, stroke, fg) = if selected {
        (BTN_PRIMARY_BG, Stroke::new(1.0, BTN_PRIMARY_BG), BTN_PRIMARY_FG)
    } else if resp.hovered() {
        (BG_HOVER, Stroke::new(1.0, BORDER_STRONG), TEXT_PRIMARY)
    } else {
        (BG_ELEVATED, Stroke::new(1.0, BORDER_CARD), TEXT_SECONDARY)
    };

    ui.painter()
        .rect(rect, CornerRadius::same(7), fill, stroke, StrokeKind::Inside);
    let g = ui.painter().layout_no_wrap(label.to_string(), font, fg);
    ui.painter().galley(rect.center() - g.size() * 0.5, g, fg);
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Clean shadcn `rounded-md` removable domain badge (`discord.com  ×`).
pub fn domain_badge(ui: &mut Ui, label: &str) -> bool {
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_string(), font_mono(11.5), TEXT_PRIMARY);
    let desired = vec2(galley.size().x + 32.0, 27.0);
    let (rect, resp) = ui.allocate_exact_size(desired, Sense::click());

    let fill = if resp.hovered() { BG_HOVER } else { BG_ELEVATED };
    let border = if resp.hovered() {
        BORDER_STRONG
    } else {
        BORDER_CARD
    };
    ui.painter().rect(
        rect,
        CornerRadius::same(7),
        fill,
        Stroke::new(1.0, border),
        StrokeKind::Inside,
    );
    ui.painter().galley(
        pos2(rect.left() + 10.0, rect.center().y - galley.size().y * 0.5),
        galley,
        TEXT_PRIMARY,
    );

    let xc = pos2(rect.right() - 11.0, rect.center().y);
    let x_col = if resp.hovered() { DANGER_TEXT } else { TEXT_MUTED };
    let d = 2.8;
    ui.painter().line_segment(
        [pos2(xc.x - d, xc.y - d), pos2(xc.x + d, xc.y + d)],
        Stroke::new(1.3, x_col),
    );
    ui.painter().line_segment(
        [pos2(xc.x + d, xc.y - d), pos2(xc.x - d, xc.y + d)],
        Stroke::new(1.3, x_col),
    );

    resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked()
}

/// Compact semantic status badge (`OK` / `ENGEL`).
pub fn status_tag(ui: &mut Ui, text: &str, fg: Color32, bg: Color32) {
    let g = ui
        .painter()
        .layout_no_wrap(text.to_string(), font_semibold(9.8), fg);
    let (rect, _) = ui.allocate_exact_size(vec2(g.size().x + 12.0, 19.0), Sense::hover());
    ui.painter().rect_filled(rect, CornerRadius::same(5), bg);
    ui.painter().galley(rect.center() - g.size() * 0.5, g, fg);
}

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

pub fn format_uptime(secs: u64) -> String {
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    format!("{h:02}:{m:02}:{s:02}")
}

fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let mix = |x: u8, y: u8| -> u8 { (x as f32 + (y as f32 - x as f32) * t).round() as u8 };
    Color32::from_rgba_unmultiplied(
        mix(a.r(), b.r()),
        mix(a.g(), b.g()),
        mix(a.b(), b.b()),
        mix(a.a(), b.a()),
    )
}
