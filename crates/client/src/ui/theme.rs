use egui::{Color32, CornerRadius, FontData, FontDefinitions, FontFamily, Pos2, Rect};

pub const BG_TERTIARY: Color32 = Color32::from_rgb(30, 31, 34);
pub const BG_SECONDARY: Color32 = Color32::from_rgb(43, 45, 49);
pub const BG_DOCK: Color32 = Color32::from_rgb(35, 36, 40);
pub const BG_PRIMARY: Color32 = Color32::from_rgb(49, 51, 56);
pub const BG_COMPOSER: Color32 = Color32::from_rgb(56, 58, 64);
pub const BG_MODIFIER_HOVER: Color32 = Color32::from_rgb(53, 55, 60);
pub const BG_MODIFIER_SELECTED: Color32 = Color32::from_rgb(64, 66, 73);
pub const BG_FLOATING: Color32 = Color32::from_rgb(17, 18, 20);
pub const BORDER_SUBTLE: Color32 = Color32::from_rgb(38, 40, 44);
pub const BORDER_HEADER: Color32 = Color32::from_rgb(31, 32, 35);

pub const ACCENT_BLURPLE: Color32 = Color32::from_rgb(88, 101, 242);
pub const ACCENT_BLURPLE_HOVER: Color32 = Color32::from_rgb(71, 82, 196);
pub const ACCENT_DUCK_GOLD: Color32 = Color32::from_rgb(245, 183, 49);
pub const ACCENT_QUANTUM: Color32 = Color32::from_rgb(61, 214, 208);

pub const STATUS_ONLINE: Color32 = Color32::from_rgb(35, 165, 90);
pub const STATUS_IDLE: Color32 = Color32::from_rgb(240, 178, 50);
pub const STATUS_DND: Color32 = Color32::from_rgb(242, 63, 67);
pub const STATUS_OFFLINE: Color32 = Color32::from_rgb(128, 132, 142);

pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(242, 243, 245);
pub const TEXT_NORMAL: Color32 = Color32::from_rgb(219, 222, 225);
pub const TEXT_MUTED: Color32 = Color32::from_rgb(148, 155, 164);
pub const TEXT_CHANNEL: Color32 = Color32::from_rgb(128, 132, 142);
pub const TEXT_LINK: Color32 = Color32::from_rgb(0, 168, 252);

pub const BOLD_FONT_FAMILY: &str = "CesCordBold";

pub fn apply_cescord_theme(ctx: &egui::Context) {
    install_bold_font(ctx);

    let mut style = (*ctx.global_style()).clone();
    style.spacing.item_spacing = egui::vec2(6.0, 4.0);
    style.spacing.button_padding = egui::vec2(8.0, 5.0);
    style.spacing.scroll.bar_width = 6.0;
    style.spacing.scroll.bar_inner_margin = 2.0;

    let mut v = egui::Visuals::dark();
    v.panel_fill = BG_PRIMARY;
    v.window_fill = BG_FLOATING;
    v.extreme_bg_color = BG_TERTIARY;
    v.faint_bg_color = BG_SECONDARY;
    v.selection.bg_fill = ACCENT_BLURPLE;
    v.selection.stroke = egui::Stroke::new(1.0, TEXT_PRIMARY);

    v.widgets.noninteractive.bg_fill = BG_SECONDARY;
    v.widgets.noninteractive.fg_stroke = egui::Stroke::new(1.0, TEXT_NORMAL);
    v.widgets.noninteractive.corner_radius = CornerRadius::same(6);

    v.widgets.inactive.bg_fill = BG_COMPOSER;
    v.widgets.inactive.fg_stroke = egui::Stroke::new(1.0, TEXT_NORMAL);
    v.widgets.inactive.corner_radius = CornerRadius::same(6);

    v.widgets.hovered.bg_fill = BG_MODIFIER_HOVER;
    v.widgets.hovered.fg_stroke = egui::Stroke::new(1.0, TEXT_PRIMARY);
    v.widgets.hovered.corner_radius = CornerRadius::same(6);

    v.widgets.active.bg_fill = BG_MODIFIER_SELECTED;
    v.widgets.active.fg_stroke = egui::Stroke::new(1.0, TEXT_PRIMARY);
    v.widgets.active.corner_radius = CornerRadius::same(6);

    v.window_corner_radius = CornerRadius::same(10);
    v.window_stroke = egui::Stroke::new(1.0, Color32::from_rgb(45, 48, 54));
    v.popup_shadow = egui::epaint::Shadow {
        offset: [0, 6],
        blur: 16,
        spread: 0,
        color: Color32::from_black_alpha(120),
    };

    style.visuals = v;
    ctx.set_global_style(style);
}

fn install_bold_font(ctx: &egui::Context) {
    let windir = std::env::var_os("WINDIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"));
    let fonts_dir = windir.join("Fonts");
    let candidates = [
        fonts_dir.join("segoeuib.ttf"),
        fonts_dir.join("arialbd.ttf"),
    ];

    let mut fonts = FontDefinitions::default();
    let mut bold_chain = Vec::new();
    for path in candidates {
        if let Ok(bytes) = std::fs::read(path) {
            fonts.font_data.insert(
                "cescord_bold_ttf".into(),
                FontData::from_owned(bytes).into(),
            );
            bold_chain.push("cescord_bold_ttf".into());
            break;
        }
    }
    if let Some(prop_list) = fonts.families.get(&FontFamily::Proportional) {
        bold_chain.extend(prop_list.iter().cloned());
    }
    fonts
        .families
        .insert(FontFamily::Name(BOLD_FONT_FAMILY.into()), bold_chain);
    ctx.set_fonts(fonts);
}

/// Paints single-line text strictly clipped inside `clip_rect` so long labels never overflow adjacent icons.
pub fn paint_clipped_text(
    painter: &egui::Painter,
    clip_rect: Rect,
    pos: Pos2,
    align: egui::Align2,
    text: &str,
    font_id: egui::FontId,
    color: Color32,
) {
    painter
        .with_clip_rect(clip_rect)
        .text(pos, align, text, font_id, color);
}

#[cfg(windows)]
pub fn current_process_ram_mb() -> f64 {
    use std::mem::{size_of, zeroed};
    use windows_sys::Win32::System::ProcessStatus::{
        K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    unsafe {
        let mut pmc: PROCESS_MEMORY_COUNTERS = zeroed();
        pmc.cb = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        if K32GetProcessMemoryInfo(GetCurrentProcess(), &mut pmc, pmc.cb) != 0 {
            return pmc.WorkingSetSize as f64 / (1024.0 * 1024.0);
        }
    }
    0.0
}

#[cfg(not(windows))]
compile_error!("CesCord desktop client currently targets Windows exclusively.");
