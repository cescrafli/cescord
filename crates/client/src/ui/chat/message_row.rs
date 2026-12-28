use crate::ui::cache::UiCaches;
use crate::ui::icons::{
    draw_edit_icon, draw_pin_icon, draw_reply_icon, draw_trash_icon, icon_button,
};
use crate::ui::mascot::draw_duck_avatar_with_status;
use crate::ui::theme::{
    ACCENT_BLURPLE, ACCENT_DUCK_GOLD, ACCENT_QUANTUM, BG_FLOATING, BG_SECONDARY, STATUS_DND,
    STATUS_IDLE, TEXT_MUTED, TEXT_NORMAL, TEXT_PRIMARY,
};
use cescord_client_core::core::state::DecryptedChatMessage;
use cescord_proto::{
    ChannelId, ControlClientFrame, MessageId, ReactionKind, Role, UserId, UserProfile,
};
use egui::{Button, Color32, Frame, Pos2, Rect, RichText, Sense, Stroke, Vec2, WidgetText};
use std::collections::HashMap;
use std::sync::Arc;

#[derive(Default)]
pub struct RowActions {
    pub open_profile: Option<UserId>,
    pub reply_to: Option<MessageId>,
    pub save_edit: Option<(MessageId, String)>,
    pub download_hashes: Vec<[u8; 32]>,
    pub save_file_now: Option<(String, cescord_client_core::Zeroizing<Vec<u8>>)>,
    pub request_save_download: Option<[u8; 32]>,
    pub frames: Vec<ControlClientFrame>,
}

#[allow(clippy::too_many_arguments)]
pub fn render_message_row(
    me: &UserProfile,
    sender_role: Option<Role>,
    file_downloads: &HashMap<[u8; 32], (String, cescord_client_core::Zeroizing<Vec<u8>>)>,
    editing_message: &mut Option<(ChannelId, MessageId)>,
    editing_draft: &mut String,
    caches: &mut UiCaches,
    ui: &mut egui::Ui,
    ch_id: u64,
    msg: &DecryptedChatMessage,
    reply_preview: Option<&str>,
    grouped: bool,
    actions: &mut RowActions,
) {
    let row_resp = Frame::NONE
        .inner_margin(egui::Margin::symmetric(16, if grouped { 2 } else { 6 }))
        .show(ui, |ui| {
            let row_rect = ui.max_rect();
            let bar_w = 248.0;
            let bar_rect_est = Rect::from_min_size(
                Pos2::new(
                    (row_rect.right() - bar_w - 6.0).max(row_rect.left() + 40.0),
                    row_rect.top() + 2.0,
                ),
                Vec2::new(bar_w, 26.0),
            );
            let row_hovered =
                ui.rect_contains_pointer(row_rect) || ui.rect_contains_pointer(bar_rect_est);
            if row_hovered {
                ui.painter().rect_filled(
                    row_rect.expand2(Vec2::new(0.0, 1.0)),
                    0.0,
                    Color32::from_rgb(46, 48, 53),
                );
            }

            if let Some(target_preview) = reply_preview {
                ui.horizontal(|ui| {
                    let (spine_r, _) =
                        ui.allocate_exact_size(Vec2::new(44.0, 14.0), Sense::hover());
                    let s = Stroke::new(1.5, Color32::from_rgb(100, 105, 114));
                    let p = ui.painter();
                    let mid_x = spine_r.center().x + 4.0;
                    p.line_segment(
                        [
                            Pos2::new(mid_x, spine_r.bottom()),
                            Pos2::new(mid_x, spine_r.center().y),
                        ],
                        s,
                    );
                    p.line_segment(
                        [
                            Pos2::new(mid_x, spine_r.center().y),
                            Pos2::new(spine_r.right() - 2.0, spine_r.center().y),
                        ],
                        s,
                    );
                    ui.label(RichText::new(target_preview).size(11.5).color(TEXT_MUTED));
                });
            }

            ui.horizontal_top(|ui| {
                if grouped {
                    let (gr, _) = ui.allocate_exact_size(Vec2::new(50.0, 18.0), Sense::hover());
                    if row_hovered {
                        ui.painter().text(
                            gr.center(),
                            egui::Align2::CENTER_CENTER,
                            format_local_hhmm(msg.timestamp_unix_ms).as_ref(),
                            egui::FontId::proportional(10.5),
                            TEXT_MUTED,
                        );
                    }
                } else {
                    let (av_r, av_resp) =
                        ui.allocate_exact_size(Vec2::new(50.0, 40.0), Sense::click());
                    draw_duck_avatar_with_status(
                        ui.painter(),
                        Pos2::new(av_r.left() + 20.0, av_r.top() + 20.0),
                        18.0,
                        msg.sender_color,
                        0.0,
                        false,
                        msg.sender_id == 0,
                        None,
                    );
                    if av_resp.clicked() && msg.sender_id != 0 {
                        actions.open_profile = Some(msg.sender_id);
                    }
                }

                ui.vertical(|ui| {
                    if !grouped {
                        ui.horizontal(|ui| {
                            let name_resp = ui.add(
                                Button::new(
                                    RichText::new(&msg.sender_name).strong().size(14.5).color(
                                        if msg.sender_id == 0 {
                                            ACCENT_QUANTUM
                                        } else {
                                            ACCENT_DUCK_GOLD
                                        },
                                    ),
                                )
                                .frame(false),
                            );
                            if name_resp.clicked() && msg.sender_id != 0 {
                                actions.open_profile = Some(msg.sender_id);
                            }
                            if msg.sender_id == 0 {
                                Frame::NONE
                                    .fill(ACCENT_BLURPLE)
                                    .corner_radius(3.0)
                                    .inner_margin(egui::Margin::symmetric(4, 1))
                                    .show(ui, |ui| {
                                        ui.label(
                                            RichText::new("SYSTEM")
                                                .size(9.5)
                                                .strong()
                                                .color(Color32::WHITE),
                                        );
                                    });
                            }
                            ui.label(
                                RichText::new(
                                    format_local_timestamp(msg.timestamp_unix_ms).as_ref(),
                                )
                                .size(11.0)
                                .color(TEXT_MUTED),
                            );
                            if msg.pinned {
                                ui.label(
                                    RichText::new("PINNED").size(10.0).color(ACCENT_DUCK_GOLD),
                                );
                            }
                        });
                    }

                    if let Some(ref lock_err) = msg.locked_notice {
                        ui.label(
                            RichText::new(lock_err)
                                .italics()
                                .size(12.5)
                                .color(STATUS_IDLE),
                        );
                    } else if *editing_message == Some((ch_id, msg.id)) {
                        let edit_id = ui.make_persistent_id(("inline_edit", ch_id, msg.id));
                        let had_focus = ui.ctx().memory(|m| m.has_focus(edit_id));
                        let enter_save = had_focus
                            && ui.ctx().input_mut(|i| {
                                i.consume_key(egui::Modifiers::NONE, egui::Key::Enter)
                            });
                        ui.vertical(|ui| {
                            ui.add(
                                egui::TextEdit::multiline(editing_draft)
                                    .id(edit_id)
                                    .desired_rows(2)
                                    .desired_width((ui.available_width() - 40.0).max(200.0)),
                            );
                            ui.horizontal(|ui| {
                                if ui.small_button("Save").clicked() || enter_save {
                                    actions.save_edit = Some((msg.id, editing_draft.clone()));
                                }
                                if ui.small_button("Cancel").clicked() {
                                    *editing_message = None;
                                    editing_draft.clear();
                                }
                                ui.label(
                                    RichText::new("Enter to save • Shift+Enter for newline")
                                        .size(10.0)
                                        .color(TEXT_MUTED),
                                );
                            });
                        });
                    } else if !msg.body.is_empty() {
                        let job = caches.markdown_job(msg.id, &msg.body, 14.5);
                        ui.horizontal_wrapped(|ui| {
                            ui.label(WidgetText::LayoutJob(Arc::clone(&job)));
                            if msg.edited_at_ms.is_some() {
                                ui.label(RichText::new("(edited)").size(10.5).color(TEXT_MUTED));
                            }
                        });
                    }

                    if let Some(ref att) = msg.attachment {
                        let hash = att.meta.hash;
                        if att.meta.mime.starts_with("image/") {
                            if let Some(tex) = caches.get_image(&hash) {
                                let sz = tex.resolution_vec2();
                                let scale = (320.0 / sz.x.max(1.0)).min(1.0);
                                ui.add_space(4.0);
                                ui.image((tex.id(), sz * scale));
                            } else {
                                actions.download_hashes.push(hash);
                            }
                        }
                        ui.add_space(2.0);
                        Frame::NONE
                            .fill(BG_SECONDARY)
                            .corner_radius(6.0)
                            .inner_margin(8.0)
                            .stroke(Stroke::new(1.0, Color32::from_rgb(56, 58, 64)))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(&att.meta.filename)
                                            .strong()
                                            .size(12.5)
                                            .color(TEXT_PRIMARY),
                                    );
                                    ui.label(
                                        RichText::new(format!("{} B (E2EE)", att.meta.size_bytes))
                                            .size(11.0)
                                            .color(TEXT_MUTED),
                                    );
                                    if ui.small_button("Save").clicked() {
                                        if let Some((fname, data)) = file_downloads.get(&hash) {
                                            actions.save_file_now =
                                                Some((fname.clone(), data.clone()));
                                        } else {
                                            actions.request_save_download = Some(hash);
                                        }
                                    }
                                });
                            });
                    }

                    if !msg.reactions.is_empty() {
                        ui.add_space(3.0);
                        ui.horizontal(|ui| {
                            for rc in &msg.reactions {
                                let active = rc.users.contains(&me.id);
                                let resp = ui.add(
                                    Button::new(
                                        RichText::new(format!(
                                            "{} {}",
                                            rc.kind.badge(),
                                            rc.users.len()
                                        ))
                                        .size(11.5)
                                        .color(if active { Color32::WHITE } else { TEXT_NORMAL }),
                                    )
                                    .corner_radius(6.0)
                                    .fill(if active {
                                        ACCENT_BLURPLE.linear_multiply(0.45)
                                    } else {
                                        BG_SECONDARY
                                    }),
                                );
                                if resp.clicked() {
                                    actions.frames.push(ControlClientFrame::ToggleReaction {
                                        channel_id: ch_id,
                                        message_id: msg.id,
                                        kind: rc.kind,
                                    });
                                }
                            }
                        });
                    }
                });
            });

            (row_hovered, bar_rect_est)
        });

    if row_resp.inner.0 {
        let bar_pos = row_resp.inner.1.min;
        egui::Area::new(ui.scope_id().with(("hover_bar", msg.id)))
            .order(egui::Order::Foreground)
            .fixed_pos(bar_pos)
            .show(ui.ctx(), |ui| {
                Frame::NONE
                    .fill(BG_FLOATING)
                    .corner_radius(6.0)
                    .inner_margin(egui::Margin::symmetric(4, 2))
                    .stroke(Stroke::new(1.0, Color32::from_rgb(56, 58, 64)))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 2.0;
                            for (short_label, kind) in [
                                ("Qk", ReactionKind::Quack),
                                ("Haha", ReactionKind::Laugh),
                                ("Zzz", ReactionKind::Sleep),
                                ("Fire", ReactionKind::Fire),
                            ] {
                                if ui
                                    .small_button(short_label)
                                    .on_hover_text(kind.badge())
                                    .clicked()
                                {
                                    actions.frames.push(ControlClientFrame::ToggleReaction {
                                        channel_id: ch_id,
                                        message_id: msg.id,
                                        kind,
                                    });
                                }
                            }
                            if icon_button(
                                ui,
                                Vec2::splat(22.0),
                                None,
                                "Reply",
                                draw_reply_icon,
                                TEXT_MUTED,
                                TEXT_PRIMARY,
                            )
                            .clicked()
                            {
                                actions.reply_to = Some(msg.id);
                            }
                            if icon_button(
                                ui,
                                Vec2::splat(22.0),
                                None,
                                if msg.pinned { "Unpin" } else { "Pin" },
                                draw_pin_icon,
                                if msg.pinned {
                                    ACCENT_DUCK_GOLD
                                } else {
                                    TEXT_MUTED
                                },
                                TEXT_PRIMARY,
                            )
                            .clicked()
                            {
                                actions.frames.push(ControlClientFrame::TogglePinMessage {
                                    channel_id: ch_id,
                                    message_id: msg.id,
                                });
                            }
                            if msg.sender_id == me.id
                                && msg.locked_notice.is_none()
                                && icon_button(
                                    ui,
                                    Vec2::splat(22.0),
                                    None,
                                    "Edit",
                                    draw_edit_icon,
                                    TEXT_MUTED,
                                    TEXT_PRIMARY,
                                )
                                .clicked()
                            {
                                *editing_message = Some((ch_id, msg.id));
                                *editing_draft = msg.body.clone();
                            }
                            let can_delete = msg.sender_id == me.id
                                || me.role == cescord_proto::Role::Owner
                                || (me.role == cescord_proto::Role::Moderator
                                    && msg.sender_id != 0
                                    && sender_role.is_none_or(|r| me.role.can_moderate_target(r)));
                            if can_delete
                                && icon_button(
                                    ui,
                                    Vec2::splat(22.0),
                                    None,
                                    "Delete",
                                    draw_trash_icon,
                                    TEXT_MUTED,
                                    STATUS_DND,
                                )
                                .clicked()
                            {
                                actions.frames.push(ControlClientFrame::DeleteMessage {
                                    channel_id: ch_id,
                                    message_id: msg.id,
                                });
                            }
                        });
                    });
            });
    }
}

fn local_calendar(unix_ms: u64) -> Option<(i32, i32, i32, i32, i32)> {
    use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};
    use windows_sys::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};

    // Convert Unix epoch milliseconds to Win32 100ns FILETIME ticks (since 1601-01-01).
    let ft_ticks = unix_ms
        .saturating_add(11_644_473_600_000)
        .saturating_mul(10_000);
    let ft = FILETIME {
        dwLowDateTime: ft_ticks as u32,
        dwHighDateTime: (ft_ticks >> 32) as u32,
    };
    let mut utc_st = SYSTEMTIME {
        wYear: 0,
        wMonth: 0,
        wDayOfWeek: 0,
        wDay: 0,
        wHour: 0,
        wMinute: 0,
        wSecond: 0,
        wMilliseconds: 0,
    };
    let mut local_st = utc_st;
    // SAFETY: Standard Win32 kernel32 calendar APIs writing into initialized stack `SYSTEMTIME` structs.
    let ok = unsafe {
        FileTimeToSystemTime(&ft, &mut utc_st) != 0
            && SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc_st, &mut local_st) != 0
    };
    ok.then_some((
        local_st.wYear as i32,
        local_st.wMonth as i32,
        local_st.wDay as i32,
        local_st.wHour as i32,
        local_st.wMinute as i32,
    ))
}

fn current_tz_bias_mins() -> i32 {
    use windows_sys::Win32::System::Time::{GetTimeZoneInformation, TIME_ZONE_INFORMATION};
    // SAFETY: Standard Win32 call filling an initialized `TIME_ZONE_INFORMATION` struct.
    unsafe {
        let mut info: TIME_ZONE_INFORMATION = std::mem::zeroed();
        let state = GetTimeZoneInformation(&mut info);
        match state {
            1 => info.Bias + info.StandardBias,
            2 => info.Bias + info.DaylightBias,
            _ => info.Bias,
        }
    }
}

fn cached_local_timestamps(unix_ms: u64) -> (Arc<str>, Arc<str>) {
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::time::{Duration, Instant};
    struct TzState {
        last_check: Instant,
        bias_mins: i32,
        map: HashMap<u64, (Arc<str>, Arc<str>)>,
    }
    thread_local! {
        static TS_CACHE: RefCell<TzState> = RefCell::new(TzState {
            last_check: Instant::now() - Duration::from_secs(60),
            bias_mins: 0,
            map: HashMap::new(),
        });
    }
    let minute_bucket = unix_ms / 60_000;
    TS_CACHE.with(|cell| {
        let mut state = cell.borrow_mut();
        if state.last_check.elapsed() >= Duration::from_secs(30) {
            let bias = current_tz_bias_mins();
            if bias != state.bias_mins {
                state.bias_mins = bias;
                state.map.clear();
            }
            state.last_check = Instant::now();
        }
        if let Some(hit) = state.map.get(&minute_bucket) {
            return (Arc::clone(&hit.0), Arc::clone(&hit.1));
        }
        if state.map.len() >= 512 {
            state.map.clear();
        }
        let pair: (Arc<str>, Arc<str>) = if let Some((y, mo, d, h, m)) = local_calendar(unix_ms) {
            (
                Arc::from(format!("{h:02}:{m:02}")),
                Arc::from(format!("{d:02}/{mo:02}/{y:04} {h:02}:{m:02}")),
            )
        } else {
            let secs = (unix_ms / 1000) % 86_400;
            let utc: Arc<str> = Arc::from(format!(
                "{:02}:{:02} UTC",
                secs / 3_600,
                (secs % 3_600) / 60
            ));
            (Arc::clone(&utc), utc)
        };
        state
            .map
            .insert(minute_bucket, (Arc::clone(&pair.0), Arc::clone(&pair.1)));
        pair
    })
}

fn format_local_hhmm(unix_ms: u64) -> Arc<str> {
    cached_local_timestamps(unix_ms).0
}

fn format_local_timestamp(unix_ms: u64) -> Arc<str> {
    cached_local_timestamps(unix_ms).1
}
