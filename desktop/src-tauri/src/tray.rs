//! Menu bar / system tray icon: a quick way back to the window, and a count
//! of what needs attention when alerts are on.

use std::collections::HashMap;

use tauri::{
    AppHandle,
    menu::{Menu, MenuItem, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
};

use crate::{alerts::Status, servers::Server};

const ID: &str = "tracelume";

pub fn create(app: &AppHandle) -> tauri::Result<()> {
    let menu = Menu::with_items(
        app,
        &[
            &MenuItem::with_id(app, "show", "Show Tracelume", true, None::<&str>)?,
            &MenuItem::with_id(app, "go-findings", "Findings", true, None::<&str>)?,
            &MenuItem::with_id(app, "go-actions", "Actions", true, None::<&str>)?,
            &PredefinedMenuItem::separator(app)?,
            &MenuItem::with_id(app, "switch", "Switch Server…", true, None::<&str>)?,
            &PredefinedMenuItem::separator(app)?,
            &MenuItem::with_id(app, "quit", "Quit Tracelume", true, None::<&str>)?,
        ],
    )?;
    let mut b = TrayIconBuilder::with_id(ID)
        .tooltip("Tracelume")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, e| crate::on_menu(app, e.id().as_ref()))
        .on_tray_icon_event(|tray, e| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = e {
                crate::show_window(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        b = b.icon(icon.clone());
    }
    b.build(app)?;
    Ok(())
}

/// Tooltip lines per server, and a count next to the icon (macOS, Linux).
pub fn update(app: &AppHandle, servers: &[Server], statuses: &HashMap<String, Status>) {
    let Some(tray) = app.tray_by_id(ID) else { return };
    let mut lines = vec![];
    let mut total = 0;
    for s in servers {
        let Some(st) = statuses.get(&s.id) else { continue };
        if let Some(err) = &st.error {
            lines.push(format!("{}: alerts paused — {err}", s.name));
            continue;
        }
        total += st.open + st.pending;
        let more = if st.open_more { "+" } else { "" };
        let mut parts = vec![format!("{}{more} open ({}+)", st.open, s.alert_level)];
        if st.pending > 0 {
            parts.push(format!("{} awaiting approval", st.pending));
        }
        lines.push(format!("{}: {}", s.name, parts.join(", ")));
    }
    let tip = if lines.is_empty() { "Tracelume".to_string() } else { format!("Tracelume\n{}", lines.join("\n")) };
    tray.set_tooltip(Some(tip)).ok();
    tray.set_title(if total > 0 { Some(total.to_string()) } else { None }).ok();
}
