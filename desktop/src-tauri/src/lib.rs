//! Tracelume desktop: a native window around a Tracelume server's web UI.
//!
//! The window starts on a bundled connect page (the only page allowed to call
//! the commands below), then navigates to the chosen server. The server's own
//! pages run as a remote origin: they sign in with the server's session cookie
//! like a browser tab would, and have no access to the app's commands.

mod servers;

use std::{path::PathBuf, sync::Mutex};

use serde::Serialize;
use servers::{Health, Server, Store};
use tauri::{
    AppHandle, Manager, State, Url, WebviewUrl, WebviewWindow, WebviewWindowBuilder,
    menu::{Menu, MenuItem, PredefinedMenuItem, Submenu},
    webview::NewWindowResponse,
};
use tauri_plugin_opener::OpenerExt;

const MAIN: &str = "main";

/// Pages of the server's UI reachable from the Go menu: (menu id, label, path, shortcut).
const PAGES: &[(&str, &str, &str, &str)] = &[
    ("go-findings", "Findings", "/findings", "CmdOrCtrl+1"),
    ("go-incidents", "Incidents", "/incidents", "CmdOrCtrl+2"),
    ("go-actions", "Actions", "/actions", "CmdOrCtrl+3"),
    ("go-logs", "Logs", "/logs", "CmdOrCtrl+4"),
    ("go-traces", "Traces", "/traces", "CmdOrCtrl+5"),
    ("go-ask", "Ask", "/ask", "CmdOrCtrl+6"),
];

pub struct AppState {
    store_path: PathBuf,
    store: Mutex<Store>,
    /// The server shown in the main window, if any.
    current: Mutex<Option<Server>>,
    /// The connect page's URL, which differs per platform and in development.
    home: Mutex<Option<Url>>,
}

impl AppState {
    fn save(&self, store: &Store) -> Result<(), String> {
        store.save(&self.store_path).map_err(|e| format!("could not save the server list: {e}"))
    }

    pub fn current(&self) -> Option<Server> {
        self.current.lock().unwrap().clone()
    }
}

#[derive(Serialize)]
struct ServerList {
    servers: Vec<Server>,
    last: Option<String>,
    reopen_last: bool,
}

#[tauri::command]
fn list_servers(state: State<'_, AppState>) -> ServerList {
    let s = state.store.lock().unwrap();
    ServerList { servers: s.servers.clone(), last: s.last.clone(), reopen_last: s.reopen_last }
}

#[tauri::command]
fn add_server(state: State<'_, AppState>, name: String, url: String) -> Result<Server, String> {
    let mut s = state.store.lock().unwrap();
    let server = s.add(&name, &url).map_err(|e| e.to_string())?;
    state.save(&s)?;
    Ok(server)
}

#[tauri::command]
fn remove_server(state: State<'_, AppState>, id: String) -> Result<(), String> {
    let mut s = state.store.lock().unwrap();
    s.remove(&id);
    state.save(&s)
}

#[tauri::command]
fn set_reopen_last(state: State<'_, AppState>, on: bool) -> Result<(), String> {
    let mut s = state.store.lock().unwrap();
    s.reopen_last = on;
    state.save(&s)
}

#[tauri::command]
async fn check_server(url: String) -> Result<Health, String> {
    servers::check(&url).await.map_err(|e| e.to_string())
}

#[tauri::command]
fn open_server(app: AppHandle, state: State<'_, AppState>, id: String) -> Result<(), String> {
    let server = {
        let mut s = state.store.lock().unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        s.touch(&id, now);
        state.save(&s)?;
        s.get(&id).cloned().ok_or("that server is no longer in the list")?
    };
    show_server(&app, server, "/")
}

fn main_window(app: &AppHandle) -> Result<WebviewWindow, String> {
    app.get_webview_window(MAIN).ok_or_else(|| "the main window is closed".to_string())
}

fn show_server(app: &AppHandle, server: Server, path: &str) -> Result<(), String> {
    let url = Url::parse(&format!("{}{}", server.url, path)).map_err(|e| e.to_string())?;
    let w = main_window(app)?;
    w.set_title(&format!("{} — Tracelume", server.name)).ok();
    *app.state::<AppState>().current.lock().unwrap() = Some(server);
    w.navigate(url).map_err(|e| e.to_string())?;
    w.show().ok();
    w.set_focus().ok();
    Ok(())
}

/// Back to the connect page, without reopening the last server.
fn go_home(app: &AppHandle) {
    let state = app.state::<AppState>();
    let Some(mut home) = state.home.lock().unwrap().clone() else { return };
    home.set_query(Some("stay"));
    *state.current.lock().unwrap() = None;
    if let Ok(w) = main_window(app) {
        w.set_title("Tracelume").ok();
        w.navigate(home).ok();
        w.show().ok();
        w.set_focus().ok();
    }
}

fn build_menu(app: &AppHandle) -> tauri::Result<Menu<tauri::Wry>> {
    let menu = Menu::default(app)?;
    let server = Submenu::with_items(
        app,
        "Server",
        true,
        &[
            &MenuItem::with_id(app, "switch", "Switch Server…", true, Some("CmdOrCtrl+Shift+S"))?,
            &MenuItem::with_id(app, "reload", "Reload", true, Some("CmdOrCtrl+R"))?,
            &MenuItem::with_id(app, "browser", "Open in Browser", true, Some("CmdOrCtrl+Shift+B"))?,
        ],
    )?;
    let go = Submenu::with_id(app, "go", "Go", true)?;
    for (id, label, _, accel) in PAGES {
        go.append(&MenuItem::with_id(app, *id, *label, true, Some(*accel))?)?;
    }
    go.append(&PredefinedMenuItem::separator(app)?)?;
    go.append(&MenuItem::with_id(app, "go-back", "Back", true, Some("CmdOrCtrl+["))?)?;
    go.append(&MenuItem::with_id(app, "go-forward", "Forward", true, Some("CmdOrCtrl+]"))?)?;
    menu.append(&server)?;
    menu.append(&go)?;
    Ok(menu)
}

pub fn on_menu(app: &AppHandle, id: &str) {
    let current = app.state::<AppState>().current();
    match id {
        "switch" => go_home(app),
        "reload" => {
            if let Ok(w) = main_window(app) {
                w.reload().ok();
            }
        }
        "browser" => {
            if let (Some(_), Ok(w)) = (&current, main_window(app))
                && let Ok(url) = w.url()
            {
                app.opener().open_url(url.as_str(), None::<&str>).ok();
            }
        }
        "go-back" | "go-forward" => {
            if let Ok(w) = main_window(app) {
                let js = if id == "go-back" { "history.back()" } else { "history.forward()" };
                w.eval(js).ok();
            }
        }
        other => {
            if let (Some(server), Some((_, _, path, _))) = (current, PAGES.iter().find(|p| p.0 == other)) {
                show_server(app, server, path).ok();
            }
        }
    }
}

pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(w) = app.get_webview_window(MAIN) {
                w.show().ok();
                w.unminimize().ok();
                w.set_focus().ok();
            }
        }))
        .plugin(tauri_plugin_window_state::Builder::new().build())
        .plugin(tauri_plugin_opener::init())
        .setup(|app| {
            let store_path = app.path().app_config_dir()?.join("servers.json");
            let store = Store::load(&store_path);
            app.manage(AppState {
                store_path,
                store: Mutex::new(store),
                current: Mutex::new(None),
                home: Mutex::new(None),
            });

            let handle = app.handle().clone();
            let w = WebviewWindowBuilder::new(app, MAIN, WebviewUrl::App("index.html".into()))
                .title("Tracelume")
                .inner_size(1360.0, 860.0)
                .min_inner_size(900.0, 600.0)
                // Only web pages: no file:, data: or custom schemes from a server page.
                .on_navigation(|url| matches!(url.scheme(), "http" | "https" | "tauri"))
                // Links that open a new window (target=_blank) go to the default browser.
                .on_new_window(move |url, _features| {
                    if matches!(url.scheme(), "http" | "https" | "mailto") {
                        handle.opener().open_url(url.as_str(), None::<&str>).ok();
                    }
                    NewWindowResponse::Deny
                })
                .build()?;
            *app.state::<AppState>().home.lock().unwrap() = w.url().ok();

            let menu = build_menu(app.handle())?;
            app.set_menu(menu)?;
            app.on_menu_event(|app, e| on_menu(app, e.id().as_ref()));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            list_servers,
            add_server,
            remove_server,
            set_reopen_last,
            check_server,
            open_server
        ])
        .run(tauri::generate_context!())
        .expect("error while running Tracelume");
}
