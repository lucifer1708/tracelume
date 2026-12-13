fn main() {
    // Listing the app's commands makes Tauri generate a permission for each one.
    // Only the local connect page's capability grants them; pages loaded from a
    // Tracelume server get no IPC access at all.
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(
        tauri_build::AppManifest::new().commands(&[
            "list_servers",
            "add_server",
            "remove_server",
            "set_reopen_last",
            "check_server",
            "open_server",
            "enable_alerts",
            "disable_alerts",
            "set_alert_level",
            "alert_status",
        ]),
    ))
    .expect("failed to run tauri-build");
}
