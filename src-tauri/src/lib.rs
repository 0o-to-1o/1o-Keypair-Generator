//! Tauri entry point shared by desktop and mobile.
//!
//! Startup work lives here (and in `main.rs`), the commands live in [`commands`] and the
//! screen-capture preference in [`capture_pref`]. The only stored value is that one boolean;
//! nothing runs in the background.

mod capture_pref;
mod commands;
mod installer_language;

use tauri::Manager;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // Desktop-only plugins come before the chain: on Android/iOS `single-instance` is an empty
    // crate (no `init`), which is why it is not wired in there at all.
    let builder = tauri::Builder::default();

    // Must be registered as the **first** plugin: it detects the already running instance before
    // other plugins initialise, and forwards the invocation to the existing window.
    #[cfg(desktop)]
    let builder = builder.plugin(tauri_plugin_single_instance::init(|app, _argv, _cwd| {
        if let Some(window) = app.get_webview_window("main") {
            let _ = window.unminimize();
            let _ = window.show();
            let _ = window.set_focus();
        }
    }));

    builder
        .plugin(tauri_plugin_deep_link::init())
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            commands::generate_mnemonic,
            commands::validate_mnemonic,
            commands::derive_keypair,
            commands::derive_keypair_from_seed,
            commands::derive_range,
            commands::derive_range_from_seed,
            commands::derive_ecdh,
            commands::derive_ecdh_range,
            commands::build_backup,
            commands::import_backup,
            commands::open_backup_file,
            commands::save_backup,
            commands::entropy_estimate,
            commands::app_info,
            commands::installed_language,
            commands::open_brand_target,
            capture_pref::capture_status,
            capture_pref::set_capture_protection,
        ])
        .setup(|app| {
            // **Target only, never source:** this program emits no deep links, but it must be
            // launchable from outside (`bitcoin-keypair-generator://`, e.g. from the 0o download page).
            // `register_all()` writes the scheme association itself (Windows: HKCU
            // `Software\Classes\…`, Linux: `.desktop` + `xdg-mime`) — the NSIS installer does that
            // on first run as well, but the **portable build and `tauri dev` do not**.
            #[cfg(desktop)]
            {
                use tauri_plugin_deep_link::DeepLinkExt;
                if let Err(e) = app.deep_link().register_all() {
                    eprintln!("[deep-link] scheme registration failed: {e}");
                }
            }

            // Offline by construction: no updater, no HTTP client, no shell. The only way data
            // leaves this process is the file the user saves in the dialog — the one thing kept
            // on disk is the screen-capture choice (`capture.json`, see `capture_pref`).

            // **Screen-capture guard.** A seed phrase on screen must not end up in a screen
            // recording, a screenshot folder or the task switcher preview — that is the single
            // cheapest way to leak a phrase that is otherwise never stored. `tauri.conf.json`
            // carries the same flag (`contentProtected`), so a window created from the config
            // already starts protected; this call applies the user's **stored** choice on top
            // (protected unless they switched capture on) and covers a window rebuilt at runtime.
            //
            // What it maps to: Windows `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)`
            // (10 2004+ — the window is *blank* in every recording and screenshot tool),
            // macOS `NSWindow.sharingType = .none`. Android has no Tauri equivalent and is
            // handled in the generated `MainActivity` (`FLAG_SECURE`, release builds only).
            // Linux/GTK has no API for it at all; there the window stays capturable, which
            // `SECURITY.md` states.
            let protected = capture_pref::apply(app.handle());

            // The state the toolbar reads (`capture_status`) — managed outside the window block, so
            // the command never runs without it.
            app.manage(capture_pref::CaptureState(
                std::sync::atomic::AtomicBool::new(protected),
            ));

            if let Some(window) = app.get_webview_window("main") {
                let _ = window.set_title("1o Keypair Generator");
            }
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("the keypair generator failed to start");
}
