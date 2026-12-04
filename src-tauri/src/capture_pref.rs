//! Screen-capture preference (Security #296/#311 of the 0o repo).
//!
//! **Default: protected.** The window is excluded from every screenshot and screen recording
//! (Windows `WDA_EXCLUDEFROMCAPTURE`, macOS `NSWindow.sharingType = .none`). A seed phrase on
//! screen is the cheapest way to leak it, so the guard is on unless the user says otherwise —
//! and the user's choice **survives a restart**: the toolbar switches it for demos and
//! presentations, and nobody wants to switch it again after every launch.
//!
//! Why a file and not the WebView (`localStorage`)? The protection has to be in force **before the
//! first paint**: `tauri.conf.json` protects the window at creation, and the setup hook has to
//! remember the user's choice at that moment. Rust cannot read WebView storage that early.
//!
//! The file is `capture.json` next to the app data and carries exactly one field — the same name
//! and shape as 1o Studio (`allowCapture`), so both apps behave identically:
//!
//! ```json
//! { "allowCapture": true }
//! ```
//!
//! Android uses `FLAG_SECURE` in the generated activity and Linux/GTK has no API at all; both
//! report `supported: false`, so the toolbar offers no switch there instead of a placebo.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager};

const FILE_NAME: &str = "capture.json";

/// Windows and macOS can exclude a window from capture. Android pins `FLAG_SECURE` in the activity
/// (not switchable), Linux/GTK has nothing.
pub const CAPTURE_SWITCHABLE: bool = cfg!(any(windows, target_os = "macos"));

/// Persisted user choice. One field on purpose: a settings file that grows fields by accident is how
/// "protected by default" quietly becomes "protected when someone remembers".
#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct CapturePreference {
    allow_capture: bool,
}

/// The live value of the guard: what the setup hook established, then whatever the user toggled.
///
/// The *file* is the truth across restarts, this is the truth for the running window — the toolbar
/// reads it so the icon never shows an assumption.
pub struct CaptureState(pub AtomicBool);

/// The guard as the toolbar sees it.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CaptureStatus {
    /// Whether this platform has the switch at all.
    pub supported: bool,
    /// `true` while the window is excluded from screen capture and screenshots.
    pub protected: bool,
}

fn pref_path(app: &AppHandle) -> Option<PathBuf> {
    app.path()
        .app_data_dir()
        .ok()
        .map(|dir| dir.join(FILE_NAME))
}

/// The user's stored choice. Unreadable or damaged file ⇒ `false` (protected) — fail closed.
fn read_allow_capture(app: &AppHandle) -> bool {
    pref_path(app).map(|path| read_at(&path)).unwrap_or(false)
}

fn read_at(path: &std::path::Path) -> bool {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return false;
    };
    match serde_json::from_str::<CapturePreference>(&raw) {
        Ok(preference) => preference.allow_capture,
        Err(error) => {
            eprintln!(
                "[capture] {} unreadable ({error}) — staying protected",
                path.display()
            );
            false
        }
    }
}

fn write_allow_capture(app: &AppHandle, allow: bool) -> Result<(), String> {
    let path = pref_path(app).ok_or_else(|| "app data folder unavailable".to_string())?;
    write_at(&path, allow)
}

fn write_at(path: &std::path::Path, allow: bool) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)
            .map_err(|error| format!("could not create {}: {error}", dir.display()))?;
    }
    let json = serde_json::to_string_pretty(&CapturePreference {
        allow_capture: allow,
    })
    .map_err(|error| format!("could not serialise preference: {error}"))?;
    std::fs::write(path, format!("{json}\n"))
        .map_err(|error| format!("could not write {}: {error}", path.display()))
}

/// Debug-build escape hatch (`O0_ALLOW_CAPTURE=1`) — unchanged from Security #296. Release builds
/// ignore it; there the stored choice is the only way out.
fn env_allows_capture() -> bool {
    let opted_out = std::env::var_os("O0_ALLOW_CAPTURE").is_some();
    if !opted_out {
        return false;
    }
    if !cfg!(debug_assertions) {
        eprintln!(
            "[capture] O0_ALLOW_CAPTURE ignored — release builds only follow the stored switch"
        );
        return false;
    }
    true
}

/// `true` while the window must be excluded from capture — the value the setup hook applies.
pub fn protection_active(app: &AppHandle) -> bool {
    if env_allows_capture() {
        return false;
    }
    !read_allow_capture(app)
}

/// Apply the effective state to the main window and answer with it. Logs what it did — a silently
/// unprotected window is exactly what nobody would notice.
pub fn apply(app: &AppHandle) -> bool {
    let protected = protection_active(app);
    if let Some(window) = app.get_webview_window("main")
        && let Err(error) = window.set_content_protected(protected)
    {
        eprintln!("[capture] set_content_protected({protected}) failed: {error}");
        return protected;
    }
    if protected {
        println!("[capture] screen-capture protection ON");
    } else {
        println!("[capture] screen-capture protection OFF — the window can be recorded");
    }
    protected
}

/// Asked on startup so the icon shows the state that is actually in force, not an assumption.
#[tauri::command]
pub fn capture_status(state: tauri::State<'_, CaptureState>) -> CaptureStatus {
    CaptureStatus {
        supported: CAPTURE_SWITCHABLE,
        protected: state.0.load(Ordering::Relaxed),
    }
}

/// Switches the guard, **stores the choice** and answers with the state that is now in force.
///
/// The write happens before the window is touched: if the file cannot be written, the switch must
/// not pretend it will survive the next start.
#[tauri::command]
pub fn set_capture_protection(
    app: AppHandle,
    state: tauri::State<'_, CaptureState>,
    protected: bool,
) -> Result<CaptureStatus, String> {
    write_allow_capture(&app, !protected)?;
    let now_protected = apply(&app);

    state.0.store(now_protected, Ordering::Relaxed);
    Ok(CaptureStatus {
        supported: CAPTURE_SWITCHABLE,
        protected: now_protected,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_file(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join("1o-keypair-capture-pref-test");
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir.join(name)
    }

    #[test]
    fn missing_file_means_protected() {
        let path = temp_file("missing.json");
        let _ = std::fs::remove_file(&path);
        assert!(!read_at(&path), "no file must mean protected");
    }

    #[test]
    fn round_trip_both_states() {
        let path = temp_file("round-trip.json");
        write_at(&path, true).expect("write allow");
        assert!(read_at(&path), "allowCapture=true must survive a restart");
        write_at(&path, false).expect("write protected");
        assert!(!read_at(&path), "allowCapture=false must survive a restart");
    }

    #[test]
    fn damaged_file_falls_back_to_protected() {
        let path = temp_file("damaged.json");
        std::fs::write(&path, "{ not json").expect("write damaged");
        assert!(!read_at(&path), "damaged file must fail closed (protected)");
    }

    #[test]
    fn unknown_fields_are_tolerated() {
        // A newer version may add fields; an older binary must not lose the choice.
        let path = temp_file("future.json");
        std::fs::write(&path, r#"{ "allowCapture": true, "futureField": 42 }"#)
            .expect("write future");
        assert!(read_at(&path), "unknown fields must not reset the choice");
    }

    #[test]
    fn file_matches_the_1o_studio_shape() {
        // Both apps read the same key name — a rename here would silently disagree with 1o Studio.
        let path = temp_file("shape.json");
        write_at(&path, true).expect("write");
        let raw = std::fs::read_to_string(&path).expect("read");
        let parsed: serde_json::Value = serde_json::from_str(&raw).expect("valid json");
        assert_eq!(parsed["allowCapture"], serde_json::json!(true));
        assert_eq!(parsed.as_object().map(|map| map.len()), Some(1));
    }
}
