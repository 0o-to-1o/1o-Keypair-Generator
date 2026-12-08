//! The only place where the UI meets the cryptography.
//!
//! The request/response types and the dispatch itself live in `keypair_generator_core::api`,
//! because the browser build (`wasm/`) answers the **same** calls. This file adds only what a
//! shell needs: a save dialog, the app version and opening a brand target. The screen-capture
//! guard lives in [`crate::capture_pref`] — it owns a file, and this file owns nothing.

use keypair_generator_core::{api, backup, derive, ecdh, entropy};
use serde::{Deserialize, Serialize};

// The payload shapes are shared with the browser build — never redefined here.
pub use keypair_generator_core::api::{
    BackupOutput, BackupRequest, DeriveRequest, GenerateRequest, GeneratedMnemonic, ImportRequest,
    MnemonicValidation, RangeAddresses, RangeRequest, SeedDeriveRequest, SeedRangeRequest,
    ValidateRequest,
};

/// JS → Rust for `save_text_file`.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveRequest {
    pub file_name: String,
    pub contents: String,
}

/// App/format versions, shown in the footer so a bug report names the build.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppInfo {
    pub app_version: String,
    pub core_version: String,
    pub backup_schema: &'static str,
    pub backup_version: u8,
}

#[tauri::command]
pub fn generate_mnemonic(request: GenerateRequest) -> Result<GeneratedMnemonic, String> {
    api::generate(&request).map_err(api::message)
}

#[tauri::command]
pub fn validate_mnemonic(request: ValidateRequest) -> MnemonicValidation {
    api::validate_request(&request)
}

#[tauri::command]
pub fn derive_keypair(request: DeriveRequest) -> Result<derive::Derived, String> {
    api::derive_keypair(&request).map_err(api::message)
}

/// The same keypair from a seed another backend hashed (the Zeta dev switch).
#[tauri::command]
pub fn derive_keypair_from_seed(request: SeedDeriveRequest) -> Result<derive::Derived, String> {
    api::derive_keypair_from_seed(&request).map_err(api::message)
}

/// Every address of a `[…]` scan range — the listing under the bracket field.
#[tauri::command]
pub fn derive_range(request: RangeRequest) -> Result<RangeAddresses, String> {
    api::derive_range(&request).map_err(api::message)
}

/// The same listing from a seed another backend hashed.
#[tauri::command]
pub fn derive_range_from_seed(request: SeedRangeRequest) -> Result<RangeAddresses, String> {
    api::derive_range_from_seed(&request).map_err(api::message)
}

/// BRC-42 (BKDS): the "payment key" shared with a counterparty via an invoice.
#[tauri::command]
pub fn derive_ecdh(request: ecdh::EcdhRequest) -> Result<ecdh::EcdhDerived, String> {
    api::derive_payment_key(&request).map_err(api::message)
}

/// A suffix scan: one row per suffix, so a lost payment can be found from the seed alone.
#[tauri::command]
pub fn derive_ecdh_range(
    request: ecdh::EcdhRangeRequest,
) -> Result<ecdh::EcdhRangeAddresses, String> {
    api::derive_ecdh_range(&request).map_err(api::message)
}

#[tauri::command]
pub fn build_backup(request: BackupRequest) -> Result<BackupOutput, String> {
    // Local time is what the user expects in a file name they will look for later, and RFC-3339
    // is what the file's `created` field carries. The browser build passes the same two strings
    // from `Date`, so both transports produce alike files.
    let now = chrono::Local::now();
    let request = BackupRequest {
        stamp: Some(
            request
                .stamp
                .unwrap_or_else(|| now.format("%Y-%m-%dT%H-%M-%S").to_string()),
        ),
        created: Some(
            request
                .created
                .unwrap_or_else(|| now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
        ),
        ..request
    };

    api::build_backup(&request).map_err(api::message)
}

/// Opens the native "save as" dialog and writes the file the user chose.
///
/// Returns `Ok(None)` when the dialog was cancelled — that is not an error.
#[tauri::command]
pub async fn save_backup(
    app: tauri::AppHandle,
    request: SaveRequest,
) -> Result<Option<String>, String> {
    use tauri_plugin_dialog::DialogExt;

    let dialog_app = app.clone();
    let file_name = request.file_name.clone();

    // `blocking_save_file` must not run on the main thread (it would deadlock the event loop).
    let picked = tauri::async_runtime::spawn_blocking(move || {
        dialog_app
            .dialog()
            .file()
            .set_title("Save keypair backup")
            .set_file_name(&file_name)
            .add_filter("JSON backup", &["json"])
            .blocking_save_file()
    })
    .await
    .map_err(|error| format!("the save dialog failed: {error}"))?;

    let Some(path) = picked else {
        return Ok(None);
    };

    let path = path
        .into_path()
        .map_err(|error| format!("that location cannot be written to: {error}"))?;

    std::fs::write(&path, request.contents.as_bytes())
        .map_err(|error| format!("could not write {}: {error}", path.display()))?;

    Ok(Some(path.to_string_lossy().to_string()))
}

/// Opens the native "open" dialog and returns the text of the file the user picked.
///
/// Returns `Ok(None)` when the dialog was cancelled. The text is **not** interpreted here — the
/// parser lives in the core (`backup::import`), so the shell adds no decisions of its own.
#[tauri::command]
pub async fn open_backup_file(app: tauri::AppHandle) -> Result<Option<String>, String> {
    use tauri_plugin_dialog::DialogExt;

    let dialog_app = app.clone();
    let picked = tauri::async_runtime::spawn_blocking(move || {
        dialog_app
            .dialog()
            .file()
            .set_title("Open a keypair backup")
            .add_filter("JSON backup", &["json"])
            .blocking_pick_file()
    })
    .await
    .map_err(|error| format!("the open dialog failed: {error}"))?;

    let Some(path) = picked else {
        return Ok(None);
    };
    let path = path
        .into_path()
        .map_err(|error| format!("that file cannot be read: {error}"))?;

    let text = std::fs::read_to_string(&path)
        .map_err(|error| format!("could not read {}: {error}", path.display()))?;
    Ok(Some(text))
}

/// Reads a v1 backup file back — same parser as the browser build.
#[tauri::command]
pub fn import_backup(request: ImportRequest) -> Result<backup::ImportedBackup, String> {
    api::import_backup(&request).map_err(api::message)
}

/// The bit estimate is computed in Rust so the number the UI shows and the number
/// `resolve()` enforces cannot disagree.
#[tauri::command]
pub fn entropy_estimate(method: entropy::EntropyMethod, payload: String) -> f64 {
    api::entropy_estimate(method, &payload)
}

#[tauri::command]
pub fn app_info() -> AppInfo {
    AppInfo {
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        core_version: keypair_generator_core::VERSION.to_string(),
        backup_schema: "0o.card-backup",
        backup_version: 1,
    }
}

/// The language chosen in the Windows installer, as an app locale id — `None` when the program was
/// not installed by our wizard (portable `.exe`, `tauri dev`) or runs on a platform without one.
#[tauri::command]
pub fn installed_language() -> Option<String> {
    crate::installer_language::resolve()
}

/// The only places in this app that can reach the outside world.
///
/// The web layer passes a **name**, never a URL: the mapping lives here, so a compromised
/// frontend cannot turn this command into a general "open any link". Both targets go to the
/// operating system's handler (default browser / the `bitcoin://` protocol of 1o Studio) —
/// the app itself never opens a socket.
#[tauri::command]
pub fn open_brand_target(target: String) -> Result<(), String> {
    let url = brand_target_url(&target)?;
    tauri_plugin_opener::open_url(&url, None::<&str>)
        .map_err(|error| format!("could not open {url}: {error}"))
}

/// Name → URL. Kept apart from the command so the mapping can be tested without opening a browser.
fn brand_target_url(target: &str) -> Result<String, String> {
    match target {
        "site" => Ok(format!("{SITE_ORIGIN}/")),
        "studio" => Ok(STUDIO_URL.to_string()),
        // The Moneybutton is the browser extension; its download page resolves `moneybutton` to the
        // extension section (`download-sections.ts::SECTION_ALIASES` in the 0o repository).
        "moneybutton" => Ok(format!("{SITE_ORIGIN}/#/downloads/moneybutton")),
        other => Err(format!("unknown brand target '{other}'")),
    }
}

/// The site root that links point at. `VITE_SITE_ORIGIN` is the same variable the frontend bakes in
/// (`siteOrigin()` in `keypair-api.ts`): `build-test.yml` sets the test host, `release.yml` the
/// production one. Compile-time on purpose — the app carries no runtime configuration.
const SITE_ORIGIN: &str = match option_env!("VITE_SITE_ORIGIN") {
    Some(origin) => origin,
    None => "https://0o-to-1o.pro",
};
/// Handled by the `1o Studio` desktop app (registered protocol) — the same target 0o uses.
const STUDIO_URL: &str = "bitcoin://";

#[cfg(test)]
mod tests {
    use super::*;

    /// The allowlist is the whole point of this command: a name maps to **our** host or to an error.
    #[test]
    fn every_brand_target_maps_to_our_own_host() {
        assert_eq!(brand_target_url("site").unwrap(), format!("{SITE_ORIGIN}/"));
        assert_eq!(brand_target_url("studio").unwrap(), "bitcoin://");
        assert_eq!(
            brand_target_url("moneybutton").unwrap(),
            format!("{SITE_ORIGIN}/#/downloads/moneybutton")
        );
        assert!(brand_target_url("https://example.com").is_err());
        assert!(brand_target_url("").is_err());
    }

    /// The crash barrier for a typo in a workflow file: a build whose `VITE_SITE_ORIGIN` is not one
    /// of our hosts fails here instead of shipping links to a foreign site.
    #[test]
    fn the_compile_time_origin_is_one_of_our_hosts() {
        assert!(
            [
                "https://0o-to-1o.pro",
                "https://test.0o-to-1o.pro",
                "https://dev.0o-to-1o.pro"
            ]
            .contains(&SITE_ORIGIN),
            "unexpected VITE_SITE_ORIGIN: {SITE_ORIGIN}"
        );
    }
}
