//! The language the user picked in the Windows installer.
//!
//! The wizard stores `$LANGUAGE` — a Win32 language id as a decimal string — in the registry key
//! below (see `windows/installer-template.nsi`). Without it the first start would follow the
//! WebView's locale, which is the Windows display language: an English install on a German machine
//! would open in German, which is exactly what a language selector in the installer must prevent.
//!
//! Everywhere else there is no wizard to ask (portable `.exe`, `tauri dev`, Linux, Android), so the
//! answer is `None` and the UI falls back to the browser/OS preference.

/// Deliberately fixed, not the product key: the installer defines the same string
/// (`O0_LANGUAGE_KEY` / `O0_LANGUAGE_VALUE`) and the two must always name the same place.
#[cfg(windows)]
const KEY: &str = r"Software\0o-to-1o\keypair-generator";
#[cfg(windows)]
const VALUE: &str = "InstallerLanguage";

/// The custom NSIS language of the 0o UI (`windows/nsis-lang/AmericanRevolutioneers.nlf`).
#[cfg(any(windows, test))]
const AMERICAN_REVOLUTIONEERS: u16 = 1133;

/// Maps a Win32/NSIS language id onto an app locale id.
///
/// Only the **primary** language matters (`id & 0x3ff`), so `3082` (Spanish, modern sort) and
/// `1034` (Spanish, traditional sort) both land on `es` — the wizard, the OS and the language id
/// are not always the same enumeration. Unknown ids are `None`: guessing would be worse than
/// falling back to the browser.
#[cfg(any(windows, test))]
pub fn locale_for_language_id(id: &str) -> Option<&'static str> {
    let id: u16 = id.trim().parse().ok()?;
    if id == AMERICAN_REVOLUTIONEERS {
        return Some("american_revolutioneers");
    }
    match id & 0x3ff {
        0x09 => Some("en"),
        0x07 => Some("de"),
        0x0c => Some("fr"),
        0x0a => Some("es"),
        _ => None,
    }
}

#[cfg(windows)]
fn read_language(key: &str, value: &str) -> Option<String> {
    use winreg::RegKey;
    use winreg::enums::HKEY_CURRENT_USER;

    let key = RegKey::predef(HKEY_CURRENT_USER).open_subkey(key).ok()?;
    let raw: String = key.get_value(value).ok()?;
    locale_for_language_id(&raw).map(str::to_string)
}

/// The installer's language as an app locale id, or `None` when there is nothing to read.
#[cfg(windows)]
pub fn resolve() -> Option<String> {
    read_language(KEY, VALUE)
}

#[cfg(not(windows))]
pub fn resolve() -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::locale_for_language_id;

    #[test]
    fn maps_the_languages_the_wizard_offers() {
        assert_eq!(locale_for_language_id("1033"), Some("en"));
        assert_eq!(locale_for_language_id("1031"), Some("de"));
        assert_eq!(locale_for_language_id("1036"), Some("fr"));
        assert_eq!(locale_for_language_id("3082"), Some("es"));
        assert_eq!(
            locale_for_language_id("1133"),
            Some("american_revolutioneers")
        );
    }

    #[test]
    fn tolerates_whitespace_and_refuses_the_unknown() {
        assert_eq!(locale_for_language_id(" 1033\n"), Some("en"));
        assert_eq!(locale_for_language_id("0"), None);
        assert_eq!(locale_for_language_id(""), None);
        assert_eq!(locale_for_language_id("english"), None);
        // 65535 is no language id at all.
        assert_eq!(locale_for_language_id("65535"), None);
    }

    /// The registry path is the half that a pure mapping test cannot reach: write a value where the
    /// installer would write it, read it back, then remove the subkey again.
    #[cfg(windows)]
    #[test]
    fn reads_the_value_the_installer_writes() {
        use winreg::RegKey;
        use winreg::enums::HKEY_CURRENT_USER;

        const TEST_KEY: &str = r"Software\0o-to-1o\keypair-generator-test";
        const TEST_VALUE: &str = "InstallerLanguage";

        let current_user = RegKey::predef(HKEY_CURRENT_USER);
        {
            let (key, _) = current_user.create_subkey(TEST_KEY).expect("test key");
            key.set_value(TEST_VALUE, &"1031").expect("write");
        }

        assert_eq!(
            super::read_language(TEST_KEY, TEST_VALUE).as_deref(),
            Some("de")
        );

        current_user
            .delete_subkey_all(TEST_KEY)
            .expect("cleanup of the test key");
        assert_eq!(super::read_language(TEST_KEY, TEST_VALUE), None);
    }
}
