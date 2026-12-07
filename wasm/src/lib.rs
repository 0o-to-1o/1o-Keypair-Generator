//! The browser transport: the same API as the desktop shell, called as WebAssembly.
//!
//! `keypair-generator-core` has no I/O and no clock, so it compiles unchanged for `wasm32`.
//! This crate adds nothing but a JS-facing surface — one JSON-in/JSON-out function, so the
//! Aurelia UI speaks to the desktop shell and to the browser build through the same calls
//! (`invoke('…')` versus `call('…')`, nothing else differs).

use wasm_bindgen::prelude::*;

/// Runs one operation: `operation` as in [`keypair_generator_core::api::operations`],
/// `payload` as JSON.
///
/// A failed operation **throws** in JS (`JsError`) — the message is the one the UI shows, so
/// a caller can `try { … } catch (error) { show(error.message) }` in both transports.
///
/// # Errors
/// Unknown operation, unparsable payload, or any error of the operation itself.
#[wasm_bindgen]
pub fn call(operation: &str, payload: &str) -> Result<String, JsError> {
    dispatch(operation, payload).map_err(|error| JsError::new(&error))
}

/// The same call without the JS wrapper, so the crate is testable on the host.
fn dispatch(operation: &str, payload: &str) -> Result<String, String> {
    keypair_generator_core::api::call(operation, payload)
}

/// The operations this module answers — the UI uses it to fail fast on a stale `.wasm`.
#[wasm_bindgen]
#[must_use]
pub fn operations() -> String {
    keypair_generator_core::api::operations().join(",")
}

/// Version of the cryptography, embedded in exported files.
#[wasm_bindgen]
#[must_use]
pub fn version() -> String {
    keypair_generator_core::VERSION.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The surface a browser depends on: every operation the core lists must answer through the
    /// wasm dispatch (a stale `.wasm` then fails loudly instead of silently).
    #[test]
    fn every_operation_is_reachable_from_js() {
        for operation in keypair_generator_core::api::operations() {
            let error = dispatch(operation, "{}").unwrap_err();
            assert!(
                !error.contains("unknown operation"),
                "{operation} is not wired in the wasm surface"
            );
        }
    }

    /// The list is what the browser uses to fail fast on a stale `.wasm`: it must name every call
    /// the UI makes (`src/services/keypair-api.ts`), and name each one once. The **number** is not
    /// pinned on purpose — a new operation must not require editing a count in a test.
    #[test]
    fn operations_lists_every_call_the_ui_makes() {
        let listed_text = operations();
        let listed: Vec<&str> = listed_text.split(',').collect();
        for operation in [
            "generate",
            "validate",
            "derive",
            "derive_from_seed",
            "derive_range",
            "derive_range_from_seed",
            "derive_ecdh",
            "derive_ecdh_range",
            "build_backup",
            "import_backup",
            "entropy_estimate",
        ] {
            assert!(
                listed.contains(&operation),
                "{operation} is missing from the wasm surface"
            );
        }
        let unique: std::collections::HashSet<&str> = listed.iter().copied().collect();
        assert_eq!(unique.len(), listed.len(), "an operation is listed twice");
    }

    /// The Zeta dev switch routes the seed step around the mnemonic, so the browser build must
    /// answer the two seed-based operations as well — otherwise the switch fails only at runtime,
    /// in the one build where nobody has a Rust call stack to look at.
    #[test]
    fn the_seed_operations_are_in_the_browser_surface() {
        let listed = operations();
        for operation in ["derive_from_seed", "derive_range_from_seed"] {
            assert!(
                listed.split(',').any(|name| name == operation),
                "{operation} is missing from the wasm surface"
            );
        }
    }

    #[test]
    fn a_failing_call_throws_instead_of_returning_garbage() {
        assert!(dispatch("derive", "{not json").is_err());
        assert!(dispatch("nope", "{}").is_err());
    }
}
