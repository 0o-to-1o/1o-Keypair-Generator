// Prevents a console window from opening next to the GUI on Windows release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

/// WebKitGTK on Debian 13 / Raspberry Pi draws stripes unless compositing (and, since
/// WebKitGTK 2.54, the DMA-BUF renderer) is off. Both are set only when the user has not
/// already chosen a value — an explicit setting always wins.
#[cfg(target_os = "linux")]
fn apply_webkit_workarounds() {
    for name in [
        "WEBKIT_DISABLE_COMPOSITING_MODE",
        "WEBKIT_DISABLE_DMABUF_RENDERER",
    ] {
        if std::env::var_os(name).is_none() {
            // Single-threaded here: nothing else reads the environment yet.
            unsafe { std::env::set_var(name, "1") };
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn apply_webkit_workarounds() {}

fn main() {
    apply_webkit_workarounds();
    keypair_generator_lib::run()
}
