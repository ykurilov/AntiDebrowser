use std::sync::atomic::{AtomicBool, Ordering};

use antidebrowser_core::{health_check, CoreHealth};
use serde::Serialize;
use tauri::{AppHandle, Manager, RunEvent, WindowEvent};

/// Tracks whether the user explicitly asked to show the window before initial page load finishes.
struct RevealRequested(AtomicBool);

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PingResponse {
    pub ok: bool,
    pub app_name: String,
    pub core: CoreHealth,
}

#[tauri::command]
fn ping() -> PingResponse {
    PingResponse {
        ok: true,
        app_name: "AntiDebrowser".to_string(),
        core: health_check(),
    }
}

fn reveal_main_window(app: &AppHandle) {
    if let Some(state) = app.try_state::<RevealRequested>() {
        state.0.store(true, Ordering::Release);
    }
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

fn init_tracing() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .try_init();
}

/// Starts the Tauri v2 application and returns the process exit code.
pub fn run() -> i32 {
    init_tracing();

    let background = std::env::args().any(|arg| arg == "--background");

    let app = match tauri::Builder::default()
        .manage(RevealRequested(AtomicBool::new(!background)))
        .plugin(tauri_plugin_single_instance::init(|app, args, _cwd| {
            let is_bg = args.iter().any(|arg| arg == "--background");
            if !is_bg {
                reveal_main_window(app);
            }
        }))
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .invoke_handler(tauri::generate_handler![ping])
        .setup(move |app| {
            if let Some(window) = app.get_webview_window("main") {
                let reveal = app.state::<RevealRequested>().0.load(Ordering::Acquire);
                if background && !reveal {
                    let _ = window.hide();
                } else {
                    let _ = window.show();
                    let _ = window.set_focus();
                }
            }
            Ok(())
        })
        .on_window_event(|_window, event| {
            if let WindowEvent::CloseRequested { .. } = event {
                // Stage 0 skeleton: graceful Browser.close confirmation hook lives here.
                tracing::debug!("Main window close requested");
            }
        })
        .build(tauri::generate_context!())
    {
        Ok(app) => app,
        Err(err) => {
            tracing::error!("Failed to build AntiDebrowser application: {err}");
            return 1;
        }
    };

    app.run_return(|app_handle, event| match event {
        #[cfg(target_os = "macos")]
        RunEvent::Reopen { .. } => {
            reveal_main_window(app_handle);
        }
        RunEvent::Exit => {
            // Stage 0 skeleton: graceful shutdown of running Chromium profiles hooks here.
            let _ = app_handle;
            tracing::info!("AntiDebrowser exiting");
        }
        _ => {}
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ping_command_returns_core_health() {
        let res = ping();
        assert!(res.ok);
        assert_eq!(res.app_name, "AntiDebrowser");
        assert_eq!(res.core.app_id, "com.antidebrowser.desktop");
        assert_eq!(res.core.engine, "chromium");
    }
}
