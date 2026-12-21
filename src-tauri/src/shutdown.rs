use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use tauri::{AppHandle, CloseRequestApi, ExitRequestApi, Manager, Window};
use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};

use crate::state::AppState;

/// Counts currently active or starting Chromium profiles by taking the union of
/// in-memory `runtime_views` and persisted `launches` records.
pub async fn active_profile_count(state: &AppState) -> usize {
    let mut ids: HashSet<String> = state
        .launcher
        .runtime_views()
        .await
        .into_iter()
        .map(|v| v.profile_id)
        .collect();
    if let Ok(launches) = state.store.list_launches() {
        for launch in launches {
            ids.insert(launch.profile_id);
        }
    }
    ids.len()
}

/// Formats the Russian exit confirmation prompt showing how many Chromium profiles are active.
pub fn shutdown_dialog_message(count: usize) -> String {
    let rem10 = count % 10;
    let rem100 = count % 100;
    let header = if rem10 == 1 && rem100 != 11 {
        format!("Сейчас запущен {count} профиль.")
    } else if (2..=4).contains(&rem10) && !(12..=14).contains(&rem100) {
        format!("Сейчас запущено {count} профиля.")
    } else {
        format!("Сейчас запущено {count} профилей.")
    };

    format!("{header} Закрыть все браузеры и выйти из приложения?")
}

/// Alias kept for backwards compatibility with existing callers/tests.
pub fn format_running_profiles_message(count: usize) -> String {
    shutdown_dialog_message(count)
}

/// Decides whether `RunEvent::ExitRequested` should bypass the interactive confirmation dialog.
///
/// Returns `true` if:
/// - Tauri already received an explicit exit code (`app.exit(code)`), or
/// - `confirmed_exit` has already been set, or
/// - no Chromium profiles are currently running.
pub fn should_allow_immediate_exit(
    code: Option<i32>,
    confirmed_exit: bool,
    running_count: usize,
) -> bool {
    code.is_some() || confirmed_exit || running_count == 0
}

fn spawn_exit_confirmation_dialog(app: AppHandle, running_count: usize) {
    tauri::async_runtime::spawn(async move {
        let state = app.state::<AppState>();
        let message = shutdown_dialog_message(running_count);
        let (tx, rx) = tokio::sync::oneshot::channel();

        app.dialog()
            .message(message)
            .title("Выход из AntiDebrowser")
            .kind(MessageDialogKind::Warning)
            .buttons(MessageDialogButtons::OkCancelCustom(
                "Закрыть и выйти".to_owned(),
                "Отмена".to_owned(),
            ))
            .show(move |confirmed| {
                let _ = tx.send(confirmed);
            });

        let confirmed = rx.await.unwrap_or(false);
        if !confirmed {
            state.closing.store(false, Ordering::Release);
            return;
        }

        tracing::info!(
            running_count,
            "User confirmed exit with active profiles; stopping Chromium gracefully"
        );
        if let Some(window) = app.get_webview_window("main") {
            let _ = window.hide();
        }
        state.cancel_bg.cancel();
        state.launcher.stop_all_graceful().await;
        state.shutdown_local_api().await;
        state.confirmed_exit.store(true, Ordering::Release);
        app.exit(0);
    });
}

/// Handles `WindowEvent::CloseRequested` for the main window:
/// - Always prevents immediate window destruction (`api.prevent_close()`).
/// - On macOS: simply hides the main window without touching running profiles
///   (clicking the Dock icon reveals it again via `RunEvent::Reopen`).
/// - On non-macOS: exits cleanly when 0 profiles are running, or asks confirmation
///   when > 0 profiles are active.
pub fn handle_close_requested(window: &Window, api: &CloseRequestApi) {
    api.prevent_close();

    #[cfg(target_os = "macos")]
    {
        let _ = window.hide();
    }

    #[cfg(not(target_os = "macos"))]
    {
        let app = window.app_handle().clone();
        let Some(state) = app.try_state::<AppState>() else {
            let _ = window.hide();
            return;
        };

        if state.closing.swap(true, Ordering::AcqRel) {
            tracing::debug!("Ignoring duplicate CloseRequested while shutdown flow is active");
            return;
        }

        tauri::async_runtime::spawn(async move {
            let state = app.state::<AppState>();
            let running_count = active_profile_count(&state).await;

            if running_count == 0 {
                state.cancel_bg.cancel();
                state.shutdown_local_api().await;
                state.confirmed_exit.store(true, Ordering::Release);
                app.exit(0);
                return;
            }

            spawn_exit_confirmation_dialog(app.clone(), running_count);
        });
    }
}

/// Handles `RunEvent::ExitRequested` (including macOS `Cmd+Q` and Dock Quit):
/// - Allows exit immediately when `code.is_some()`, `confirmed_exit` is already set,
///   or no Chromium profiles are running.
/// - Otherwise prevents immediate exit, reveals the main window so the native dialog
///   is visible, and asks the user to confirm closing all active browsers.
pub fn handle_exit_requested(app: &AppHandle, api: &ExitRequestApi, code: Option<i32>) {
    let Some(state) = app.try_state::<AppState>() else {
        return;
    };

    if code.is_some() || state.confirmed_exit.load(Ordering::Acquire) {
        return;
    }

    let running_count = tauri::async_runtime::block_on(active_profile_count(&state));
    if should_allow_immediate_exit(code, false, running_count) {
        return;
    }

    api.prevent_exit();

    if state.closing.swap(true, Ordering::AcqRel) {
        tracing::debug!("Ignoring duplicate ExitRequested while confirmation dialog is active");
        return;
    }

    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }

    spawn_exit_confirmation_dialog(app.clone(), running_count);
}

/// Handles `RunEvent::Exit` as a final safety net (e.g. clean 0-profile exit or forced OS quit).
///
/// If the confirmed exit flow did not already run, cancels background tasks and synchronously
/// awaits `launcher.stop_all_graceful()` and `local_api.shutdown()`.
pub fn handle_app_exit(app: &AppHandle) {
    let Some(state) = app.try_state::<AppState>() else {
        return;
    };

    if state.confirmed_exit.swap(true, Ordering::AcqRel) {
        return;
    }

    state.cancel_bg.cancel();
    state.closing.store(true, Ordering::Release);

    let local_api = state.take_local_api();
    let launcher = Arc::clone(&state.launcher);
    tracing::info!(
        "AntiDebrowser exiting; stopping Chromium profiles gracefully and shutting down local MCP API"
    );
    tauri::async_runtime::block_on(async move {
        launcher.stop_all_graceful().await;
        if let Some(api) = local_api {
            api.shutdown().await;
        }
    });
}
