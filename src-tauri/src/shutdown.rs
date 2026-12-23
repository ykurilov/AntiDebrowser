use std::sync::atomic::Ordering;
use std::sync::Arc;

use tauri::{AppHandle, CloseRequestApi, ExitRequestApi, Manager, Window};
use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};

use crate::state::AppState;

/// Counts active or starting Chromium profiles across running handles, starting profiles, and persisted launches.
pub async fn active_profile_count(state: &AppState) -> usize {
    state.launcher.active_profile_count().await
}

/// Formats the Russian exit confirmation prompt with proper pluralization.
pub fn shutdown_dialog_message(count: usize) -> String {
    let header = match (count % 10, count % 100) {
        (1, n) if n != 11 => format!("Сейчас запущен {count} профиль."),
        (2..=4, n) if !(12..=14).contains(&n) => format!("Сейчас запущено {count} профиля."),
        _ => format!("Сейчас запущено {count} профилей."),
    };
    format!("{header} Закрыть все браузеры и выйти из приложения?")
}

pub fn format_running_profiles_message(count: usize) -> String {
    shutdown_dialog_message(count)
}

/// Returns `true` when `RunEvent::ExitRequested` can proceed without showing a confirmation dialog.
pub fn should_allow_immediate_exit(
    code: Option<i32>,
    confirmed_exit: bool,
    running_count: usize,
) -> bool {
    code.is_some() || confirmed_exit || running_count == 0
}

async fn finalize_graceful_exit(app: &AppHandle) {
    let state = app.state::<AppState>();
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.hide();
    }
    if let Err(err) = state.launcher.stop_all_graceful_checked().await {
        tracing::error!(
            error = %err,
            "Failed to stop all Chromium profiles or finish background cleanup during exit; aborting exit"
        );
        state.closing.store(false, Ordering::Release);
        if let Some(window) = app.get_webview_window("main") {
            let _ = window.unminimize();
            let _ = window.show();
            let _ = window.set_focus();
        }
        app.dialog()
            .message(err)
            .title("Не удалось закрыть все профили")
            .kind(MessageDialogKind::Error)
            .show(|_| {});
        return;
    }
    state.cancel_bg.cancel();
    state.shutdown_local_api().await;
    state.confirmed_exit.store(true, Ordering::Release);
    app.exit(0);
}

fn spawn_exit_confirmation_dialog(app: AppHandle, running_count: usize) {
    tauri::async_runtime::spawn(async move {
        let state = app.state::<AppState>();
        let (tx, rx) = tokio::sync::oneshot::channel();
        app.dialog()
            .message(shutdown_dialog_message(running_count))
            .title("Выход из AntiDebrowser")
            .kind(MessageDialogKind::Warning)
            .buttons(MessageDialogButtons::OkCancelCustom(
                "Закрыть и выйти".to_owned(),
                "Отмена".to_owned(),
            ))
            .show(move |confirmed| {
                let _ = tx.send(confirmed);
            });

        if !rx.await.unwrap_or(false) {
            state.closing.store(false, Ordering::Release);
            return;
        }

        tracing::info!(
            running_count,
            "User confirmed exit with active profiles; stopping Chromium gracefully"
        );
        finalize_graceful_exit(&app).await;
    });
}

/// Handles `WindowEvent::CloseRequested`: hides on macOS; confirms exit on other platforms.
pub fn handle_close_requested(window: &Window, api: &CloseRequestApi) {
    api.prevent_close();

    #[cfg(target_os = "macos")]
    let _ = window.hide();

    #[cfg(not(target_os = "macos"))]
    {
        let app = window.app_handle().clone();
        let Some(state) = app.try_state::<AppState>() else {
            let _ = window.hide();
            return;
        };
        if state.closing.swap(true, Ordering::AcqRel) {
            return;
        }
        tauri::async_runtime::spawn(async move {
            let state = app.state::<AppState>();
            let running = active_profile_count(&state).await;
            if running == 0 {
                finalize_graceful_exit(&app).await;
            } else {
                spawn_exit_confirmation_dialog(app.clone(), running);
            }
        });
    }
}

/// Handles `RunEvent::ExitRequested` (`Cmd+Q` / Dock Quit).
pub fn handle_exit_requested(app: &AppHandle, api: &ExitRequestApi, code: Option<i32>) {
    let Some(state) = app.try_state::<AppState>() else {
        return;
    };
    if code.is_some() || state.confirmed_exit.load(Ordering::Acquire) {
        return;
    }

    api.prevent_exit();
    if state.closing.swap(true, Ordering::AcqRel) {
        return;
    }

    let app_handle = app.clone();
    tauri::async_runtime::spawn(async move {
        let state = app_handle.state::<AppState>();
        let running = active_profile_count(&state).await;
        if should_allow_immediate_exit(code, false, running) {
            finalize_graceful_exit(&app_handle).await;
        } else {
            if let Some(window) = app_handle.get_webview_window("main") {
                let _ = window.unminimize();
                let _ = window.show();
                let _ = window.set_focus();
            }
            spawn_exit_confirmation_dialog(app_handle.clone(), running);
        }
    });
}

/// Final safety net on `RunEvent::Exit` to stop running Chromium profiles and the local API.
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
    tracing::info!("AntiDebrowser exiting; stopping Chromium profiles and local MCP API");
    tauri::async_runtime::block_on(async move {
        launcher.stop_all_graceful().await;
        if let Some(api) = local_api {
            api.shutdown().await;
        }
    });
}
