use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use tauri::{AppHandle, CloseRequestApi, Manager, Window};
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

/// Formats the Russian confirmation prompt showing how many Chromium profiles are active.
pub fn format_running_profiles_message(count: usize) -> String {
    let rem10 = count % 10;
    let rem100 = count % 100;
    let header = if rem10 == 1 && rem100 != 11 {
        format!("Сейчас запущен {count} профиль Chromium.")
    } else if (2..=4).contains(&rem10) && !(12..=14).contains(&rem100) {
        format!("Сейчас запущено {count} профиля Chromium.")
    } else {
        format!("Сейчас запущено {count} профилей Chromium.")
    };

    format!(
        "{header}\n\nПри выходе все открытые профили будут корректно остановлены через Browser.close с сохранением сессий. Закрыть профили и выйти?"
    )
}

/// Handles `WindowEvent::CloseRequested` for the main window:
/// - Always prevents immediate window destruction (`api.prevent_close()`).
/// - Guards against concurrent duplicate close events with `AppState::closing`.
/// - If profiles are running: asks confirmation via native `tauri-plugin-dialog`;
///   on confirm hides the window, runs `launcher.stop_all_graceful().await`, then exits.
///   On cancel resets `closing = false` and keeps the window open.
/// - If no profiles are running: on macOS hides the window (keeping app alive in Dock
///   for `RunEvent::Reopen`) and resets `closing = false`.
pub fn handle_close_requested(window: &Window, api: &CloseRequestApi) {
    api.prevent_close();

    let app = window.app_handle().clone();
    let Some(state) = app.try_state::<AppState>() else {
        let _ = window.hide();
        return;
    };

    if state.closing.swap(true, Ordering::AcqRel) {
        tracing::debug!("Ignoring duplicate CloseRequested while shutdown flow is active");
        return;
    }

    let win = window.clone();
    tauri::async_runtime::spawn(async move {
        let state = app.state::<AppState>();
        let running_count = active_profile_count(&state).await;

        if running_count == 0 {
            #[cfg(target_os = "macos")]
            {
                let _ = win.hide();
                state.closing.store(false, Ordering::Release);
            }
            #[cfg(not(target_os = "macos"))]
            {
                state.cancel_bg.cancel();
                state.shutdown_local_api().await;
                app.exit(0);
            }
            return;
        }

        let message = format_running_profiles_message(running_count);
        let (tx, rx) = tokio::sync::oneshot::channel();

        app.dialog()
            .message(message)
            .title("Закрыть AntiDebrowser?")
            .kind(MessageDialogKind::Warning)
            .buttons(MessageDialogButtons::OkCancelCustom(
                "Закрыть профили и выйти".to_owned(),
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
        state.cancel_bg.cancel();
        let _ = win.hide();
        state.shutdown_local_api().await;
        state.launcher.stop_all_graceful().await;
        app.exit(0);
    });
}

/// Handles `RunEvent::Exit` (including macOS `Cmd+Q` and Dock Quit, which bypass `CloseRequested`).
///
/// Cancels background tasks and synchronously awaits `launcher.stop_all_graceful()` so every
/// Chromium instance shuts down via CDP `Browser.close` and flushes cookies/Google sessions.
pub fn handle_app_exit(app: &AppHandle) {
    let Some(state) = app.try_state::<AppState>() else {
        return;
    };

    state.cancel_bg.cancel();
    state.closing.store(true, Ordering::Release);

    let local_api = state.take_local_api();
    let launcher = Arc::clone(&state.launcher);
    tracing::info!(
        "AntiDebrowser exiting; shutting down local MCP API and stopping Chromium profiles gracefully"
    );
    tauri::async_runtime::block_on(async move {
        if let Some(api) = local_api {
            api.shutdown().await;
        }
        launcher.stop_all_graceful().await;
    });
}
