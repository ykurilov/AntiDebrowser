pub mod commands;
pub mod mcp_installer;
pub mod shutdown;
pub mod state;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use tauri::webview::NewWindowResponse;
use tauri::{AppHandle, Emitter, Manager, RunEvent, WebviewUrl, WebviewWindowBuilder, WindowEvent};
use tauri_plugin_opener::OpenerExt;
use url::Url;

pub use commands::{BootstrapPayload, FingerprintAttestationPayload, McpStatusPayload, PingResponse};
pub use mcp_installer::McpClientInstallStatus;
use state::{default_data_dir, AppState};

/// Tracks whether the user explicitly asked to show the window before initial setup finishes.
struct RevealRequested(AtomicBool);

/// Returns `true` only for AntiDebrowser's own local UI origins:
/// - `tauri://localhost` (bundled production assets on macOS WKWebView)
/// - `http://localhost:1420` and `http://127.0.0.1` (Vite dev server / loopback preview),
///   only in debug builds so a release app never trusts a local web server.
pub fn is_allowed_app_url(url: &Url) -> bool {
    is_allowed_app_url_in_mode(url, cfg!(debug_assertions))
}

fn is_allowed_app_url_in_mode(url: &Url, allow_dev_origins: bool) -> bool {
    match url.scheme() {
        "tauri" => url.host_str() == Some("localhost"),
        "http" if allow_dev_origins => match url.host_str() {
            Some("localhost") => url.port() == Some(1420),
            Some("127.0.0.1") => true,
            _ => false,
        },
        _ => false,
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

fn build_main_window(app: &AppHandle, background: bool) -> tauri::Result<()> {
    let nav_app = app.clone();

    #[allow(unused_mut)]
    let mut builder = WebviewWindowBuilder::new(app, "main", WebviewUrl::default())
        .title("AntiDebrowser")
        .inner_size(1240.0, 800.0)
        .min_inner_size(980.0, 640.0)
        .resizable(true)
        .visible(!background)
        .on_navigation(move |url| {
            if is_allowed_app_url(url) {
                return true;
            }
            if matches!(url.scheme(), "http" | "https") {
                if let Err(err) = nav_app.opener().open_url(url.as_str(), None::<&str>) {
                    tracing::warn!(url = %url, error = %err, "Failed to open external URL via opener");
                }
            } else {
                tracing::warn!(url = %url, "Blocked disallowed navigation in WKWebView");
            }
            false
        })
        .on_new_window(|url, _features| {
            tracing::debug!(url = %url, "Denied new webview window request");
            NewWindowResponse::Deny
        });

    #[cfg(target_os = "macos")]
    {
        builder = builder
            .title_bar_style(tauri::TitleBarStyle::Overlay)
            .hidden_title(true)
            .traffic_light_position(tauri::LogicalPosition::new(18.0, 27.0));
    }

    let window = builder.build()?;
    let reveal = app.state::<RevealRequested>().0.load(Ordering::Acquire);
    if reveal {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    } else if background {
        let _ = window.hide();
    }

    Ok(())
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
        .invoke_handler(tauri::generate_handler![
            commands::ping,
            commands::get_bootstrap,
            commands::list_profiles,
            commands::create_profile,
            commands::update_profile,
            commands::trash_profile,
            commands::restore_profile,
            commands::purge_profile,
            commands::clone_profile,
            commands::set_keep_open,
            commands::start_profile,
            commands::stop_profile,
            commands::focus_profile,
            commands::get_runtime_views,
            commands::generate_fingerprint_preview,
            commands::capture_profile_fingerprint,
            commands::parse_proxy_input,
            commands::check_proxy_spec,
            commands::check_locale_timezone_mismatch,
            commands::list_groups,
            commands::create_group,
            commands::rename_group,
            commands::delete_group,
            commands::list_extensions,
            commands::install_extension,
            commands::install_extension_from_webstore,
            commands::delete_extension,
            commands::list_runtimes,
            commands::download_cft_runtime,
            commands::download_patched_chromium_runtime,
            commands::get_settings,
            commands::save_settings,
            commands::get_mcp_status,
            commands::list_profile_credentials,
            commands::create_profile_credential,
            commands::update_profile_credential,
            commands::delete_profile_credential,
            commands::get_mcp_clients_status,
            commands::install_mcp_for_client,
            commands::uninstall_mcp_for_client,
        ])
        .setup(move |app| {
            let data_dir = default_data_dir();
            let app_state = AppState::open(data_dir.clone()).map_err(|err| {
                tracing::error!(data_dir = %data_dir.display(), error = %err, "Failed to initialize AppState");
                Box::new(err) as Box<dyn std::error::Error>
            })?;

            // Start authenticated loopback MCP control API immediately so agent-runtime.json (0600)
            // is written before the window opens and any MCP client connects.
            match tauri::async_runtime::block_on(
                app_state.start_local_api(env!("CARGO_PKG_VERSION").to_owned()),
            ) {
                Ok(port) => {
                    tracing::info!(
                        port,
                        data_dir = %data_dir.display(),
                        "Authenticated local MCP control API ready on 127.0.0.1"
                    );
                }
                Err(err) => {
                    tracing::error!(
                        error = %err,
                        data_dir = %data_dir.display(),
                        "Failed to start authenticated local MCP control API"
                    );
                }
            }

            // Subscribe BEFORE spawning startup reconciliation so recovered survivor events are never missed.
            let mut status_rx = app_state.launcher.subscribe_status();
            let profiles_changed_rx = app_state.subscribe_profiles_changed();
            let cancel_bg = app_state.cancel_bg.clone();
            let startup_launcher = Arc::clone(&app_state.launcher);
            let startup_store = Arc::clone(&app_state.store);
            let startup_data_dir_str = app_state.data_dir_str();

            // Register state before building the window so initial UI IPC calls always succeed.
            app.manage(app_state);

            // Forward profile CRUD changes made via the local MCP control API to the UI.
            if let Some(mut profiles_rx) = profiles_changed_rx {
                let profiles_app = app.handle().clone();
                let profiles_cancel = cancel_bg.clone();
                tauri::async_runtime::spawn(async move {
                    loop {
                        tokio::select! {
                            _ = profiles_cancel.cancelled() => break,
                            recv = profiles_rx.recv() => {
                                match recv {
                                    Ok(()) => {
                                        let _ = profiles_app.emit("profiles:changed", ());
                                    }
                                    Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                                        tracing::warn!(skipped, "local_api profiles:changed receiver lagged");
                                        let _ = profiles_app.emit("profiles:changed", ());
                                    }
                                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                                }
                            }
                        }
                    }
                });
            }

            // Forward real-time Chromium lifecycle updates to the UI over Tauri events.
            let status_app = app.handle().clone();
            let status_cancel = cancel_bg.clone();
            tauri::async_runtime::spawn(async move {
                loop {
                    tokio::select! {
                        _ = status_cancel.cancelled() => break,
                        recv = status_rx.recv() => {
                            match recv {
                                Ok(view) => {
                                    let _ = status_app.emit("profile:status", view);
                                }
                                Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                                    tracing::warn!(skipped, "profile:status receiver lagged");
                                    // Some status events were dropped: ask the UI to resync profiles and statuses.
                                    let _ = status_app.emit("profiles:changed", ());
                                }
                                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                            }
                        }
                    }
                }
            });

            // Reconcile surviving Chromium instances, then auto-start persistent keep_open profiles.
            let startup_cancel = cancel_bg.clone();
            tauri::async_runtime::spawn(async move {
                if startup_cancel.is_cancelled() {
                    return;
                }
                match startup_launcher.reconcile_survivors().await {
                    Ok(recovered) => {
                        if !recovered.is_empty() {
                            tracing::info!(
                                count = recovered.len(),
                                "Reconciled surviving Chromium profiles"
                            );
                        }
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "Failed to reconcile surviving profiles");
                    }
                }

                if startup_cancel.is_cancelled() {
                    return;
                }

                let auto_start_keep_open = startup_store
                    .get_settings(&startup_data_dir_str)
                    .map(|s| s.auto_start_keep_open)
                    .unwrap_or(true);

                if auto_start_keep_open {
                    let outcomes = startup_launcher
                        .auto_start_persistent_profiles(startup_cancel)
                        .await;
                    if !outcomes.is_empty() {
                        tracing::info!(
                            attempted = outcomes.len(),
                            "Completed auto-start pass for keep_open profiles"
                        );
                    }
                }
            });

            build_main_window(app.handle(), background)?;
            Ok(())
        })
        .on_window_event(|window, event| {
            if window.label() == "main" {
                if let WindowEvent::CloseRequested { api, .. } = event {
                    shutdown::handle_close_requested(window, api);
                }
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
        RunEvent::ExitRequested { api, code, .. } => {
            shutdown::handle_exit_requested(app_handle, &api, code);
        }
        RunEvent::Exit => {
            shutdown::handle_app_exit(app_handle);
        }
        _ => {}
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    use antidebrowser_core::launcher::{CloseOutcome, LaunchOutcome};
    use antidebrowser_core::models::{
        AppSettings, CloneMode, FingerprintVerdict, ObservedFingerprint, PacingConfig, PlatformOs,
        ProfileCreateInput, ProfileLifecycleState, ProfileRuntimeView, ProfileUpdateInput,
        ProxyScheme, ThemePreference, WebRtcPolicy,
    };
    use antidebrowser_core::store::ProfileListFilter;
    use uuid::Uuid;

    struct TempDataDir(PathBuf);

    impl TempDataDir {
        fn new(label: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "antidebrowser-shell-{label}-{}",
                Uuid::new_v4().simple()
            ));
            std::fs::create_dir_all(&dir).expect("create temp data_dir");
            Self(dir)
        }

        fn open_state(&self) -> AppState {
            AppState::open(self.0.clone()).expect("open AppState")
        }
    }

    impl Drop for TempDataDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn ping_command_returns_core_health() {
        let res = commands::ping();
        assert!(res.ok);
        assert_eq!(res.app_name, "AntiDebrowser");
        assert_eq!(res.core.app_id, "com.antidebrowser.desktop");
        assert_eq!(res.core.engine, "chromium");
    }

    #[test]
    fn default_data_dir_points_to_app_identifier() {
        let dir = state::default_data_dir();
        assert_eq!(
            dir.file_name().and_then(|n| n.to_str()),
            Some("com.antidebrowser.desktop")
        );
        #[cfg(target_os = "macos")]
        assert!(dir
            .to_string_lossy()
            .contains("Library/Application Support/com.antidebrowser.desktop"));
        assert!(state::host_cores() >= 1);
    }

    #[test]
    fn wkwebview_url_guard_allows_only_app_origins() {
        assert!(is_allowed_app_url(&Url::parse("tauri://localhost").unwrap()));
        assert!(is_allowed_app_url(
            &Url::parse("tauri://localhost/index.html").unwrap()
        ));
        assert!(is_allowed_app_url(
            &Url::parse("http://localhost:1420/").unwrap()
        ));
        assert!(is_allowed_app_url(
            &Url::parse("http://127.0.0.1:1420/settings").unwrap()
        ));
        assert!(!is_allowed_app_url(
            &Url::parse("http://localhost:3000/").unwrap()
        ));
        assert!(!is_allowed_app_url(
            &Url::parse("https://example.com").unwrap()
        ));
        assert!(!is_allowed_app_url(
            &Url::parse("http://evil.example.com").unwrap()
        ));
        assert!(!is_allowed_app_url(&Url::parse("file:///etc/passwd").unwrap()));
    }

    #[test]
    fn dev_server_origins_are_allowed_only_when_dev_flag_is_set() {
        let dev_server = Url::parse("http://localhost:1420/").unwrap();
        let loopback = Url::parse("http://127.0.0.1:1420/").unwrap();
        let bundled = Url::parse("tauri://localhost/index.html").unwrap();

        assert!(is_allowed_app_url_in_mode(&bundled, false));
        assert!(!is_allowed_app_url_in_mode(&dev_server, false));
        assert!(!is_allowed_app_url_in_mode(&loopback, false));
        assert!(is_allowed_app_url_in_mode(&dev_server, true));
        assert!(is_allowed_app_url_in_mode(&loopback, true));
    }

    #[test]
    fn extension_in_use_by_running_profile_blocks_deletion() {
        let tmp = TempDataDir::new("ext-in-use");
        let state = tmp.open_state();
        let with_ext = commands::create_profile_impl(
            &state,
            ProfileCreateInput {
                name: "With Extension".to_owned(),
                extensions: vec!["ext-1".to_owned()],
                ..ProfileCreateInput::default()
            },
        )
        .expect("create profile with extension");
        let without_ext = commands::create_profile_impl(
            &state,
            ProfileCreateInput {
                name: "Without Extension".to_owned(),
                ..ProfileCreateInput::default()
            },
        )
        .expect("create profile without extension");
        let profiles = vec![with_ext.clone(), without_ext.clone()];

        let view = |profile_id: &str, state: ProfileLifecycleState| ProfileRuntimeView {
            profile_id: profile_id.to_owned(),
            state,
            pid: Some(1),
            debug_port: None,
            relay_port: None,
            needs_restart: false,
            keep_open: false,
            started_at: None,
            error: None,
        };

        // No live profiles -> deletion allowed.
        assert!(commands::ensure_extension_not_in_use(&profiles, &[], "ext-1").is_ok());
        // Live profile without that extension -> allowed.
        assert!(commands::ensure_extension_not_in_use(
            &profiles,
            &[view(&without_ext.id, ProfileLifecycleState::Running)],
            "ext-1"
        )
        .is_ok());
        // Stopped profile with the extension -> allowed.
        assert!(commands::ensure_extension_not_in_use(
            &profiles,
            &[view(&with_ext.id, ProfileLifecycleState::Stopped)],
            "ext-1"
        )
        .is_ok());
        // Running profile with the extension -> blocked with a clear Russian message.
        let err = commands::ensure_extension_not_in_use(
            &profiles,
            &[view(&with_ext.id, ProfileLifecycleState::Running)],
            "ext-1",
        )
        .expect_err("running profile using extension must block deletion");
        assert_eq!(
            err.into_string(),
            "Сначала остановите запущенные профили с этим расширением"
        );
    }

    #[test]
    fn shutdown_dialog_pluralizes_russian_profile_count() {
        assert_eq!(
            shutdown::shutdown_dialog_message(1),
            "Сейчас запущен 1 профиль. Закрыть все браузеры и выйти из приложения?"
        );
        assert_eq!(
            shutdown::shutdown_dialog_message(2),
            "Сейчас запущено 2 профиля. Закрыть все браузеры и выйти из приложения?"
        );
        assert_eq!(
            shutdown::shutdown_dialog_message(5),
            "Сейчас запущено 5 профилей. Закрыть все браузеры и выйти из приложения?"
        );
        assert_eq!(
            shutdown::shutdown_dialog_message(11),
            "Сейчас запущено 11 профилей. Закрыть все браузеры и выйти из приложения?"
        );
        assert_eq!(
            shutdown::shutdown_dialog_message(21),
            "Сейчас запущен 21 профиль. Закрыть все браузеры и выйти из приложения?"
        );
        assert_eq!(
            shutdown::format_running_profiles_message(3),
            shutdown::shutdown_dialog_message(3)
        );
    }

    #[test]
    fn exit_requested_guard_respects_code_confirmed_flag_and_active_profiles() {
        // Explicit exit code (app.exit(0)) always proceeds without prompting.
        assert!(shutdown::should_allow_immediate_exit(Some(0), false, 3));
        // Already-confirmed exit always proceeds.
        assert!(shutdown::should_allow_immediate_exit(None, true, 3));
        // Zero active profiles exits immediately without dialog.
        assert!(shutdown::should_allow_immediate_exit(None, false, 0));
        // Active profiles without prior confirmation must show confirmation dialog.
        assert!(!shutdown::should_allow_immediate_exit(None, false, 1));
        assert!(!shutdown::should_allow_immediate_exit(None, false, 4));
    }

    #[tokio::test]
    async fn app_state_profile_crud_trash_clone_and_purge_lifecycle() {
        let tmp = TempDataDir::new("profile-crud");
        let state = tmp.open_state();

        let created = commands::create_profile_impl(
            &state,
            ProfileCreateInput {
                name: "Alpha Work".to_owned(),
                group_name: "Clients".to_owned(),
                tags: vec!["google".to_owned(), "warm".to_owned()],
                notes: "Primary workspace".to_owned(),
                platform_os: Some(PlatformOs::MacOs),
                keep_open: true,
                ..ProfileCreateInput::default()
            },
        )
        .expect("create profile");

        assert_eq!(created.name, "Alpha Work");
        assert_eq!(created.group_name, "Clients");
        assert!(created.keep_open);
        assert_eq!(created.trashed_at, 0);

        let updated = commands::update_profile_impl(
            &state,
            &created.id,
            ProfileUpdateInput {
                name: Some("Alpha Work Renamed".to_owned()),
                notes: Some("Updated notes".to_owned()),
                ..ProfileUpdateInput::default()
            },
        )
        .expect("update profile");
        assert_eq!(updated.name, "Alpha Work Renamed");
        assert_eq!(updated.notes, "Updated notes");
        assert_eq!(updated.serial, created.serial);

        let toggled = commands::set_keep_open_impl(&state, &created.id, false)
            .expect("set_keep_open false");
        assert!(!toggled.keep_open);

        // Clone settings only
        let cloned = commands::clone_profile_impl(
            &state,
            &created.id,
            Some("Alpha Clone".to_owned()),
            CloneMode::SettingsOnly,
        )
        .await
        .expect("clone profile");
        assert_ne!(cloned.id, created.id);
        assert_ne!(cloned.fingerprint.seed, created.fingerprint.seed);
        assert_eq!(cloned.name, "Alpha Clone");

        // Trash, verify hidden from default list, then restore
        let trashed = commands::trash_profile_impl(&state, &created.id)
            .await
            .expect("trash profile");
        assert!(trashed.trashed_at > 0);
        assert!(!trashed.keep_open);

        let active_list = commands::list_profiles_impl(&state, ProfileListFilter::default())
            .expect("list active profiles");
        assert_eq!(active_list.len(), 1);
        assert_eq!(active_list[0].id, cloned.id);

        let trashed_list = commands::list_profiles_impl(
            &state,
            ProfileListFilter {
                trashed_only: true,
                ..ProfileListFilter::default()
            },
        )
        .expect("list trashed profiles");
        assert_eq!(trashed_list.len(), 1);
        assert_eq!(trashed_list[0].id, created.id);

        let restored = commands::restore_profile_impl(&state, &created.id)
            .expect("restore profile");
        assert_eq!(restored.trashed_at, 0);

        // Purge cloned profile
        commands::purge_profile_impl(&state, &cloned.id)
            .await
            .expect("purge profile");
        assert!(state.store.get_profile(&cloned.id).unwrap().is_none());
    }

    #[tokio::test]
    async fn trash_profile_rejects_busy_profile_with_clear_russian_error() {
        let tmp = TempDataDir::new("trash-busy");
        let state = tmp.open_state();

        let created = commands::create_profile_impl(
            &state,
            ProfileCreateInput {
                name: "Busy Profile".to_owned(),
                ..ProfileCreateInput::default()
            },
        )
        .expect("create profile");

        // Persist a launch record to simulate an active/starting Chromium process.
        state
            .store
            .upsert_launch(&antidebrowser_core::models::LaunchRecord {
                profile_id: created.id.clone(),
                pid: 99999,
                debug_port: 9444,
                relay_port: None,
                ws_url: "ws://127.0.0.1:9444/devtools/browser/test".to_owned(),
                started_at: 1_700_000_000_000,
                binary_path: "/usr/bin/true".to_owned(),
                binary_sha256: "deadbeef".to_owned(),
                user_data_dir: state.profiles_root().join(&created.id).to_string_lossy().into_owned(),
                persona_digest: "abc".to_owned(),
                persona_json: "{}".to_owned(),
                headless: false,
            })
            .expect("insert launch");

        let err = commands::trash_profile_impl(&state, &created.id)
            .await
            .expect_err("busy profile must not be trashed");
        assert!(
            err.into_string().contains("Сначала остановите профиль"),
            "expected clear Russian error"
        );
    }

    #[test]
    fn proxy_parsing_fingerprint_preview_and_settings_persistence() {
        let tmp = TempDataDir::new("proxy-fp-settings");
        let state = tmp.open_state();

        // Proxy parsing
        let spec = commands::parse_proxy_input_impl(
            "socks5://alice:s3cr3t@198.51.100.10:1080",
            Some(ProxyScheme::Http),
        )
        .expect("parse socks5 URL");
        assert_eq!(spec.scheme, ProxyScheme::Socks5);
        assert_eq!(spec.host, "198.51.100.10");
        assert_eq!(spec.port, 1080);
        assert_eq!(spec.username, "alice");
        assert_eq!(spec.password.expose(), "s3cr3t");

        let bad_err = commands::parse_proxy_input_impl("   ", None)
            .expect_err("empty proxy must fail");
        assert!(!bad_err.into_string().is_empty());

        // Fingerprint preview
        let fp = commands::generate_fingerprint_preview_impl(
            &state,
            PlatformOs::Windows,
            Some("Europe/Berlin"),
            Some("de-DE"),
        );
        assert!(fp.seed >= 1);
        assert_eq!(fp.platform_os, PlatformOs::Windows);
        assert_eq!(fp.timezone, "Europe/Berlin");
        assert_eq!(fp.locale, "de");
        assert!(fp.user_agent.contains("Windows NT 10.0"));

        // Locale/timezone mismatch helper
        assert!(
            commands::check_locale_timezone_mismatch("ru-RU".to_owned(), "America/New_York".to_owned())
                .is_some()
        );
        assert!(
            commands::check_locale_timezone_mismatch("de-DE".to_owned(), "Europe/Berlin".to_owned())
                .is_none()
        );

        // Settings persistence
        let saved = commands::save_settings_impl(
            &state,
            AppSettings {
                theme: ThemePreference::Dark,
                active_runtime_id: Some("managed-cft-136".to_owned()),
                custom_chromium_path: None,
                auto_start_keep_open: false,
                default_webrtc_policy: WebRtcPolicy::DefaultPublicInterfaceOnly,
                data_dir: String::new(),
                default_agent_profile_id: None,
                pacing: PacingConfig::default(),
            },
        )
        .expect("save settings");
        assert_eq!(saved.theme, ThemePreference::Dark);
        assert_eq!(saved.active_runtime_id.as_deref(), Some("managed-cft-136"));
        assert!(!saved.auto_start_keep_open);
        assert_eq!(saved.data_dir, state.data_dir_str());

        let reloaded = commands::get_settings_impl(&state).expect("get settings");
        assert_eq!(reloaded, saved);
    }

    #[tokio::test]
    async fn extension_install_from_dir_and_delete_roundtrip() {
        let tmp = TempDataDir::new("ext-install");
        let state = tmp.open_state();

        let src_ext = tmp.0.join("sample_ext");
        std::fs::create_dir_all(&src_ext).unwrap();
        std::fs::write(
            src_ext.join("manifest.json"),
            br#"{"manifest_version": 3, "name": "Demo Shield", "version": "1.0.0"}"#,
        )
        .unwrap();

        let rec = commands::install_extension_impl(&state, &src_ext.to_string_lossy())
            .await
            .expect("install extension");
        assert_eq!(rec.name, "Demo Shield");
        assert!(PathBuf::from(&rec.load_dir).join("manifest.json").is_file());
        assert_eq!(state.store.list_extensions().unwrap().len(), 1);

        commands::delete_extension_impl(&state, &rec.id)
            .await
            .expect("delete extension");
        assert!(state.store.list_extensions().unwrap().is_empty());
        assert!(!PathBuf::from(&rec.load_dir).exists());

        // Invalid Chrome Web Store input must return a clear Russian error
        let ws_err = commands::install_extension_from_webstore_impl(
            &state,
            "https://example.com/not-a-webstore-url",
            None,
        )
        .await
        .expect_err("invalid webstore url must fail");
        assert!(
            ws_err.into_string().contains("Chrome Web Store"),
            "expected Russian Chrome Web Store validation message"
        );
    }

    #[tokio::test]
    async fn all_ipc_dtos_serialize_with_expected_contract_fields() {
        let tmp = TempDataDir::new("dto-serde");
        let state = tmp.open_state();

        let profile = commands::create_profile_impl(
            &state,
            ProfileCreateInput {
                name: "Serde Check".to_owned(),
                ..ProfileCreateInput::default()
            },
        )
        .expect("create profile");

        // 1. BootstrapPayload (snake_case) includes active and trashed profiles
        let trashed_profile = commands::create_profile_impl(
            &state,
            ProfileCreateInput {
                name: "Trashed Serde Check".to_owned(),
                ..ProfileCreateInput::default()
            },
        )
        .expect("create second profile");
        commands::trash_profile_impl(&state, &trashed_profile.id)
            .await
            .expect("trash second profile");

        let bootstrap = commands::get_bootstrap_impl(&state)
            .await
            .expect("get_bootstrap");
        assert!(
            bootstrap.profiles.iter().any(|p| p.id == trashed_profile.id && p.trashed_at > 0),
            "get_bootstrap must include trashed profiles so Trash section persists across restarts"
        );
        let bs_json = serde_json::to_value(&bootstrap).expect("serialize BootstrapPayload");
        assert!(bs_json.get("profiles").is_some());
        assert!(bs_json.get("runtime_views").is_some());
        assert!(bs_json.get("groups").is_some());
        assert!(bs_json.get("extensions").is_some());
        assert!(bs_json.get("runtimes").is_some());
        assert!(bs_json.get("active_runtime").is_some());
        assert!(bs_json.get("settings").is_some());
        assert!(bs_json.get("core").is_some());

        // 2. FingerprintAttestationPayload (snake_case)
        let att = FingerprintAttestationPayload {
            observed: ObservedFingerprint::default(),
            verdict: FingerprintVerdict {
                matched: true,
                mismatches: Vec::new(),
                checked_at: 1_700_000_000_000,
            },
            profile: profile.clone(),
        };
        let att_json = serde_json::to_value(&att).expect("serialize FingerprintAttestationPayload");
        assert!(att_json.get("observed").is_some());
        assert!(att_json.get("verdict").is_some());
        assert!(att_json.get("profile").is_some());

        // 3. LaunchOutcome & CloseOutcome (snake_case)
        let launch_outcome = LaunchOutcome {
            runtime: ProfileRuntimeView {
                profile_id: profile.id.clone(),
                state: ProfileLifecycleState::Running,
                pid: Some(12345),
                debug_port: Some(9333),
                relay_port: Some(18080),
                needs_restart: false,
                keep_open: false,
                started_at: Some(1_700_000_000_000),
                error: None,
            },
            already_open: false,
            owned_by_connection: false,
            keep_open: false,
            warning: Some("Тестовое предупреждение GeoIP".to_owned()),
        };
        let lo_json = serde_json::to_value(&launch_outcome).expect("serialize LaunchOutcome");
        assert!(lo_json.get("runtime").is_some());
        assert_eq!(lo_json.get("already_open"), Some(&serde_json::json!(false)));
        assert_eq!(
            lo_json.get("owned_by_connection"),
            Some(&serde_json::json!(false))
        );
        assert_eq!(lo_json.get("keep_open"), Some(&serde_json::json!(false)));
        assert_eq!(
            lo_json.get("warning"),
            Some(&serde_json::json!("Тестовое предупреждение GeoIP"))
        );

        let close_outcome = CloseOutcome {
            closed: true,
            kept_open: false,
            keep_open: false,
        };
        let co_json = serde_json::to_value(&close_outcome).expect("serialize CloseOutcome");
        assert_eq!(co_json.get("closed"), Some(&serde_json::json!(true)));
        assert_eq!(co_json.get("kept_open"), Some(&serde_json::json!(false)));
        assert_eq!(co_json.get("keep_open"), Some(&serde_json::json!(false)));

        // 4. PingResponse (camelCase preserved)
        let ping_json = serde_json::to_value(commands::ping()).expect("serialize PingResponse");
        assert_eq!(ping_json.get("ok"), Some(&serde_json::json!(true)));
        assert_eq!(
            ping_json.get("appName"),
            Some(&serde_json::json!("AntiDebrowser"))
        );
        assert!(ping_json.get("core").is_some());
    }

    #[tokio::test]
    async fn local_api_lifecycle_and_get_mcp_status_contract() {
        use antidebrowser_core::local_api::{read_runtime_descriptor, runtime_descriptor_path};

        let tmp = TempDataDir::new("mcp-status");
        let state = tmp.open_state();

        // Before LocalApiHandle starts: ready = false, port = None
        let initial = commands::get_mcp_status_impl(&state);
        assert!(!initial.ready);
        assert_eq!(initial.port, None);
        assert_eq!(initial.tools_count, 29);
        assert_eq!(
            initial.runtime_file,
            runtime_descriptor_path(&state.data_dir).to_string_lossy()
        );
        assert!(initial.binary_path.ends_with("antidebrowser-mcp"));

        // Verify sibling binary resolution when antidebrowser-mcp sits beside current_exe
        let fake_bundle_dir = tmp.0.join("AntiDebrowser.app/Contents/MacOS");
        std::fs::create_dir_all(&fake_bundle_dir).unwrap();
        let fake_exe = fake_bundle_dir.join("antidebrowser");
        let fake_mcp = fake_bundle_dir.join("antidebrowser-mcp");
        std::fs::write(&fake_exe, b"").unwrap();
        std::fs::write(&fake_mcp, b"").unwrap();
        assert_eq!(
            commands::resolve_mcp_binary_path_from(Some(&fake_exe)),
            fake_mcp.to_string_lossy()
        );
        assert_eq!(
            commands::resolve_mcp_binary_path_from(Some(&tmp.0.join("no-sibling/antidebrowser"))),
            commands::FALLBACK_MCP_BINARY_PATH
        );

        // Start LocalApiHandle -> descriptor written with 0600, get_mcp_status reports live port
        let port = state
            .start_local_api("0.1.0-test".to_owned())
            .await
            .expect("start local API");
        assert!(port > 0);

        let desc_path = runtime_descriptor_path(&state.data_dir);
        assert!(desc_path.is_file(), "agent-runtime.json must exist after start");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&desc_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "agent-runtime.json must be chmod 0600");
        }
        let desc = read_runtime_descriptor(&state.data_dir).expect("read runtime descriptor");
        assert_eq!(desc.port, port);
        assert_eq!(desc.app_version, "0.1.0-test");

        let running = commands::get_mcp_status_impl(&state);
        assert!(running.ready);
        assert_eq!(running.port, Some(port));
        assert_eq!(running.tools_count, 29);
        let parsed_cfg: serde_json::Value =
            serde_json::from_str(&running.config_json).expect("valid config_json");
        assert_eq!(
            parsed_cfg["mcpServers"]["antidebrowser"]["command"],
            serde_json::json!(running.binary_path)
        );
        assert_eq!(
            parsed_cfg["mcpServers"]["antidebrowser"]["args"],
            serde_json::json!([])
        );

        // Shutdown removes descriptor and resets status
        state.shutdown_local_api().await;
        assert!(
            !desc_path.exists(),
            "agent-runtime.json must be removed on clean shutdown"
        );
        let after = commands::get_mcp_status_impl(&state);
        assert!(!after.ready);
        assert_eq!(after.port, None);
    }

    #[test]
    fn profile_credentials_ipc_crud_never_exposes_password() {
        use antidebrowser_core::models::{
            CredentialCreateInput, CredentialUpdateInput, RedactedString,
        };

        let tmp = TempDataDir::new("creds-ipc");
        let state = tmp.open_state();

        let profile = commands::create_profile_impl(
            &state,
            ProfileCreateInput {
                name: "Vault Profile".to_owned(),
                ..ProfileCreateInput::default()
            },
        )
        .expect("create profile");

        assert!(commands::list_profile_credentials_impl(&state, &profile.id)
            .expect("empty list")
            .is_empty());

        let created = commands::create_profile_credential_impl(
            &state,
            &profile.id,
            CredentialCreateInput {
                label: "Suno".to_owned(),
                origin_pattern: "suno.com".to_owned(),
                username: "artist@example.com".to_owned(),
                password: RedactedString::new("super-secret-pw"),
                notes: "Music account".to_owned(),
            },
        )
        .expect("create credential");

        let serialized = serde_json::to_value(&created).expect("serialize CredentialSummary");
        assert!(serialized.get("password").is_none(), "summary must never contain password");
        assert_eq!(created.label, "Suno");
        assert_eq!(created.origin_pattern, "suno.com");
        assert_eq!(created.username, "artist@example.com");

        let listed = commands::list_profile_credentials_impl(&state, &profile.id).expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0], created);

        // Partial update with empty password preserves existing secret
        let updated = commands::update_profile_credential_impl(
            &state,
            &created.id,
            CredentialUpdateInput {
                label: Some("Suno Studio".to_owned()),
                notes: Some("Updated note".to_owned()),
                password: None,
                ..CredentialUpdateInput::default()
            },
        )
        .expect("update credential");
        assert_eq!(updated.label, "Suno Studio");
        assert_eq!(updated.notes, "Updated note");
        let secret = state
            .store
            .get_credential_secret(&created.id)
            .expect("get secret")
            .expect("secret exists");
        assert_eq!(secret.password.expose(), "super-secret-pw");

        assert!(commands::delete_profile_credential_impl(&state, &created.id).expect("delete"));
        assert!(!commands::delete_profile_credential_impl(&state, &created.id).expect("delete twice"));
        assert!(commands::list_profile_credentials_impl(&state, &profile.id)
            .expect("list after delete")
            .is_empty());
    }
}
