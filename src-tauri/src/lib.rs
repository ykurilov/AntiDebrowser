pub mod commands;
pub mod mcp_installer;
pub mod shutdown;
pub mod state;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde::Serialize;
use tauri::webview::NewWindowResponse;
use tauri::{AppHandle, Emitter, Manager, RunEvent, WebviewUrl, WebviewWindowBuilder, WindowEvent};
use tauri_plugin_dialog::{DialogExt, MessageDialogKind};
use tauri_plugin_opener::OpenerExt;
use tokio::sync::broadcast::{self, error::RecvError};
use tokio_util::sync::CancellationToken;
use url::Url;

pub use commands::{
    BootstrapPayload, FingerprintAttestationPayload, McpStatusPayload, PingResponse,
    ProxyCheckCommandResponse, SavedProxyCreateCommandInput, SavedProxyUpdateCommandInput,
    UpdateCheckResult, UpdaterProgressEvent, UpdaterStage,
};
pub use mcp_installer::McpClientInstallStatus;
use state::{default_data_dir, AppState};

struct RevealRequested(AtomicBool);

pub fn is_allowed_app_url(url: &Url) -> bool {
    is_allowed_app_url_in_mode(url, cfg!(debug_assertions))
}

fn is_allowed_app_url_in_mode(url: &Url, allow_dev_origins: bool) -> bool {
    match url.scheme() {
        "tauri" => url.host_str() == Some("localhost"),
        "http" | "https" if url.host_str() == Some("tauri.localhost") && url.port().is_none() => true,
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
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    }
}

fn spawn_event_bridge<T: Clone + Serialize + Send + 'static>(
    app: AppHandle,
    mut rx: broadcast::Receiver<T>,
    cancel: CancellationToken,
    event_name: &'static str,
    lag_event_name: &'static str,
) {
    tauri::async_runtime::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                recv = rx.recv() => match recv {
                    Ok(payload) => { let _ = app.emit(event_name, payload); }
                    Err(RecvError::Lagged(skipped)) => {
                        tracing::warn!(skipped, event = event_name, "event receiver lagged");
                        let _ = app.emit(lag_event_name, ());
                    }
                    Err(RecvError::Closed) => break,
                }
            }
        }
    });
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
            if is_allowed_app_url(url) { return true; }
            if matches!(url.scheme(), "http" | "https") {
                let _ = nav_app.opener().open_url(url.as_str(), None::<&str>);
            } else {
                tracing::warn!(url = %url, "Blocked disallowed navigation in WKWebView");
            }
            false
        })
        .on_new_window(|_, _| NewWindowResponse::Deny);

    #[cfg(target_os = "macos")]
    {
        builder = builder
            .title_bar_style(tauri::TitleBarStyle::Overlay)
            .hidden_title(true)
            .traffic_light_position(tauri::LogicalPosition::new(18.0, 27.0));
    }

    let window = builder.build()?;
    if app.state::<RevealRequested>().0.load(Ordering::Acquire) {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    } else if background {
        let _ = window.hide();
    }
    Ok(())
}

pub(crate) fn format_startup_error_message(err: &antidebrowser_core::store::StoreError) -> String {
    format!(
        "Не удалось открыть базу данных или зашифрованное хранилище AntiDebrowser.\n\n\
        Проверьте права доступа к папке данных и доступность системной Связки ключей (Keychain), затем перезапустите приложение.\n\n\
        Подробности: {err}"
    )
}

pub fn run() -> i32 {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")))
        .try_init();

    let background = std::env::args().any(|arg| arg == "--background");
    let app = match tauri::Builder::default()
        .manage(RevealRequested(AtomicBool::new(!background)))
        .plugin(tauri_plugin_single_instance::init(|app, args, _| {
            if !args.iter().any(|arg| arg == "--background") { reveal_main_window(app); }
        }))
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .invoke_handler(tauri::generate_handler![
            commands::ping, commands::get_bootstrap, commands::list_profiles, commands::create_profile,
            commands::update_profile, commands::trash_profile, commands::restore_profile, commands::purge_profile,
            commands::list_profile_backups, commands::create_profile_backup,
            commands::restore_profile_backup, commands::delete_profile_backup,
            commands::clone_profile, commands::set_keep_open, commands::start_profile, commands::stop_profile,
            commands::focus_profile, commands::get_runtime_views, commands::generate_fingerprint_preview,
            commands::capture_profile_fingerprint, commands::parse_proxy_input, commands::check_proxy_spec,
            commands::list_saved_proxies, commands::reveal_saved_proxy, commands::create_saved_proxy,
            commands::update_saved_proxy, commands::delete_saved_proxy, commands::check_saved_proxy,
            commands::check_all_saved_proxies,
            commands::check_locale_timezone_mismatch, commands::list_groups, commands::create_group,
            commands::rename_group, commands::delete_group, commands::list_extensions, commands::install_extension,
            commands::install_extension_from_webstore, commands::delete_extension, commands::list_runtimes,
            commands::download_cft_runtime, commands::download_patched_chromium_runtime,
            commands::set_custom_chromium_path, commands::get_settings,
            commands::save_settings, commands::patch_settings, commands::get_mcp_status, commands::list_profile_credentials,
            commands::create_profile_credential, commands::update_profile_credential,
            commands::delete_profile_credential, commands::get_mcp_clients_status,
            commands::install_mcp_for_client, commands::uninstall_mcp_for_client,
            commands::check_for_update, commands::install_available_update,
        ])
        .setup(move |app| {
            let data_dir = default_data_dir();
            let app_state = match AppState::open(data_dir.clone()) {
                Ok(state) => state,
                Err(err) => {
                    let msg = format_startup_error_message(&err);
                    tracing::error!(error = %err, "Failed to initialize AntiDebrowser storage/vault");
                    app.dialog()
                        .message(msg)
                        .title("Не удалось запустить AntiDebrowser")
                        .kind(MessageDialogKind::Error)
                        .blocking_show();
                    return Err(Box::new(err) as Box<dyn std::error::Error>);
                }
            };
            if let Err(err) = tauri::async_runtime::block_on(app_state.start_local_api(env!("CARGO_PKG_VERSION").to_owned())) {
                tracing::error!(error = %err, "Failed to start local MCP API");
            }
            let status_rx = app_state.launcher.subscribe_status();
            let profiles_rx = app_state.subscribe_profiles_changed();
            let cancel_bg = app_state.cancel_bg.clone();
            let (launcher, store, data_dir_str) = (Arc::clone(&app_state.launcher), Arc::clone(&app_state.store), app_state.data_dir_str());
            app.manage(app_state);

            if let Some(rx) = profiles_rx {
                spawn_event_bridge(app.handle().clone(), rx, cancel_bg.clone(), "profiles:changed", "profiles:changed");
            }
            spawn_event_bridge(app.handle().clone(), status_rx, cancel_bg.clone(), "profile:status", "profiles:changed");

            tauri::async_runtime::spawn(async move {
                if cancel_bg.is_cancelled() { return; }
                if let Err(err) = launcher.reconcile_survivors().await {
                    tracing::warn!(error = %err, "Failed to reconcile surviving profiles");
                }
                if !cancel_bg.is_cancelled() && store.get_settings(&data_dir_str).map_or(true, |s| s.auto_start_keep_open) {
                    let _ = launcher.auto_start_persistent_profiles(cancel_bg).await;
                }
            });
            build_main_window(app.handle(), background)?;
            Ok(())
        })
        .on_window_event(|window, event| {
            if window.label() == "main" {
                if let WindowEvent::CloseRequested { api, .. } = event { shutdown::handle_close_requested(window, api); }
            }
        })
        .build(tauri::generate_context!())
    {
        Ok(app) => app,
        Err(err) => { tracing::error!("Failed to build AntiDebrowser: {err}"); return 1; }
    };

    app.run_return(|app_handle, event| match event {
        #[cfg(target_os = "macos")]
        RunEvent::Reopen { .. } => reveal_main_window(app_handle),
        RunEvent::ExitRequested { api, code, .. } => shutdown::handle_exit_requested(app_handle, &api, code),
        RunEvent::Exit => shutdown::handle_app_exit(app_handle),
        _ => {}
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    use antidebrowser_core::launcher::{CloseOutcome, LaunchOutcome};
    use antidebrowser_core::local_api::{read_runtime_descriptor, runtime_descriptor_path};
    use antidebrowser_core::models::{
        AppSettings, AppSettingsPatch, CloneMode, CredentialCreateInput, CredentialUpdateInput,
        DomainPacingRule, FingerprintVerdict, LaunchRecord, ObservedFingerprint, PacingConfig,
        PacingMode, PlatformOs, Profile, ProfileCreateInput, ProfileLifecycleState,
        ProfileRuntimeView, ProfileUpdateInput, ProxyCheckResult, ProxyScheme, ProxySpec,
        ProxyStatus, RedactedString, ThemePreference, WebRtcPolicy,
    };
    use antidebrowser_core::store::ProfileListFilter;
    use serde_json::{json, Value};
    use uuid::Uuid;

    struct TempDataDir(PathBuf);
    impl TempDataDir {
        fn new(label: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("antidebrowser-shell-{label}-{}", Uuid::new_v4().simple()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn open_state(&self) -> AppState {
            static INIT_TEST_VAULT: std::sync::Once = std::sync::Once::new();
            INIT_TEST_VAULT.call_once(|| {
                std::env::set_var("ANTIDEBROWSER_VAULT_TEST_KEY", "antidebrowser-shell-test-vault-key");
            });
            AppState::open(self.0.clone()).expect("open AppState")
        }
    }
    impl Drop for TempDataDir { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); } }

    fn mk_profile(state: &AppState, input: ProfileCreateInput) -> Profile {
        state.store.create_profile(input, state.active_chromium_major(), state::host_cores()).unwrap()
    }
    fn mk_view(profile_id: &str, state: ProfileLifecycleState) -> ProfileRuntimeView {
        ProfileRuntimeView { profile_id: profile_id.into(), state, pid: Some(1), debug_port: None, relay_port: None, needs_restart: false, keep_open: false, started_at: None, error: None }
    }
    fn assert_keys(val: &Value, keys: &[&str]) {
        for k in keys { assert!(val.get(*k).is_some(), "missing key '{k}' in {val}"); }
    }

    #[test]
    fn ping_data_dir_url_guard_and_shutdown_helpers() {
        let ping = commands::ping();
        assert!(ping.ok && ping.app_name == "AntiDebrowser");
        assert_eq!((ping.core.app_id.as_str(), ping.core.engine.as_str()), ("com.antidebrowser.desktop", "chromium"));

        let dir = state::default_data_dir();
        assert_eq!(dir.file_name().and_then(|n| n.to_str()), Some("com.antidebrowser.desktop"));
        #[cfg(target_os = "macos")]
        assert!(dir.to_string_lossy().contains("Library/Application Support/com.antidebrowser.desktop"));
        #[cfg(target_os = "windows")]
        assert!(dir.to_string_lossy().ends_with("com.antidebrowser.desktop"));
        assert!(state::host_cores() >= 1);
        assert!(include_str!("lib.rs").contains("traffic_light_position(tauri::LogicalPosition::new(18.0, 27.0))"));

        for (raw, expected) in [
            ("tauri://localhost", true), ("tauri://localhost/index.html", true),
            ("http://tauri.localhost/", true), ("https://tauri.localhost/index.html", true),
            ("http://tauri.localhost.evil.com/", false),
            ("http://localhost:1420/", true), ("http://127.0.0.1:1420/settings", true),
            ("http://localhost:3000/", false), ("https://example.com", false),
            ("http://evil.example.com", false), ("file:///etc/passwd", false),
        ] {
            assert_eq!(is_allowed_app_url(&Url::parse(raw).unwrap()), expected, "url={raw}");
        }
        assert!(is_allowed_app_url_in_mode(&Url::parse("tauri://localhost/index.html").unwrap(), false));
        assert!(is_allowed_app_url_in_mode(&Url::parse("http://tauri.localhost/index.html").unwrap(), false));
        assert!(is_allowed_app_url_in_mode(&Url::parse("https://tauri.localhost/").unwrap(), false));
        assert!(!is_allowed_app_url_in_mode(&Url::parse("http://localhost:1420/").unwrap(), false));
        assert!(!is_allowed_app_url_in_mode(&Url::parse("http://127.0.0.1:1420/").unwrap(), false));
        assert!(is_allowed_app_url_in_mode(&Url::parse("http://localhost:1420/").unwrap(), true));

        for (n, expected) in [
            (1, "Сейчас запущен 1 профиль. Закрыть все браузеры и выйти из приложения?"),
            (2, "Сейчас запущено 2 профиля. Закрыть все браузеры и выйти из приложения?"),
            (5, "Сейчас запущено 5 профилей. Закрыть все браузеры и выйти из приложения?"),
            (11, "Сейчас запущено 11 профилей. Закрыть все браузеры и выйти из приложения?"),
            (21, "Сейчас запущен 21 профиль. Закрыть все браузеры и выйти из приложения?"),
        ] {
            assert_eq!(shutdown::shutdown_dialog_message(n), expected);
        }
        assert_eq!(shutdown::format_running_profiles_message(3), shutdown::shutdown_dialog_message(3));
        assert!(shutdown::should_allow_immediate_exit(Some(0), false, 3) && shutdown::should_allow_immediate_exit(None, true, 3) && shutdown::should_allow_immediate_exit(None, false, 0));
        assert!(!shutdown::should_allow_immediate_exit(None, false, 1) && !shutdown::should_allow_immediate_exit(None, false, 4));
    }

    #[tokio::test]
    async fn profile_crud_trash_clone_purge_and_busy_rejection() {
        let tmp = TempDataDir::new("profile-crud");
        let state = tmp.open_state();

        let created = mk_profile(&state, ProfileCreateInput {
            name: "Alpha Work".into(), group_name: "Clients".into(), tags: vec!["google".into(), "warm".into()],
            notes: "Primary workspace".into(), platform_os: Some(PlatformOs::MacOs), keep_open: true, ..Default::default()
        });
        assert!(created.keep_open && created.trashed_at == 0 && created.group_name == "Clients");

        let updated = state.store.update_profile(&created.id, ProfileUpdateInput {
            name: Some("Alpha Work Renamed".into()), notes: Some("Updated notes".into()), ..Default::default()
        }).unwrap();
        assert_eq!((updated.name.as_str(), updated.notes.as_str(), updated.serial), ("Alpha Work Renamed", "Updated notes", created.serial));
        assert!(!state.store.set_keep_open(&created.id, false).unwrap().keep_open);

        let cloned = commands::clone_profile_impl(&state, &created.id, Some("Alpha Clone".into()), CloneMode::SettingsOnly).await.unwrap();
        assert_ne!((&cloned.id, cloned.fingerprint.seed), (&created.id, created.fingerprint.seed));

        let trashed = commands::trash_profile_impl(&state, &created.id).await.unwrap();
        assert!(trashed.trashed_at > 0 && !trashed.keep_open);
        assert_eq!(state.store.list_profiles(&ProfileListFilter::default()).unwrap().len(), 1);
        assert_eq!(state.store.list_profiles(&ProfileListFilter { trashed_only: true, ..Default::default() }).unwrap()[0].id, created.id);
        assert_eq!(commands::restore_profile_impl(&state, &created.id).await.unwrap().trashed_at, 0);

        commands::trash_profile_impl(&state, &cloned.id).await.unwrap();
        commands::purge_profile_impl(&state, &cloned.id).await.unwrap();
        assert!(state.store.get_profile(&cloned.id).unwrap().is_none());

        state.store.upsert_launch(&LaunchRecord {
            profile_id: created.id.clone(), pid: 99999, debug_port: 9444, relay_port: None,
            ws_url: "ws://127.0.0.1:9444/devtools/browser/test".into(), started_at: 1_700_000_000_000,
            binary_path: "/usr/bin/true".into(), binary_sha256: "deadbeef".into(),
            user_data_dir: state.profiles_root().join(&created.id).to_string_lossy().into_owned(),
            persona_digest: "abc".into(), persona_json: "{}".into(), headless: false,
        }).unwrap();
        assert!(commands::trash_profile_impl(&state, &created.id).await.unwrap_err().into_string().contains("Сначала остановите профиль"));
    }

    #[test]
    fn proxy_fingerprint_settings_and_extension_in_use_guard() {
        let tmp = TempDataDir::new("proxy-fp-settings");
        let state = tmp.open_state();

        let spec = commands::parse_proxy_input("socks5://alice:s3cr3t@198.51.100.10:1080".into(), Some(ProxyScheme::Http)).unwrap();
        assert_eq!((spec.scheme, spec.host.as_str(), spec.port, spec.username.as_str(), spec.password.expose()), (ProxyScheme::Socks5, "198.51.100.10", 1080, "alice", "s3cr3t"));
        assert!(commands::parse_proxy_input("   ".into(), None).is_err());

        let fp = commands::generate_fingerprint_preview_impl(&state, PlatformOs::Windows, Some("Europe/Berlin"), Some("de-DE"));
        assert!(fp.seed >= 1 && fp.platform_os == PlatformOs::Windows && fp.timezone == "Europe/Berlin" && fp.locale == "de-DE" && fp.user_agent.contains("Windows NT 10.0"));
        assert!(commands::check_locale_timezone_mismatch("ru-RU".into(), "America/New_York".into()).is_some());
        assert!(commands::check_locale_timezone_mismatch("de-DE".into(), "Europe/Berlin".into()).is_none());

        let saved = commands::save_settings_impl(&state, AppSettings {
            theme: ThemePreference::Dark, active_runtime_id: Some("managed-cft-136".into()), custom_chromium_path: None,
            auto_start_keep_open: false, default_webrtc_policy: WebRtcPolicy::DefaultPublicInterfaceOnly,
            data_dir: String::new(), default_agent_profile_id: None, pacing: PacingConfig::default(),
        }).unwrap();
        assert_eq!(saved.data_dir, state.data_dir_str());
        assert_eq!(state.store.get_settings(&state.data_dir_str()).unwrap(), saved);

        // patch_settings_impl updates theme/default_agent_profile_id atomically without clobbering pacing
        let profile_for_default = mk_profile(&state, ProfileCreateInput { name: "Default Agent".into(), ..Default::default() });
        state.store.patch_settings(&state.data_dir_str(), &AppSettingsPatch {
            pacing: Some(PacingConfig {
                default_mode: PacingMode::Normal,
                domain_rules: vec![DomainPacingRule { domain: "suno.com".into(), mode: PacingMode::Careful }],
            }),
            ..Default::default()
        }).unwrap();
        let patched = commands::patch_settings_impl(&state, AppSettingsPatch {
            theme: Some(ThemePreference::Light),
            default_agent_profile_id: Some(Some(profile_for_default.id.clone())),
            ..Default::default()
        }).unwrap();
        assert_eq!(patched.theme, ThemePreference::Light);
        assert_eq!(patched.default_agent_profile_id.as_deref(), Some(profile_for_default.id.as_str()));
        assert_eq!(patched.pacing.domain_rules.len(), 1);
        assert_eq!(patched.pacing.domain_rules[0].domain, "suno.com");
        let cleared = commands::patch_settings_impl(&state, AppSettingsPatch {
            default_agent_profile_id: Some(None),
            ..Default::default()
        }).unwrap();
        assert!(cleared.default_agent_profile_id.is_none());
        assert_eq!(cleared.pacing.domain_rules.len(), 1);

        let with_ext = mk_profile(&state, ProfileCreateInput { name: "With Ext".into(), extensions: vec!["ext-1".into()], ..Default::default() });
        let without_ext = mk_profile(&state, ProfileCreateInput { name: "No Ext".into(), ..Default::default() });
        let profiles = vec![with_ext.clone(), without_ext.clone()];
        assert!(commands::ensure_extension_not_in_use(&profiles, &[], "ext-1").is_ok());
        assert!(commands::ensure_extension_not_in_use(&profiles, &[mk_view(&without_ext.id, ProfileLifecycleState::Running)], "ext-1").is_ok());
        assert!(commands::ensure_extension_not_in_use(&profiles, &[mk_view(&with_ext.id, ProfileLifecycleState::Stopped)], "ext-1").is_ok());
        assert_eq!(commands::ensure_extension_not_in_use(&profiles, &[mk_view(&with_ext.id, ProfileLifecycleState::Running)], "ext-1").unwrap_err().into_string(), "Сначала остановите запущенные профили с этим расширением");
    }

    #[tokio::test]
    async fn extension_install_delete_and_ipc_dto_contracts() {
        let tmp = TempDataDir::new("ext-and-dto");
        let state = tmp.open_state();

        let src_ext = tmp.0.join("sample_ext");
        std::fs::create_dir_all(&src_ext).unwrap();
        std::fs::write(src_ext.join("manifest.json"), br#"{"manifest_version": 3, "name": "Demo Shield", "version": "1.0.0"}"#).unwrap();
        let rec = commands::install_extension_impl(&state, &src_ext.to_string_lossy()).await.unwrap();
        assert!(rec.name == "Demo Shield" && PathBuf::from(&rec.load_dir).join("manifest.json").is_file());
        commands::delete_extension_impl(&state, &rec.id).await.unwrap();
        assert!(state.store.list_extensions().unwrap().is_empty() && !PathBuf::from(&rec.load_dir).exists());
        assert!(commands::install_extension_from_webstore_impl(&state, "https://example.com/not-webstore", None).await.unwrap_err().into_string().contains("Chrome Web Store"));

        let profile = mk_profile(&state, ProfileCreateInput { name: "Serde Check".into(), ..Default::default() });
        let trashed = mk_profile(&state, ProfileCreateInput { name: "Trashed".into(), ..Default::default() });
        commands::trash_profile_impl(&state, &trashed.id).await.unwrap();

        let bootstrap = commands::get_bootstrap_impl(&state).await.unwrap();
        assert!(bootstrap.profiles.iter().any(|p| p.id == trashed.id && p.trashed_at > 0));
        assert_keys(&serde_json::to_value(&bootstrap).unwrap(), &["profiles", "runtime_views", "groups", "extensions", "runtimes", "active_runtime", "settings", "core"]);

        let att = FingerprintAttestationPayload { observed: ObservedFingerprint::default(), verdict: FingerprintVerdict { matched: true, mismatches: vec![], checked_at: 1_700_000_000_000 }, profile: profile.clone() };
        assert_keys(&serde_json::to_value(&att).unwrap(), &["observed", "verdict", "profile"]);

        let lo = serde_json::to_value(LaunchOutcome { runtime: mk_view(&profile.id, ProfileLifecycleState::Running), already_open: false, owned_by_connection: false, keep_open: false, warning: Some("Тестовое предупреждение GeoIP".into()) }).unwrap();
        assert_eq!(lo["warning"], json!("Тестовое предупреждение GeoIP"));
        assert_keys(&lo, &["runtime", "already_open", "owned_by_connection", "keep_open"]);
        assert_eq!(serde_json::to_value(CloseOutcome { closed: true, kept_open: false, keep_open: false }).unwrap(), json!({ "closed": true, "kept_open": false, "keep_open": false }));
        let ping_json = serde_json::to_value(commands::ping()).unwrap();
        assert_eq!((ping_json["ok"].as_bool(), ping_json["appName"].as_str()), (Some(true), Some("AntiDebrowser")));
    }

    #[tokio::test]
    async fn local_api_lifecycle_get_mcp_status_and_credentials_crud() {
        let tmp = TempDataDir::new("mcp-and-creds");
        let state = tmp.open_state();

        let initial = commands::get_mcp_status_impl(&state);
        assert!(!initial.ready && initial.port.is_none() && initial.tools_count == 29 && initial.binary_path.ends_with(commands::MCP_BINARY_NAME));
        assert_eq!(initial.runtime_file, runtime_descriptor_path(&state.data_dir).to_string_lossy());

        let fake_dir = tmp.0.join("AntiDebrowserInstall");
        std::fs::create_dir_all(&fake_dir).unwrap();
        let (fake_exe, fake_mcp) = (fake_dir.join("antidebrowser"), fake_dir.join(commands::MCP_BINARY_NAME));
        std::fs::write(&fake_exe, b"").unwrap();
        std::fs::write(&fake_mcp, b"").unwrap();
        assert_eq!(commands::resolve_mcp_binary_path_from(Some(&fake_exe)), fake_mcp.to_string_lossy());
        assert_eq!(commands::resolve_mcp_binary_path_from(Some(&tmp.0.join("none/antidebrowser"))), commands::fallback_mcp_binary_path());

        let port = state.start_local_api("0.1.0-test".into()).await.unwrap();
        let desc_path = runtime_descriptor_path(&state.data_dir);
        assert!(desc_path.is_file() && read_runtime_descriptor(&state.data_dir).unwrap().port == port);
        #[cfg(unix)]
        { use std::os::unix::fs::PermissionsExt; assert_eq!(std::fs::metadata(&desc_path).unwrap().permissions().mode() & 0o777, 0o600); }

        let running = commands::get_mcp_status_impl(&state);
        assert!(running.ready && running.port == Some(port) && running.tools_count == 29);
        assert_eq!(serde_json::from_str::<Value>(&running.config_json).unwrap()["mcpServers"]["antidebrowser"], json!({ "command": running.binary_path, "args": ["serve"] }));

        state.shutdown_local_api().await;
        assert!(!desc_path.exists() && !commands::get_mcp_status_impl(&state).ready);

        let profile = mk_profile(&state, ProfileCreateInput { name: "Vault".into(), ..Default::default() });
        assert!(state.store.list_credentials(&profile.id).unwrap().is_empty());
        let created = state.store.create_credential(&profile.id, CredentialCreateInput {
            label: "Suno".into(), origin_pattern: "suno.com".into(), username: "artist@example.com".into(),
            password: RedactedString::new("super-secret-pw"), notes: "Music account".into(),
        }).unwrap();
        assert!(serde_json::to_value(&created).unwrap().get("password").is_none());
        assert_eq!(state.store.list_credentials(&profile.id).unwrap(), vec![created.clone()]);

        let updated = state.store.update_credential(&created.id, CredentialUpdateInput {
            label: Some("Suno Studio".into()), notes: Some("Updated note".into()), password: None, ..Default::default()
        }).unwrap();
        assert_eq!((updated.label.as_str(), updated.notes.as_str()), ("Suno Studio", "Updated note"));
        assert_eq!(state.store.get_credential_secret(&created.id).unwrap().unwrap().password.expose(), "super-secret-pw");
        assert!(state.store.delete_credential(&created.id).unwrap() && !state.store.delete_credential(&created.id).unwrap());
    }

    #[tokio::test]
    async fn delete_extension_rejects_when_referencing_profile_is_busy() {
        let tmp = TempDataDir::new("ext-busy-guard");
        let state = tmp.open_state();

        let src_ext = tmp.0.join("busy_ext");
        std::fs::create_dir_all(&src_ext).unwrap();
        std::fs::write(src_ext.join("manifest.json"), br#"{"manifest_version": 3, "name": "Busy Guard", "version": "1.0.0"}"#).unwrap();
        let rec = commands::install_extension_impl(&state, &src_ext.to_string_lossy()).await.unwrap();
        let profile = mk_profile(&state, ProfileCreateInput {
            name: "Starting Profile".into(),
            extensions: vec![rec.id.clone()],
            ..Default::default()
        });

        // Simulate a launch record in DB while runtime_views() is empty (early startup / un-reconciled survivor)
        state.store.upsert_launch(&LaunchRecord {
            profile_id: profile.id.clone(), pid: 88888, debug_port: 9455, relay_port: None,
            ws_url: "ws://127.0.0.1:9455/devtools/browser/test".into(), started_at: 1_700_000_000_000,
            binary_path: "/usr/bin/true".into(), binary_sha256: "deadbeef".into(),
            user_data_dir: state.profiles_root().join(&profile.id).to_string_lossy().into_owned(),
            persona_digest: "abc".into(), persona_json: "{}".into(), headless: false,
        }).unwrap();

        let err = commands::delete_extension_impl(&state, &rec.id).await.unwrap_err();
        assert!(err.into_string().contains("профил"));
        assert_eq!(state.store.list_extensions().unwrap().len(), 1);
        assert!(PathBuf::from(&rec.load_dir).is_dir());

        // Once the profile is no longer busy, deletion succeeds
        state.store.delete_launch(&profile.id).unwrap();
        commands::delete_extension_impl(&state, &rec.id).await.unwrap();
        assert!(state.store.list_extensions().unwrap().is_empty());
        assert!(!PathBuf::from(&rec.load_dir).exists());
    }

    #[test]
    fn persist_proxy_check_skips_stale_proxy_and_clears_quarantine() {
        let tmp = TempDataDir::new("proxy-check-race");
        let state = tmp.open_state();

        let proxy_a = commands::parse_proxy_input("socks5://u1:p1@198.51.100.1:1080".into(), None).unwrap();
        let proxy_b = commands::parse_proxy_input("socks5://u2:p2@198.51.100.2:1080".into(), None).unwrap();
        let working = ProxyCheckResult {
            status: ProxyStatus::Working, failure_reason: None, diagnostic_message: "OK".into(),
            exit_ip: Some("203.0.113.10".into()), direct_ip: Some("192.0.2.1".into()),
            rotating: false, latency_ms: Some(42), geo: None, attempts: vec![], checked_at: 1_700_000_000_000,
            udp_supported: None, region_changed_from: None, last_known_country_code: None,
        };

        let profile = mk_profile(&state, ProfileCreateInput {
            name: "Proxy Race".into(), proxy: Some(proxy_a.clone()), ..Default::default()
        });
        state.store.update_profile(&profile.id, ProfileUpdateInput {
            proxy_error: Some("Old quarantine".into()), ..Default::default()
        }).unwrap();

        // Stale proxy B check must NOT overwrite profile currently configured with proxy A
        assert!(!commands::persist_proxy_check_if_unchanged(&state, &profile.id, &proxy_b, &working).unwrap());
        let p = state.store.get_profile(&profile.id).unwrap().unwrap();
        assert!(p.last_proxy_check.is_none());
        assert_eq!(p.proxy_error.as_deref(), Some("Old quarantine"));

        // Matching proxy A check saves result AND clears stale quarantine
        let persisted_a = commands::persist_proxy_check_if_unchanged(&state, &profile.id, &proxy_a, &working).unwrap();
        assert!(persisted_a);
        let resp_json = serde_json::to_value(ProxyCheckCommandResponse {
            result: working.clone(),
            persisted: persisted_a,
        }).unwrap();
        assert_eq!(resp_json["persisted"], json!(true));
        assert_eq!(resp_json["exit_ip"], json!("203.0.113.10"));
        assert_eq!(resp_json["status"], json!("working"));
        let p = state.store.get_profile(&profile.id).unwrap().unwrap();
        assert_eq!(p.last_proxy_check.as_ref().and_then(|r| r.exit_ip.as_deref()), Some("203.0.113.10"));
        assert!(p.proxy_error.is_none());

        // User switches profile to proxy B; late check for proxy A must be ignored
        state.store.update_profile(&profile.id, ProfileUpdateInput {
            proxy: Some(proxy_b.clone()), ..Default::default()
        }).unwrap();
        let persisted_stale = commands::persist_proxy_check_if_unchanged(&state, &profile.id, &proxy_a, &working).unwrap();
        assert!(!persisted_stale);
        let stale_json = serde_json::to_value(ProxyCheckCommandResponse {
            result: working.clone(),
            persisted: persisted_stale,
        }).unwrap();
        assert_eq!(stale_json["persisted"], json!(false));
        let p = state.store.get_profile(&profile.id).unwrap().unwrap();
        assert!(p.last_proxy_check.is_none());
        assert_eq!(p.proxy, Some(proxy_b));
    }

    #[tokio::test]
    async fn purge_profile_rejects_active_and_restored_profile() {
        let tmp = TempDataDir::new("purge-trashed-guard");
        let state = tmp.open_state();
        let profile = mk_profile(&state, ProfileCreateInput { name: "Restored Guard".into(), ..Default::default() });

        // Active (never trashed) profile cannot be purged
        let err = commands::purge_profile_impl(&state, &profile.id).await.unwrap_err();
        assert!(err.into_string().contains("Профиль уже восстановлен из корзины"));
        assert!(state.store.get_profile(&profile.id).unwrap().is_some());

        // Trashed then restored profile cannot be purged by a stale purge request
        commands::trash_profile_impl(&state, &profile.id).await.unwrap();
        commands::restore_profile_impl(&state, &profile.id).await.unwrap();
        let err = commands::purge_profile_impl(&state, &profile.id).await.unwrap_err();
        assert!(err.into_string().contains("Профиль уже восстановлен из корзины"));
        assert!(state.store.get_profile(&profile.id).unwrap().is_some());

        // update_profile_impl acquires profile lock cleanly when updating extensions
        let src_ext = tmp.0.join("purge_guard_ext");
        std::fs::create_dir_all(&src_ext).unwrap();
        std::fs::write(
            src_ext.join("manifest.json"),
            br#"{"manifest_version": 3, "name": "Purge Guard Ext", "version": "1.0.0"}"#,
        ).unwrap();
        let ext_rec = commands::install_extension_impl(&state, &src_ext.to_string_lossy()).await.unwrap();
        let updated = commands::update_profile_impl(
            &state,
            &profile.id,
            ProfileUpdateInput { extensions: Some(vec![ext_rec.id.clone()]), ..Default::default() },
        ).await.unwrap();
        assert_eq!(updated.extensions, vec![ext_rec.id]);

        // Only a currently trashed profile can be purged
        commands::trash_profile_impl(&state, &profile.id).await.unwrap();
        commands::purge_profile_impl(&state, &profile.id).await.unwrap();
        assert!(state.store.get_profile(&profile.id).unwrap().is_none());
    }

    #[tokio::test]
    async fn reinstall_extension_rejects_when_referencing_profile_is_busy() {
        let tmp = TempDataDir::new("ext-reinstall-guard");
        let state = tmp.open_state();

        let src_ext = tmp.0.join("reinstall_ext");
        std::fs::create_dir_all(&src_ext).unwrap();
        std::fs::write(
            src_ext.join("manifest.json"),
            br#"{"manifest_version": 3, "name": "Reinstall V1", "version": "1.0.0"}"#,
        ).unwrap();
        let rec_v1 = commands::install_extension_impl(&state, &src_ext.to_string_lossy()).await.unwrap();
        assert_eq!(rec_v1.name, "Reinstall V1");

        let profile = mk_profile(&state, ProfileCreateInput {
            name: "Busy Reinstall Profile".into(),
            extensions: vec![rec_v1.id.clone()],
            ..Default::default()
        });
        state.store.upsert_launch(&LaunchRecord {
            profile_id: profile.id.clone(), pid: 88891, debug_port: 9456, relay_port: None,
            ws_url: "ws://127.0.0.1:9456/devtools/browser/test".into(), started_at: 1_700_000_000_000,
            binary_path: "/usr/bin/true".into(), binary_sha256: "deadbeef".into(),
            user_data_dir: state.profiles_root().join(&profile.id).to_string_lossy().into_owned(),
            persona_digest: "abc".into(), persona_json: "{}".into(), headless: false,
        }).unwrap();

        // Modify source manifest to V2 and attempt reinstall while profile is busy
        std::fs::write(
            src_ext.join("manifest.json"),
            br#"{"manifest_version": 3, "name": "Reinstall V2", "version": "2.0.0"}"#,
        ).unwrap();
        let err = commands::install_extension_impl(&state, &src_ext.to_string_lossy()).await.unwrap_err();
        assert!(
            err.into_string().contains("Сначала остановите профили с этим расширением перед его обновлением"),
            "unexpected error message"
        );

        // Disk directory and store must still hold V1 untouched
        let installed_manifest = std::fs::read_to_string(PathBuf::from(&rec_v1.load_dir).join("manifest.json")).unwrap();
        assert!(installed_manifest.contains("Reinstall V1"));
        assert_eq!(state.store.list_extensions().unwrap()[0].name, "Reinstall V1");

        // Webstore reinstall for an existing extension ID must also be rejected while busy
        let err_ws = commands::install_extension_from_webstore_impl(&state, &rec_v1.id, Some("http://127.0.0.1:1")).await.unwrap_err();
        assert!(
            err_ws.into_string().contains("Сначала остановите профили с этим расширением перед его обновлением"),
            "unexpected webstore error message"
        );

        // Once profile stops, reinstall succeeds and updates to V2
        state.store.delete_launch(&profile.id).unwrap();
        let rec_v2 = commands::install_extension_impl(&state, &src_ext.to_string_lossy()).await.unwrap();
        assert_eq!((rec_v2.id.as_str(), rec_v2.name.as_str()), (rec_v1.id.as_str(), "Reinstall V2"));
        let updated_manifest = std::fs::read_to_string(PathBuf::from(&rec_v2.load_dir).join("manifest.json")).unwrap();
        assert!(updated_manifest.contains("Reinstall V2"));
    }

    #[tokio::test]
    async fn set_custom_chromium_path_symlink_validation_and_atomic_runtime_activation() {
        let tmp = TempDataDir::new("custom-runtime-symlink");
        let state = tmp.open_state();

        // Seed a pacing domain rule that must survive runtime activation and custom path updates
        state.store.patch_settings(&state.data_dir_str(), &AppSettingsPatch {
            pacing: Some(PacingConfig {
                default_mode: PacingMode::Normal,
                domain_rules: vec![DomainPacingRule { domain: "instagram.com".into(), mode: PacingMode::Careful }],
            }),
            ..Default::default()
        }).unwrap();

        // Atomic runtime activation preserves pacing
        let activated = commands::activate_runtime_id_impl(&state, "managed-patched-chromium-155").unwrap();
        assert_eq!(activated.active_runtime_id.as_deref(), Some("managed-patched-chromium-155"));
        assert_eq!(activated.pacing.domain_rules.len(), 1);
        assert_eq!(activated.pacing.domain_rules[0].domain, "instagram.com");

        // Create a valid fake Chromium binary and a symlink pointing to it (Unix-only shell script + symlink)
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let real_bin = tmp.0.join("fake-chromium-real");
            std::fs::write(&real_bin, b"#!/bin/sh\necho \"Chromium 155.0.8059.85\"\n").unwrap();
            let mut perms = std::fs::metadata(&real_bin).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&real_bin, perms).unwrap();
            let symlink_bin = tmp.0.join("chromium-symlink");
            std::os::unix::fs::symlink(&real_bin, &symlink_bin).unwrap();

            let info = commands::set_custom_chromium_path_impl(
                &state,
                Some(symlink_bin.to_string_lossy().into_owned()),
            )
            .await
            .unwrap()
            .expect("expected validated RuntimeInfo");
            let canon_real = std::fs::canonicalize(&real_bin).unwrap();
            assert_eq!(info.id, "custom");
            assert_eq!(PathBuf::from(&info.executable_path), canon_real);
            let settings_after = state.store.get_settings(&state.data_dir_str()).unwrap();
            assert_eq!(settings_after.custom_chromium_path.as_deref(), Some(info.executable_path.as_str()));
            assert_eq!(settings_after.pacing.domain_rules.len(), 1);
            assert_eq!(settings_after.pacing.domain_rules[0].domain, "instagram.com");

            // Invalid binary must be rejected without clobbering the previously valid custom_chromium_path
            let bad_bin = tmp.0.join("not-a-browser");
            std::fs::write(&bad_bin, b"#!/bin/sh\necho \"hello world\"\n").unwrap();
            let mut perms = std::fs::metadata(&bad_bin).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&bad_bin, perms).unwrap();
            let err = commands::set_custom_chromium_path_impl(
                &state,
                Some(bad_bin.to_string_lossy().into_owned()),
            )
            .await
            .unwrap_err();
            assert!(err.into_string().contains("Chromium"));
            let settings_unchanged = state.store.get_settings(&state.data_dir_str()).unwrap();
            assert_eq!(settings_unchanged.custom_chromium_path.as_deref(), Some(info.executable_path.as_str()));
        }

        #[cfg(not(unix))]
        {
            let bad_file = tmp.0.join("not-a-browser.txt");
            std::fs::write(&bad_file, b"hello world\n").unwrap();
            let err = commands::set_custom_chromium_path_impl(
                &state,
                Some(bad_file.to_string_lossy().into_owned()),
            )
            .await
            .unwrap_err();
            assert!(err.into_string().contains("Chromium"));
        }

        // Clearing custom path succeeds and preserves pacing
        assert!(commands::set_custom_chromium_path_impl(&state, None).await.unwrap().is_none());
        let settings_cleared = state.store.get_settings(&state.data_dir_str()).unwrap();
        assert!(settings_cleared.custom_chromium_path.is_none());
        assert_eq!(settings_cleared.pacing.domain_rules.len(), 1);
    }

    #[test]
    fn updater_dto_serialization_and_concurrency_guard() {
        let available = UpdateCheckResult {
            available: true,
            current_version: "0.1.0".into(),
            version: Some("0.2.0".into()),
            notes: Some("Улучшена стабильность прокси и автообновление".into()),
            pub_date: Some("2026-12-22T12:00:00Z".into()),
        };
        assert_eq!(
            serde_json::to_value(&available).unwrap(),
            json!({
                "available": true,
                "current_version": "0.1.0",
                "version": "0.2.0",
                "notes": "Улучшена стабильность прокси и автообновление",
                "pub_date": "2026-12-22T12:00:00Z"
            })
        );

        let up_to_date = UpdateCheckResult {
            available: false,
            current_version: "0.1.0".into(),
            version: None,
            notes: None,
            pub_date: None,
        };
        assert_eq!(
            serde_json::to_value(&up_to_date).unwrap(),
            json!({
                "available": false,
                "current_version": "0.1.0",
                "version": null,
                "notes": null,
                "pub_date": null
            })
        );

        assert_eq!(
            serde_json::to_value(&UpdaterProgressEvent {
                stage: UpdaterStage::Downloading,
                downloaded_bytes: 512_000,
                total_bytes: Some(2_048_000),
            })
            .unwrap(),
            json!({
                "stage": "downloading",
                "downloaded_bytes": 512_000,
                "total_bytes": 2_048_000
            })
        );
        assert_eq!(
            serde_json::to_value(&UpdaterProgressEvent {
                stage: UpdaterStage::ClosingProfiles,
                downloaded_bytes: 2_048_000,
                total_bytes: Some(2_048_000),
            })
            .unwrap(),
            json!({
                "stage": "closing_profiles",
                "downloaded_bytes": 2_048_000,
                "total_bytes": 2_048_000
            })
        );
        assert_eq!(
            serde_json::to_value(&UpdaterProgressEvent {
                stage: UpdaterStage::Installing,
                downloaded_bytes: 2_048_000,
                total_bytes: None,
            })
            .unwrap(),
            json!({
                "stage": "installing",
                "downloaded_bytes": 2_048_000,
                "total_bytes": null
            })
        );

        let flag = AtomicBool::new(false);
        {
            let _guard = commands::UpdatingGuard::try_acquire(&flag).expect("first acquire succeeds");
            assert!(flag.load(Ordering::Acquire));
            let err = commands::UpdatingGuard::try_acquire(&flag)
                .err()
                .expect("second concurrent acquire must fail");
            assert!(err.into_string().contains("уже выполняется"));
        }
        assert!(!flag.load(Ordering::Acquire));
        let _reacquired = commands::UpdatingGuard::try_acquire(&flag).expect("acquire after drop succeeds");
    }

    fn crc32_ieee(data: &[u8]) -> u32 {
        let mut crc: u32 = 0xffff_ffff;
        for &byte in data {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xedb8_8320 & mask);
            }
        }
        !crc
    }

    fn build_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for &(name, data) in entries {
            let name_bytes = name.as_bytes();
            let crc = crc32_ieee(data);
            let size = data.len() as u32;
            let offset = out.len() as u32;

            // Local file header
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(data);

            // Central directory header
            central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&size.to_le_bytes());
            central.extend_from_slice(&size.to_le_bytes());
            central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(name_bytes);
        }
        let cd_offset = out.len() as u32;
        let cd_size = central.len() as u32;
        out.extend_from_slice(&central);

        // End of central directory
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[tokio::test]
    async fn unsigned_zip_same_path_reinstall_updates_same_name_and_separates_different_extension() {
        let tmp = TempDataDir::new("unsigned-zip-same-path");
        let state = tmp.open_state();
        let zip_path = tmp.0.join("ext.zip");

        // 1. Install Alpha Ext v1 from ext.zip
        std::fs::write(
            &zip_path,
            build_stored_zip(&[
                ("manifest.json", br#"{"manifest_version":3,"name":"Alpha Ext","version":"1.0.0"}"#),
                ("alpha.js", b"console.log('alpha v1');"),
            ]),
        )
        .unwrap();
        let alpha_v1 = commands::install_extension_impl(&state, &zip_path.to_string_lossy()).await.unwrap();
        assert_eq!(alpha_v1.name, "Alpha Ext");
        assert_eq!(state.store.list_extensions().unwrap().len(), 1);

        // 2. Reinstall Alpha Ext v2 from the same ext.zip (case/trim-insensitive match) -> updates in place
        std::fs::write(
            &zip_path,
            build_stored_zip(&[
                ("manifest.json", br#"{"manifest_version":3,"name":" alpha ext ","version":"2.0.0"}"#),
                ("alpha_v2.js", b"console.log('alpha v2');"),
            ]),
        )
        .unwrap();
        let alpha_v2 = commands::install_extension_impl(&state, &zip_path.to_string_lossy()).await.unwrap();
        assert_eq!(alpha_v2.id, alpha_v1.id, "same extension from same ZIP must update existing record");
        assert_eq!(alpha_v2.load_dir, alpha_v1.load_dir);
        assert_eq!(state.store.list_extensions().unwrap().len(), 1);
        assert!(PathBuf::from(&alpha_v2.load_dir).join("alpha_v2.js").is_file());

        // 3. Install a different unsigned extension Beta Ext overwritten onto the same ext.zip path -> new record
        std::fs::write(
            &zip_path,
            build_stored_zip(&[
                ("manifest.json", br#"{"manifest_version":3,"name":"Beta Ext","version":"1.0.0"}"#),
                ("beta.js", b"console.log('beta v1');"),
            ]),
        )
        .unwrap();
        let beta_v1 = commands::install_extension_impl(&state, &zip_path.to_string_lossy()).await.unwrap();
        assert_ne!(beta_v1.id, alpha_v1.id, "different extension from same ZIP path must get a new id");
        assert_ne!(beta_v1.load_dir, alpha_v1.load_dir, "different extension must not overwrite existing dir");
        assert_ne!(beta_v1.extension_id, alpha_v1.extension_id);
        assert_eq!(state.store.list_extensions().unwrap().len(), 2);
        assert!(PathBuf::from(&alpha_v2.load_dir).join("alpha_v2.js").is_file());
        assert!(PathBuf::from(&beta_v1.load_dir).join("beta.js").is_file());

        // 4. Reinstalling Beta Ext v2 from the same ext.zip updates Beta Ext without touching Alpha Ext
        std::fs::write(
            &zip_path,
            build_stored_zip(&[
                ("manifest.json", br#"{"manifest_version":3,"name":"Beta Ext","version":"2.0.0"}"#),
                ("beta_v2.js", b"console.log('beta v2');"),
            ]),
        )
        .unwrap();
        let beta_v2 = commands::install_extension_impl(&state, &zip_path.to_string_lossy()).await.unwrap();
        assert_eq!(beta_v2.id, beta_v1.id);
        assert_eq!(state.store.list_extensions().unwrap().len(), 2);
        assert!(PathBuf::from(&alpha_v2.load_dir).join("alpha_v2.js").is_file());
        assert!(PathBuf::from(&beta_v2.load_dir).join("beta_v2.js").is_file());
    }

    #[tokio::test]
    async fn saved_proxy_commands_redact_secrets_and_include_in_bootstrap() {
        let tmp = TempDataDir::new("saved-proxies-ipc");
        let state = tmp.open_state();

        let created = commands::create_saved_proxy_impl(
            &state,
            SavedProxyCreateCommandInput {
                name: "Нидерланды — эфир".into(),
                proxy_input: Some("socks5://air_user:TOP_SECRET_AIR_PW@198.51.100.25:1080".into()),
                default_scheme: None,
                spec: None,
                scheme: None,
                host: None,
                port: None,
                username: None,
                password: None,
                note: "Основной".into(),
            },
        )
        .unwrap();
        assert_eq!(created.masked_endpoint, "socks5://•••");
        assert!(created.has_auth && created.has_password);

        // Bootstrap includes saved_proxies without host/port/username/password
        let boot = commands::get_bootstrap_impl(&state).await.unwrap();
        assert_eq!(boot.saved_proxies.len(), 1);
        let boot_json = serde_json::to_string(&boot).unwrap();
        assert!(!boot_json.contains("198.51.100.25"));
        assert!(!boot_json.contains("air_user"));
        assert!(!boot_json.contains("TOP_SECRET_AIR_PW"));

        // Explicit reveal returns host/port/username but NEVER password
        let reveal = commands::reveal_saved_proxy_impl(&state, &created.id).unwrap();
        let reveal_json = serde_json::to_string(&reveal).unwrap();
        assert_eq!(reveal.host, "198.51.100.25");
        assert_eq!(reveal.port, 1080);
        assert_eq!(reveal.username, "air_user");
        assert!(reveal.has_password);
        assert!(!reveal_json.contains("TOP_SECRET_AIR_PW"));
        assert!(!reveal_json.contains("\"password\""));

        // Link profile and delete saved proxy
        let p = mk_profile(
            &state,
            ProfileCreateInput {
                name: "Stream Profile".into(),
                proxy_id: Some(created.id.clone()),
                ..Default::default()
            },
        );
        assert_eq!(commands::list_saved_proxies_impl(&state).unwrap()[0].usage_count, 1);

        let del = commands::delete_saved_proxy_impl(&state, &created.id).await.unwrap();
        assert!(del.deleted);
        assert_eq!(del.affected_profiles, 1);
        assert_eq!(state.store.get_profile(&p.id).unwrap().unwrap().proxy_id, None);
    }

    #[tokio::test]
    async fn delete_saved_proxy_rejects_while_linked_profile_is_busy() {
        let tmp = TempDataDir::new("saved-proxy-busy-delete");
        let state = tmp.open_state();

        let created = commands::create_saved_proxy_impl(
            &state,
            SavedProxyCreateCommandInput {
                name: "Busy Proxy".into(),
                proxy_input: Some("socks5://u:p@198.51.100.33:1080".into()),
                default_scheme: None,
                spec: None,
                scheme: None,
                host: None,
                port: None,
                username: None,
                password: None,
                note: String::new(),
            },
        )
        .unwrap();

        let running_profile = mk_profile(
            &state,
            ProfileCreateInput {
                name: "Активный Эфир".into(),
                proxy_id: Some(created.id.clone()),
                ..Default::default()
            },
        );
        state.store.upsert_launch(&LaunchRecord {
            profile_id: running_profile.id.clone(),
            pid: 99123,
            debug_port: 9461,
            relay_port: None,
            ws_url: "ws://127.0.0.1:9461/devtools/browser/test".into(),
            started_at: 1_700_000_000_000,
            binary_path: "/usr/bin/true".into(),
            binary_sha256: "deadbeef".into(),
            user_data_dir: state.profiles_root().join(&running_profile.id).to_string_lossy().into_owned(),
            persona_digest: "abc".into(),
            persona_json: "{}".into(),
            headless: false,
        }).unwrap();

        let err = commands::delete_saved_proxy_impl(&state, &created.id).await.unwrap_err();
        let msg = err.into_string();
        assert!(msg.contains("Активный Эфир"), "error must name running profile: {msg}");
        assert!(state.store.get_saved_proxy(&created.id).unwrap().is_some());

        // Stopping profile allows deletion
        state.store.delete_launch(&running_profile.id).unwrap();
        let del = commands::delete_saved_proxy_impl(&state, &created.id).await.unwrap();
        assert!(del.deleted);
        assert_eq!(del.affected_profiles, 1);
    }

    #[tokio::test]
    async fn create_profile_backup_rejects_running_profile() {
        let tmp = TempDataDir::new("backup-running-guard");
        let state = tmp.open_state();

        let p = mk_profile(&state, ProfileCreateInput { name: "Running Backup".into(), ..Default::default() });
        let def_dir = state.profiles_root().join(&p.id).join("Default");
        std::fs::create_dir_all(&def_dir).unwrap();
        std::fs::write(def_dir.join("Preferences"), br#"{"ok":true}"#).unwrap();

        state.store.upsert_launch(&LaunchRecord {
            profile_id: p.id.clone(),
            pid: 99124,
            debug_port: 9462,
            relay_port: None,
            ws_url: "ws://127.0.0.1:9462/devtools/browser/test".into(),
            started_at: 1_700_000_000_000,
            binary_path: "/usr/bin/true".into(),
            binary_sha256: "deadbeef".into(),
            user_data_dir: state.profiles_root().join(&p.id).to_string_lossy().into_owned(),
            persona_digest: "abc".into(),
            persona_json: "{}".into(),
            headless: false,
        }).unwrap();

        let err = commands::create_profile_backup_impl(&state, &p.id, None).await.unwrap_err();
        assert!(err.into_string().contains("Сначала закройте профиль"));

        // After stopping profile, backup succeeds
        state.store.delete_launch(&p.id).unwrap();
        let bk = commands::create_profile_backup_impl(&state, &p.id, Some("После закрытия".into()))
            .await
            .unwrap();
        assert_eq!(bk.note, "После закрытия");
    }

    #[tokio::test]
    async fn update_profile_preserves_password_when_switching_inline_proxy_scheme() {
        let tmp = TempDataDir::new("inline-proxy-scheme-switch");
        let state = tmp.open_state();

        let initial_proxy = commands::parse_proxy_input("http://user1:SecretPass99@198.51.100.40:8080".into(), None).unwrap();
        let p = mk_profile(
            &state,
            ProfileCreateInput {
                name: "Inline Scheme".into(),
                proxy: Some(initial_proxy),
                ..Default::default()
            },
        );

        let mut redacted = p.redacted_for_ui().proxy.unwrap();
        assert!(redacted.has_password && redacted.password.is_empty());
        redacted.scheme = ProxyScheme::Socks5;

        let updated = commands::update_profile_impl(
            &state,
            &p.id,
            ProfileUpdateInput { proxy: Some(redacted), ..Default::default() },
        )
        .await
        .unwrap();
        assert_eq!(updated.proxy.as_ref().map(|px| px.scheme), Some(ProxyScheme::Socks5));

        let stored = state.store.get_profile(&p.id).unwrap().unwrap().proxy.unwrap();
        assert_eq!(stored.scheme, ProxyScheme::Socks5);
        assert_eq!(stored.password.expose(), "SecretPass99");
        assert!(stored.has_password);
    }

    #[test]
    fn startup_error_message_mentions_keychain_and_database() {
        let err = antidebrowser_core::store::StoreError::InvalidInput("vault locked".into());
        let msg = format_startup_error_message(&err);
        assert!(msg.contains("Связк") || msg.contains("Keychain"));
        assert!(msg.contains("базу данных"));
        assert!(msg.contains("vault locked"));
    }

    #[tokio::test]
    async fn profile_backup_ipc_create_list_restore_delete_and_purge_cleanup() {
        let tmp = TempDataDir::new("profile-backups-ipc");
        let state = tmp.open_state();

        let p = mk_profile(
            &state,
            ProfileCreateInput {
                name: "Backup Test".into(),
                ..Default::default()
            },
        );
        let def_dir = state.profiles_root().join(&p.id).join("Default");
        std::fs::create_dir_all(def_dir.join("Sessions")).unwrap();
        std::fs::write(def_dir.join("Preferences"), br#"{"stage":1}"#).unwrap();
        std::fs::write(def_dir.join("Sessions/Session_1"), b"tab-data").unwrap();

        assert!(commands::list_profile_backups_impl(&state, &p.id).await.unwrap().is_empty());

        let bk = commands::create_profile_backup_impl(&state, &p.id, Some("Снимок v1".into()))
            .await
            .unwrap();
        assert_eq!(bk.note, "Снимок v1");
        assert!(bk.has_sessions);

        let listed = commands::list_profile_backups_impl(&state, &p.id).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, bk.id);

        // Mutate and restore
        std::fs::write(def_dir.join("Preferences"), br#"{"stage":2}"#).unwrap();
        let res = commands::restore_profile_backup_impl(&state, &p.id, &bk.id).await.unwrap();
        assert_eq!(res.restored_backup_id, bk.id);
        assert!(res.safety_backup_id.is_some());
        assert!(!res.stopped_running_profile);
        assert_eq!(std::fs::read_to_string(def_dir.join("Preferences")).unwrap(), r#"{"stage":1}"#);

        // Delete original backup; safety backup still exists
        assert!(commands::delete_profile_backup_impl(&state, &p.id, &bk.id).await.unwrap());
        assert!(!commands::delete_profile_backup_impl(&state, &p.id, &bk.id).await.unwrap());
        assert_eq!(commands::list_profile_backups_impl(&state, &p.id).await.unwrap().len(), 1);

        // Purge profile removes all remaining backups on disk
        let backups_dir = state.data_dir.join("backups").join(&p.id);
        assert!(backups_dir.is_dir());
        commands::trash_profile_impl(&state, &p.id).await.unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let orig_mode = std::fs::metadata(&backups_dir).unwrap().permissions().mode();
            let mut ro_perms = std::fs::metadata(&backups_dir).unwrap().permissions();
            ro_perms.set_mode(0o500);
            std::fs::set_permissions(&backups_dir, ro_perms).unwrap();

            let err = commands::purge_profile_impl(&state, &p.id).await.unwrap_err();
            assert!(err.into_string().contains("Не удалось удалить снимки профиля"));
            // Profile stays in trash so user can retry after unlocking
            assert!(state.store.get_profile(&p.id).unwrap().is_some());

            let mut rw_perms = std::fs::metadata(&backups_dir).unwrap().permissions();
            rw_perms.set_mode(orig_mode);
            std::fs::set_permissions(&backups_dir, rw_perms).unwrap();
        }

        commands::purge_profile_impl(&state, &p.id).await.unwrap();
        assert!(!backups_dir.exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn purge_profile_preserves_backups_when_purge_trashed_profile_fails() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDataDir::new("purge-preserves-backups-on-err");
        let state = tmp.open_state();

        let p = mk_profile(
            &state,
            ProfileCreateInput {
                name: "Backup Preserve".into(),
                ..Default::default()
            },
        );
        let def_dir = state.profiles_root().join(&p.id).join("Default");
        std::fs::create_dir_all(&def_dir).unwrap();
        std::fs::write(def_dir.join("Preferences"), br#"{"keep":true}"#).unwrap();

        let bk = commands::create_profile_backup_impl(&state, &p.id, Some("Важный снимок".into()))
            .await
            .unwrap();
        commands::trash_profile_impl(&state, &p.id).await.unwrap();

        let profiles_root = state.profiles_root();
        let orig_mode = std::fs::metadata(&profiles_root).unwrap().permissions().mode();
        let mut ro_perms = std::fs::metadata(&profiles_root).unwrap().permissions();
        ro_perms.set_mode(0o500);
        std::fs::set_permissions(&profiles_root, ro_perms).unwrap();

        let purge_res = commands::purge_profile_impl(&state, &p.id).await;

        let mut rw_perms = std::fs::metadata(&profiles_root).unwrap().permissions();
        rw_perms.set_mode(orig_mode);
        std::fs::set_permissions(&profiles_root, rw_perms).unwrap();

        assert!(purge_res.is_err(), "purge must fail when profiles_root is read-only");
        assert!(state.store.get_profile(&p.id).unwrap().is_some(), "profile must remain in store");

        let backups_after = commands::list_profile_backups_impl(&state, &p.id).await.unwrap();
        assert_eq!(backups_after.len(), 1, "backups must be restored after failed purge");
        assert_eq!(backups_after[0].id, bk.id);

        // No leftover .purging-* quarantine directories
        let backups_root = state.data_dir.join("backups");
        let leftover_quarantine = std::fs::read_dir(&backups_root)
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| e.file_name().to_string_lossy().starts_with(".purging-"));
        assert!(!leftover_quarantine, "quarantine dir must be restored, not left behind");

        // Retrying after unlocking succeeds and cleans up backups
        commands::purge_profile_impl(&state, &p.id).await.unwrap();
        assert!(!backups_root.join(&p.id).exists());
    }

    #[tokio::test]
    async fn check_all_saved_proxies_continues_past_corrupted_record() {
        let tmp = TempDataDir::new("check-all-corrupt-proxy");
        let state = tmp.open_state();

        let bad = commands::create_saved_proxy_impl(
            &state,
            SavedProxyCreateCommandInput {
                name: "Corrupt Proxy".into(),
                proxy_input: Some("socks5://user:secret@198.51.100.10:1080".into()),
                default_scheme: None,
                spec: None,
                scheme: None,
                host: None,
                port: None,
                username: None,
                password: None,
                note: String::new(),
            },
        )
        .unwrap();

        // Bind and immediately drop a local port so check_proxy fails fast with ConnectionRefused.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let unused_port = listener.local_addr().unwrap().port();
        drop(listener);

        let good = commands::create_saved_proxy_impl(
            &state,
            SavedProxyCreateCommandInput {
                name: "Healthy Record Proxy".into(),
                proxy_input: Some(format!("http://127.0.0.1:{unused_port}")),
                default_scheme: None,
                spec: None,
                scheme: None,
                host: None,
                port: None,
                username: None,
                password: None,
                note: String::new(),
            },
        )
        .unwrap();
        assert!(good.last_check.is_none());

        // Corrupt the encrypted password of the first saved proxy directly in SQLite.
        let db_path = state.data_dir.join("antidebrowser.sqlite");
        {
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            conn.execute(
                "UPDATE saved_proxies SET password = 'enc:v1:corrupted-ciphertext' WHERE id = ?1",
                rusqlite::params![&bad.id],
            )
            .unwrap();
        }
        assert!(state.store.get_saved_proxy(&bad.id).is_err());

        let err = commands::check_all_saved_proxies_impl(&state)
            .await
            .unwrap_err()
            .into_string();
        assert!(err.contains("Corrupt Proxy"), "error should mention corrupt proxy: {err}");

        // The second proxy must still have been checked and its last_check persisted.
        let refreshed_good = state.store.get_saved_proxy_view(&good.id).unwrap().unwrap();
        assert!(
            refreshed_good.last_check.is_some(),
            "healthy saved proxy must still be checked when an earlier proxy fails to decrypt"
        );
    }

    #[tokio::test]
    async fn delete_saved_proxy_waits_for_linked_profile_locks() {
        let tmp = TempDataDir::new("delete-proxy-locks");
        let state = tmp.open_state();

        let created = commands::create_saved_proxy_impl(
            &state,
            SavedProxyCreateCommandInput {
                name: "Locked Proxy".into(),
                proxy_input: Some("socks5://u:p@198.51.100.55:1080".into()),
                default_scheme: None,
                spec: None,
                scheme: None,
                host: None,
                port: None,
                username: None,
                password: None,
                note: String::new(),
            },
        )
        .unwrap();

        let p1 = mk_profile(
            &state,
            ProfileCreateInput {
                name: "Linked A".into(),
                proxy_id: Some(created.id.clone()),
                ..Default::default()
            },
        );
        let _p2 = mk_profile(
            &state,
            ProfileCreateInput {
                name: "Linked B".into(),
                proxy_id: Some(created.id.clone()),
                ..Default::default()
            },
        );

        let lock1 = state.launcher.get_profile_lock(&p1.id);
        let guard1 = lock1.lock_owned().await;

        let delete_fut = commands::delete_saved_proxy_impl(&state, &created.id);
        tokio::pin!(delete_fut);

        let finished_while_locked = tokio::select! {
            _ = &mut delete_fut => true,
            _ = tokio::time::sleep(std::time::Duration::from_millis(80)) => false,
        };
        assert!(
            !finished_while_locked,
            "delete_saved_proxy_impl must wait for linked profile locks before deleting"
        );

        drop(guard1);
        let del = delete_fut.await.unwrap();
        assert!(del.deleted);
        assert_eq!(del.affected_profiles, 2);
    }

    #[tokio::test]
    async fn corrupted_vault_secrets_allow_reveal_backup_restore_update_and_purge() {
        let tmp = TempDataDir::new("corrupt-vault-seams");
        let state = tmp.open_state();

        let bad_sp = commands::create_saved_proxy_impl(
            &state,
            SavedProxyCreateCommandInput {
                name: "Bad Saved Proxy".into(),
                proxy_input: Some("http://user:secret@198.51.100.77:8080".into()),
                default_scheme: None,
                spec: None,
                scheme: None,
                host: None,
                port: None,
                username: None,
                password: None,
                note: String::new(),
            },
        )
        .unwrap();

        let p_backup = mk_profile(
            &state,
            ProfileCreateInput {
                name: "Corrupt Backup Profile".into(),
                proxy: Some(ProxySpec {
                    scheme: ProxyScheme::Http,
                    host: "198.51.100.78".into(),
                    port: 8080,
                    username: "u".into(),
                    password: "secret".into(),
                    has_password: true,
                }),
                ..Default::default()
            },
        );
        let p_purge = mk_profile(
            &state,
            ProfileCreateInput {
                name: "Corrupt Purge Profile".into(),
                proxy: Some(ProxySpec {
                    scheme: ProxyScheme::Http,
                    host: "198.51.100.79".into(),
                    port: 8080,
                    username: "u".into(),
                    password: "secret".into(),
                    has_password: true,
                }),
                ..Default::default()
            },
        );

        let def_dir = state.profiles_root().join(&p_backup.id).join("Default");
        std::fs::create_dir_all(def_dir.join("Sessions")).unwrap();
        std::fs::write(def_dir.join("Preferences"), br#"{"stage":1}"#).unwrap();
        std::fs::write(def_dir.join("Sessions/Session_1"), b"tab-data").unwrap();

        let db_path = state.data_dir.join("antidebrowser.sqlite");
        {
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            conn.execute(
                "UPDATE saved_proxies SET password = 'enc:v1:corrupted-ciphertext' WHERE id = ?1",
                rusqlite::params![&bad_sp.id],
            )
            .unwrap();
            let bad_proxy_json = serde_json::json!({
                "scheme": "http",
                "host": "198.51.100.78",
                "port": 8080,
                "username": "u",
                "password": "enc:v1:corrupted-ciphertext",
                "has_password": true
            })
            .to_string();
            conn.execute(
                "UPDATE profiles SET proxy_json = ?1 WHERE id IN (?2, ?3)",
                rusqlite::params![&bad_proxy_json, &p_backup.id, &p_purge.id],
            )
            .unwrap();
        }

        // 1. reveal_saved_proxy_impl opens corrupted saved proxy for password replacement.
        let revealed = commands::reveal_saved_proxy_impl(&state, &bad_sp.id).unwrap();
        assert_eq!(revealed.host, "198.51.100.77");
        assert_eq!(revealed.username, "user");
        assert!(revealed.has_password);

        // 2. create_profile_backup_impl and restore_profile_backup_impl work on corrupted profile.
        let backup = commands::create_profile_backup_impl(&state, &p_backup.id, Some("before fix".into()))
            .await
            .unwrap();
        std::fs::write(def_dir.join("Preferences"), br#"{"stage":2}"#).unwrap();
        commands::restore_profile_backup_impl(&state, &p_backup.id, &backup.id)
            .await
            .unwrap();
        assert_eq!(std::fs::read_to_string(def_dir.join("Preferences")).unwrap(), r#"{"stage":1}"#);

        // 3. update_profile_impl rejects keeping unreadable password with descriptive error,
        //    and succeeds when replacing with a new password.
        let keep_err = commands::update_profile_impl(
            &state,
            &p_backup.id,
            ProfileUpdateInput {
                proxy: Some(ProxySpec {
                    scheme: ProxyScheme::Http,
                    host: "198.51.100.78".into(),
                    port: 8080,
                    username: "u".into(),
                    password: "".into(),
                    has_password: true,
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap_err()
        .into_string();
        assert!(
            keep_err.contains("Не удалось расшифровать прежний пароль прокси"),
            "unexpected err: {keep_err}"
        );

        commands::update_profile_impl(
            &state,
            &p_backup.id,
            ProfileUpdateInput {
                proxy: Some(ProxySpec {
                    scheme: ProxyScheme::Http,
                    host: "198.51.100.78".into(),
                    port: 8080,
                    username: "u".into(),
                    password: "new-secret".into(),
                    has_password: true,
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(
            state.store.get_profile(&p_backup.id).unwrap().unwrap().proxy.unwrap().password.expose(),
            "new-secret"
        );

        // 4. Trashed profile with corrupted password can be permanently purged.
        commands::trash_profile_impl(&state, &p_purge.id).await.unwrap();
        commands::purge_profile_impl(&state, &p_purge.id).await.unwrap();
        assert!(state.store.get_profile_lenient(&p_purge.id).unwrap().is_none());
    }

    #[tokio::test]
    async fn purge_legacy_default_profile_and_backups_succeeds() {
        let tmp = TempDataDir::new("purge-legacy-default");
        let state = tmp.open_state();

        let created = mk_profile(
            &state,
            ProfileCreateInput {
                name: "Legacy Default".into(),
                ..Default::default()
            },
        );
        // Simulate a legacy DB row with reserved profile ID "default"
        let db_path = state.data_dir.join("antidebrowser.sqlite");
        {
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            conn.execute(
                "UPDATE profiles SET id = 'default' WHERE id = ?1",
                rusqlite::params![&created.id],
            )
            .unwrap();
        }
        let legacy_profile_dir = state.profiles_root().join("default").join("Default");
        std::fs::create_dir_all(&legacy_profile_dir).unwrap();
        std::fs::write(legacy_profile_dir.join("Preferences"), br#"{"legacy":true}"#).unwrap();

        let legacy_backups_dir = state.data_dir.join("backups").join("default").join("bk_legacy");
        std::fs::create_dir_all(&legacy_backups_dir).unwrap();
        std::fs::write(legacy_backups_dir.join("manifest.json"), b"{}").unwrap();

        commands::trash_profile_impl(&state, "default").await.unwrap();
        commands::purge_profile_impl(&state, "default").await.unwrap();

        assert!(state.store.get_profile_lenient("default").unwrap().is_none());
        assert!(!state.profiles_root().join("default").exists());
        assert!(!state.data_dir.join("backups").join("default").exists());
    }

    #[test]
    fn reconcile_purging_backups_restores_existing_and_cleans_orphaned() {
        let tmp = TempDataDir::new("reconcile-purging-backups");
        let state = tmp.open_state();

        let existing = mk_profile(
            &state,
            ProfileCreateInput {
                name: "Existing Profile".into(),
                ..Default::default()
            },
        );
        let existing_with_live = mk_profile(
            &state,
            ProfileCreateInput {
                name: "Existing With Live Backup".into(),
                ..Default::default()
            },
        );
        let legacy_seed = mk_profile(
            &state,
            ProfileCreateInput {
                name: "Legacy Default".into(),
                ..Default::default()
            },
        );
        let db_path = state.data_dir.join("antidebrowser.sqlite");
        {
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            conn.execute(
                "UPDATE profiles SET id = 'default' WHERE id = ?1",
                rusqlite::params![&legacy_seed.id],
            )
            .unwrap();
        }

        let backups_root = state.data_dir.join("backups");
        let hex = "0123456789abcdef0123456789abcdef";

        let q_existing = backups_root.join(format!(".purging-{}-{hex}", existing.id));
        std::fs::create_dir_all(&q_existing).unwrap();
        std::fs::write(q_existing.join("marker.txt"), b"restored-existing").unwrap();

        let q_legacy = backups_root.join(format!(".purging-default-{hex}"));
        std::fs::create_dir_all(&q_legacy).unwrap();
        std::fs::write(q_legacy.join("marker.txt"), b"restored-default").unwrap();

        let q_orphan = backups_root.join(format!(".purging-p_deadbeef1234-{hex}"));
        std::fs::create_dir_all(&q_orphan).unwrap();
        std::fs::write(q_orphan.join("marker.txt"), b"orphan").unwrap();

        // If live backups/<pid> already exists, it must not be overwritten.
        let live_existing = backups_root.join(&existing_with_live.id);
        std::fs::create_dir_all(&live_existing).unwrap();
        std::fs::write(live_existing.join("marker.txt"), b"keep-live").unwrap();
        let q_existing_dup = backups_root.join(format!(".purging-{}-{hex}", existing_with_live.id));
        std::fs::create_dir_all(&q_existing_dup).unwrap();
        std::fs::write(q_existing_dup.join("marker.txt"), b"old-quarantine").unwrap();

        // Malformed .purging-* directory names should be left untouched (not panicked on).
        let malformed = backups_root.join(".purging-not-a-valid-uuid");
        std::fs::create_dir_all(&malformed).unwrap();

        // Re-opening AppState should invoke reconcile_purging_backups automatically.
        drop(state);
        let reopened = tmp.open_state();

        assert!(!q_existing.exists());
        assert_eq!(
            std::fs::read_to_string(backups_root.join(&existing.id).join("marker.txt")).unwrap(),
            "restored-existing"
        );

        assert!(!q_legacy.exists());
        assert_eq!(
            std::fs::read_to_string(backups_root.join("default").join("marker.txt")).unwrap(),
            "restored-default"
        );

        assert!(!q_orphan.exists());
        assert_eq!(
            std::fs::read_to_string(live_existing.join("marker.txt")).unwrap(),
            "keep-live"
        );
        assert!(malformed.exists());
        drop(reopened);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn purge_profile_returns_ok_when_post_commit_quarantine_cleanup_fails() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDataDir::new("purge-post-commit-cleanup-err");
        let state = tmp.open_state();

        let p = mk_profile(
            &state,
            ProfileCreateInput {
                name: "Post Commit Busy Backup".into(),
                ..Default::default()
            },
        );
        let backups_dir = state.data_dir.join("backups").join(&p.id);
        let locked_sub = backups_dir.join("locked_sub");
        std::fs::create_dir_all(&locked_sub).unwrap();
        std::fs::write(locked_sub.join("busy_file"), b"locked").unwrap();

        commands::trash_profile_impl(&state, &p.id).await.unwrap();

        // Make nested directory read-only so the root probe passes, DB purge commits,
        // and immediate remove_dir_all(&quarantine) fails on locked_sub/busy_file.
        let mut ro_perms = std::fs::metadata(&locked_sub).unwrap().permissions();
        ro_perms.set_mode(0o500);
        std::fs::set_permissions(&locked_sub, ro_perms).unwrap();

        let res = commands::purge_profile_impl(&state, &p.id).await;

        // Find any remaining quarantine dir and restore permissions so cleanup & TempDataDir drop succeed.
        let backups_root = state.data_dir.join("backups");
        let quarantine_dirs: Vec<PathBuf> = std::fs::read_dir(&backups_root)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|path| {
                path.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with(&format!(".purging-{}-", p.id)))
            })
            .collect();
        for q in &quarantine_dirs {
            let sub = q.join("locked_sub");
            if sub.exists() {
                let mut rw = std::fs::metadata(&sub).unwrap().permissions();
                rw.set_mode(0o700);
                let _ = std::fs::set_permissions(&sub, rw);
            }
        }

        assert!(
            res.is_ok(),
            "purge_profile_impl must return Ok(()) once DB purge succeeded, got: {res:?}"
        );
        assert!(state.store.get_profile_lenient(&p.id).unwrap().is_none());

        // Startup reconciliation cleans up any leftover quarantine directory.
        state::reconcile_purging_backups(&state.data_dir, &state.store);
        for q in &quarantine_dirs {
            assert!(!q.exists(), "reconcile_purging_backups should remove orphaned {}", q.display());
        }
    }

    #[tokio::test]
    async fn delete_saved_proxy_rechecks_newly_linked_profile_after_acquiring_locks() {
        let tmp = TempDataDir::new("delete-proxy-lock-race");
        let state = tmp.open_state();

        let created = commands::create_saved_proxy_impl(
            &state,
            SavedProxyCreateCommandInput {
                name: "Race Proxy".into(),
                proxy_input: Some("socks5://u:p@198.51.100.66:1080".into()),
                default_scheme: None,
                spec: None,
                scheme: None,
                host: None,
                port: None,
                username: None,
                password: None,
                note: String::new(),
            },
        )
        .unwrap();

        let p1 = mk_profile(
            &state,
            ProfileCreateInput {
                name: "Initially Linked".into(),
                proxy_id: Some(created.id.clone()),
                ..Default::default()
            },
        );
        let p2 = mk_profile(
            &state,
            ProfileCreateInput {
                name: "Newly Linked Busy".into(),
                ..Default::default()
            },
        );

        let lock1 = state.launcher.get_profile_lock(&p1.id);
        let guard1 = lock1.lock_owned().await;

        let delete_fut = commands::delete_saved_proxy_impl(&state, &created.id);
        tokio::pin!(delete_fut);

        // Let delete_saved_proxy_impl read [p1] and block waiting for p1's lock.
        let finished_early = tokio::select! {
            _ = &mut delete_fut => true,
            _ = tokio::time::sleep(std::time::Duration::from_millis(60)) => false,
        };
        assert!(!finished_early, "delete_saved_proxy_impl should be waiting on p1 lock");

        // Concurrently link p2 to the same proxy and mark p2 as busy/running.
        state
            .store
            .update_profile(
                &p2.id,
                ProfileUpdateInput {
                    proxy_id: Some(created.id.clone()),
                    ..Default::default()
                },
            )
            .unwrap();
        state
            .store
            .upsert_launch(&LaunchRecord {
                profile_id: p2.id.clone(),
                pid: 77777,
                debug_port: 9555,
                relay_port: None,
                ws_url: "ws://127.0.0.1:9555/devtools/browser/test".into(),
                started_at: 1_700_000_000_000,
                binary_path: "/usr/bin/true".into(),
                binary_sha256: "deadbeef".into(),
                user_data_dir: state.profiles_root().join(&p2.id).to_string_lossy().into_owned(),
                persona_digest: "abc".into(),
                persona_json: "{}".into(),
                headless: false,
            })
            .unwrap();

        drop(guard1);

        let err = delete_fut
            .await
            .expect_err("delete_saved_proxy_impl must detect newly linked busy profile p2")
            .into_string();
        assert!(
            err.contains("Newly Linked Busy"),
            "error should mention newly linked busy profile, got: {err}"
        );
        assert!(
            state.store.get_saved_proxy_view(&created.id).unwrap().is_some(),
            "saved proxy must not be deleted while newly linked profile is running"
        );

        // Once p2 stops, deletion succeeds and unlinks both profiles.
        state.store.delete_launch(&p2.id).unwrap();
        let res = commands::delete_saved_proxy_impl(&state, &created.id).await.unwrap();
        assert!(res.deleted);
        assert_eq!(res.affected_profiles, 2);
    }

    #[tokio::test]
    async fn create_profile_impl_forces_host_os_while_existing_foreign_profile_stays_editable() {
        let tmp = TempDataDir::new("create-profile-host-os");
        let state = tmp.open_state();
        let host_os = PlatformOs::host();
        let foreign_os = if host_os == PlatformOs::MacOs { PlatformOs::Windows } else { PlatformOs::MacOs };

        // 1. Direct platform_os override is ignored and forced to host_os
        let p1 = commands::create_profile_impl(
            &state,
            ProfileCreateInput {
                name: "Forced Host OS".into(),
                platform_os: Some(foreign_os),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(p1.fingerprint.platform_os, host_os);

        // 2. Fingerprint with foreign platform_os is reset/regenerated for host_os
        let foreign_fp = commands::generate_fingerprint_preview_impl(&state, foreign_os, Some("Europe/Berlin"), Some("de-DE"));
        assert_eq!(foreign_fp.platform_os, foreign_os);
        let p2 = commands::create_profile_impl(
            &state,
            ProfileCreateInput {
                name: "Reset Foreign FP".into(),
                platform_os: Some(foreign_os),
                fingerprint: Some(foreign_fp),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(p2.fingerprint.platform_os, host_os);

        // 3. Existing legacy profile with foreign OS can still be opened and edited cleanly
        let legacy = state
            .store
            .create_profile(
                ProfileCreateInput {
                    name: "Legacy Foreign".into(),
                    platform_os: Some(foreign_os),
                    ..Default::default()
                },
                state.active_chromium_major(),
                8,
            )
            .unwrap();
        assert_eq!(legacy.fingerprint.platform_os, foreign_os);

        let updated = commands::update_profile_impl(
            &state,
            &legacy.id,
            ProfileUpdateInput {
                name: Some("Legacy Foreign Edited".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(updated.name, "Legacy Foreign Edited");
        assert_eq!(updated.fingerprint.platform_os, foreign_os);
    }
}
