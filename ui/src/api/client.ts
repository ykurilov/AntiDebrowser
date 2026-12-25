import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { open as openDialog } from "@tauri-apps/plugin-dialog";
import type * as T from "../types";
import { mockApi } from "./mock";

export const isTauriRuntime = (): boolean =>
  typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

export function formatError(err: unknown): string {
  if (err instanceof Error) return err.message;
  if (typeof err === "string") return err;
  if (err && typeof err === "object" && "message" in err) return String((err as { message: unknown }).message);
  return String(err);
}

const call = <R>(cmd: string, args: Record<string, unknown> | undefined, fallback: () => Promise<R>): Promise<R> =>
  isTauriRuntime() ? invoke<R>(cmd, args) : fallback();

export const api = {
  ping: () => call<T.PingResponse>("ping", undefined, () => mockApi.ping()),

  async getBootstrap(): Promise<T.BootstrapPayload> {
    if (!isTauriRuntime()) return mockApi.getBootstrap();
    const raw = await invoke<Record<string, unknown>>("get_bootstrap");
    const runtime_views =
      (raw.runtime_views ?? raw.runtimeViews ?? raw.profile_runtimes ?? raw.statuses) as T.ProfileRuntimeView[] | undefined;
    return {
      profiles: (raw.profiles as T.Profile[] | undefined) ?? [],
      groups: (raw.groups as T.GroupRecord[] | undefined) ?? [],
      extensions: (raw.extensions as T.ExtensionRecord[] | undefined) ?? [],
      saved_proxies: (raw.saved_proxies as T.SavedProxyView[] | undefined) ?? [],
      runtimes: ((raw.runtimes ?? raw.chromium_runtimes) as T.RuntimeInfo[] | undefined) ?? [],
      runtime_views: runtime_views ?? (await invoke<T.ProfileRuntimeView[]>("get_runtime_views")),
      settings: (raw.settings as T.AppSettings | undefined) ?? (await invoke<T.AppSettings>("get_settings")),
      core: raw.core as T.CoreHealth | undefined,
    };
  },

  listProfiles: (filter?: T.ProfileListFilter) =>
    call<T.Profile[]>("list_profiles", { filter: filter ?? {} }, () => mockApi.listProfiles(filter)),
  createProfile: (input: T.ProfileCreateInput) =>
    call<T.Profile>("create_profile", { input }, () => mockApi.createProfile(input)),
  updateProfile: (profileId: string, patch: T.ProfileUpdateInput) =>
    call<T.Profile>("update_profile", { profileId, patch }, () => mockApi.updateProfile(profileId, patch)),
  trashProfile: (profileId: string) =>
    call<T.Profile>("trash_profile", { profileId }, () => mockApi.trashProfile(profileId)),
  restoreProfile: (profileId: string) =>
    call<T.Profile>("restore_profile", { profileId }, () => mockApi.restoreProfile(profileId)),
  purgeProfile: (profileId: string) =>
    call<void>("purge_profile", { profileId }, () => mockApi.purgeProfile(profileId)),
  listProfileBackups: (profileId: string) =>
    call<T.ProfileBackupInfo[]>("list_profile_backups", { profileId }, () => mockApi.listProfileBackups(profileId)),
  createProfileBackup: (profileId: string, note?: string | null) =>
    call<T.ProfileBackupInfo>("create_profile_backup", { profileId, note: note ?? null }, () => mockApi.createProfileBackup(profileId, note)),
  restoreProfileBackup: (profileId: string, backupId: string) =>
    call<T.RestoreBackupResult>("restore_profile_backup", { profileId, backupId }, () => mockApi.restoreProfileBackup(profileId, backupId)),
  deleteProfileBackup: (profileId: string, backupId: string) =>
    call<boolean>("delete_profile_backup", { profileId, backupId }, () => mockApi.deleteProfileBackup(profileId, backupId)),
  cloneProfile: (profileId: string, newName: string, mode: T.CloneMode) =>
    call<T.Profile>("clone_profile", { profileId, newName, mode }, () => mockApi.cloneProfile(profileId, newName, mode)),
  setKeepOpen: (profileId: string, keepOpen: boolean) =>
    call<T.Profile>("set_keep_open", { profileId, keepOpen }, () => mockApi.setKeepOpen(profileId, keepOpen)),

  async startProfile(profileId: string, syncGeoip = false): Promise<T.LaunchOutcome> {
    if (!isTauriRuntime()) return mockApi.startProfile(profileId);
    const res = await invoke<T.ProfileRuntimeView | Partial<T.LaunchOutcome>>("start_profile", { profileId, syncGeoip });
    if (res && typeof res === "object" && "runtime" in res && res.runtime) {
      return {
        runtime: res.runtime,
        already_open: Boolean(res.already_open),
        owned_by_connection: Boolean(res.owned_by_connection),
        keep_open: Boolean(res.keep_open),
        warning: typeof res.warning === "string" && res.warning.trim() ? res.warning : null,
      };
    }
    const runtime = res as T.ProfileRuntimeView;
    return { runtime, already_open: false, owned_by_connection: false, keep_open: Boolean(runtime.keep_open), warning: null };
  },

  async stopProfile(profileId: string): Promise<T.ProfileRuntimeView | null> {
    if (!isTauriRuntime()) return mockApi.stopProfile(profileId);
    const res = await invoke<unknown>("stop_profile", { profileId });
    return res && typeof res === "object" && "profile_id" in res && "state" in res ? (res as T.ProfileRuntimeView) : null;
  },

  focusProfile: (profileId: string) => call<void>("focus_profile", { profileId }, () => mockApi.focusProfile(profileId)),
  getRuntimeViews: () => call<T.ProfileRuntimeView[]>("get_runtime_views", undefined, () => mockApi.getRuntimeViews()),

  generateFingerprintPreview: (platformOs: T.PlatformOs, timezone?: string | null, locale?: string | null) =>
    call<T.FingerprintConfig>(
      "generate_fingerprint_preview",
      { platformOs, timezone: timezone ?? null, locale: locale ?? null },
      () => mockApi.generateFingerprintPreview(platformOs, timezone, locale),
    ),

  async captureProfileFingerprint(profileId: string): Promise<T.CaptureFingerprintResult> {
    if (!isTauriRuntime()) return mockApi.captureProfileFingerprint(profileId);
    const res = await invoke<unknown>("capture_profile_fingerprint", { profileId });
    if (Array.isArray(res) && res.length >= 2) {
      return { profile: null, observed: res[0] as T.ObservedFingerprint, verdict: res[1] as T.FingerprintVerdict };
    }
    if (res && typeof res === "object") {
      const obj = res as Record<string, unknown>;
      if ("id" in obj && "fingerprint" in obj) {
        const prof = obj as unknown as T.Profile;
        return { profile: prof, observed: prof.fp_observed, verdict: prof.fp_verdict };
      }
      return {
        profile: (obj.profile as T.Profile | undefined) ?? null,
        observed: ((obj.observed ?? obj.fp_observed) as T.ObservedFingerprint | undefined) ?? null,
        verdict: ((obj.verdict ?? obj.fp_verdict) as T.FingerprintVerdict | undefined) ?? null,
      };
    }
    return { profile: null, observed: null, verdict: null };
  },

  parseProxyInput: (raw: string, defaultScheme: T.ProxyScheme = "socks5") =>
    call<T.ProxySpec>("parse_proxy_input", { raw, defaultScheme }, () => mockApi.parseProxyInput(raw, defaultScheme)),
  checkProxySpec: (proxy: T.ProxySpec | null, profileId?: string | null, savedProxyId?: string | null) =>
    call<T.ProxyCheckCommandResponse>(
      "check_proxy_spec",
      { proxy, profileId: profileId ?? null, savedProxyId: savedProxyId ?? null },
      () => mockApi.checkProxySpec(proxy, profileId, savedProxyId),
    ),

  listSavedProxies: () =>
    call<T.SavedProxyView[]>("list_saved_proxies", undefined, () => mockApi.listSavedProxies()),
  revealSavedProxy: (id: string) =>
    call<T.SavedProxyReveal>("reveal_saved_proxy", { id }, () => mockApi.revealSavedProxy(id)),
  createSavedProxy: (input: T.SavedProxyCreateInput) =>
    call<T.SavedProxyView>("create_saved_proxy", { input }, () => mockApi.createSavedProxy(input)),
  updateSavedProxy: (id: string, input: T.SavedProxyUpdateInput) =>
    call<T.SavedProxyView>("update_saved_proxy", { id, input }, () => mockApi.updateSavedProxy(id, input)),
  deleteSavedProxy: (id: string) =>
    call<T.DeleteSavedProxyResult>("delete_saved_proxy", { id }, () => mockApi.deleteSavedProxy(id)),
  checkSavedProxy: (id: string) =>
    call<T.SavedProxyView>("check_saved_proxy", { id }, () => mockApi.checkSavedProxy(id)),
  checkAllSavedProxies: () =>
    call<T.SavedProxyView[]>("check_all_saved_proxies", undefined, () => mockApi.checkAllSavedProxies()),

  async checkLocaleTimezoneMismatch(locale: string, timezone: string): Promise<string | null> {
    if (!isTauriRuntime()) return mockApi.checkLocaleTimezoneMismatch(locale, timezone);
    const res = await invoke<unknown>("check_locale_timezone_mismatch", { locale, timezone });
    if (typeof res === "string") return res;
    if (res && typeof res === "object") {
      const obj = res as Record<string, unknown>;
      if (typeof obj.warning === "string") return obj.warning;
      if (typeof obj.message === "string") return obj.message;
    }
    return null;
  },

  listGroups: () => call<T.GroupRecord[]>("list_groups", undefined, () => mockApi.listGroups()),
  createGroup: (name: string, parentName?: string | null, label?: string | null) =>
    call<T.GroupRecord>("create_group", { name, parentName: parentName ?? null, label: label ?? null }, () => mockApi.createGroup(name, parentName, label)),
  renameGroup: (oldName: string, newName: string, label?: string | null) =>
    call<void>("rename_group", { oldName, newName, label: label ?? null }, () => mockApi.renameGroup(oldName, newName, label)),
  deleteGroup: (name: string) => call<void>("delete_group", { name }, () => mockApi.deleteGroup(name)),

  listExtensions: () => call<T.ExtensionRecord[]>("list_extensions", undefined, () => mockApi.listExtensions()),
  installExtension: (path: string) => call<T.ExtensionRecord>("install_extension", { path }, () => mockApi.installExtension(path)),
  installExtensionFromWebstore: (input: string) =>
    call<T.ExtensionRecord>("install_extension_from_webstore", { input }, () => mockApi.installExtensionFromWebstore(input)),
  deleteExtension: (id: string) => call<void>("delete_extension", { id }, () => mockApi.deleteExtension(id)),

  listRuntimes: () => call<T.RuntimeInfo[]>("list_runtimes", undefined, () => mockApi.listRuntimes()),
  downloadCftRuntime: () => call<T.RuntimeInfo>("download_cft_runtime", undefined, () => mockApi.downloadCftRuntime()),
  downloadPatchedChromiumRuntime: () =>
    call<T.RuntimeInfo>("download_patched_chromium_runtime", undefined, () => mockApi.downloadPatchedChromiumRuntime()),
  setCustomChromiumPath: (path: string | null) =>
    call<T.RuntimeInfo | null>("set_custom_chromium_path", { path }, () => mockApi.setCustomChromiumPath(path)),

  getSettings: () => call<T.AppSettings>("get_settings", undefined, () => mockApi.getSettings()),
  saveSettings: (settings: T.AppSettings) => call<T.AppSettings>("save_settings", { settings }, () => mockApi.saveSettings(settings)),
  patchSettings: (patch: Partial<T.AppSettings>) => call<T.AppSettings>("patch_settings", { patch }, () => mockApi.patchSettings(patch)),
  getMcpStatus: () => call<T.McpStatusPayload>("get_mcp_status", undefined, () => mockApi.getMcpStatus()),

  listProfileCredentials: (profileId: string) =>
    call<T.CredentialSummary[]>("list_profile_credentials", { profileId }, () => mockApi.listProfileCredentials(profileId)),
  createProfileCredential: (profileId: string, input: T.CredentialCreateInput) =>
    call<T.CredentialSummary>("create_profile_credential", { profileId, input }, () => mockApi.createProfileCredential(profileId, input)),
  updateProfileCredential: (credentialId: string, input: T.CredentialUpdateInput) =>
    call<T.CredentialSummary>("update_profile_credential", { credentialId, input }, () => mockApi.updateProfileCredential(credentialId, input)),
  deleteProfileCredential: (credentialId: string) =>
    call<boolean>("delete_profile_credential", { credentialId }, () => mockApi.deleteProfileCredential(credentialId)),

  getMcpClientsStatus: () => call<T.McpClientInstallStatus[]>("get_mcp_clients_status", undefined, () => mockApi.getMcpClientsStatus()),
  installMcpForClient: (clientId: T.McpClientId) =>
    call<T.McpClientInstallStatus>("install_mcp_for_client", { clientId }, () => mockApi.installMcpForClient(clientId)),
  uninstallMcpForClient: (clientId: T.McpClientId) =>
    call<T.McpClientInstallStatus>("uninstall_mcp_for_client", { clientId }, () => mockApi.uninstallMcpForClient(clientId)),

  checkForUpdate: () => call<T.UpdateCheckResult>("check_for_update", undefined, () => mockApi.checkForUpdate()),
  installAvailableUpdate: (expectedVersion?: string | null) =>
    call<void>("install_available_update", { expectedVersion: expectedVersion ?? null }, () =>
      mockApi.installAvailableUpdate(expectedVersion),
    ),

  async pickFile(options: { title: string; directory?: boolean; extensions?: string[]; filterName?: string }): Promise<string | null> {
    if (!isTauriRuntime()) {
      const sample = options.directory
        ? "/Users/example/Extensions/MyCustomExtension"
        : options.extensions?.includes("zip")
          ? "/Users/example/Downloads/DarkReader-MV3.zip"
          : options.extensions?.includes("exe")
            ? "C:\\Program Files\\Chromium\\chrome.exe"
            : "/Applications/Chromium.app/Contents/MacOS/Chromium";
      return window.prompt(options.title, sample)?.trim() || null;
    }
    const picked = await openDialog({
      title: options.title,
      directory: Boolean(options.directory),
      multiple: false,
      filters: !options.directory && options.extensions?.length
        ? [{ name: options.filterName ?? "Файлы", extensions: options.extensions }]
        : undefined,
    });
    return typeof picked === "string" ? picked : null;
  },

  onProfileStatus: (handler: (view: T.ProfileRuntimeView) => void): Promise<UnlistenFn> =>
    isTauriRuntime() ? listen<T.ProfileRuntimeView>("profile:status", (e) => handler(e.payload)) : Promise.resolve(mockApi.subscribeProfileStatus(handler)),
  onProfilesChanged: (handler: () => void): Promise<UnlistenFn> =>
    isTauriRuntime() ? listen("profiles:changed", () => handler()) : Promise.resolve(() => {}),
  onRuntimeDownloadProgress: (handler: (progress: T.RuntimeDownloadProgress) => void): Promise<UnlistenFn> =>
    isTauriRuntime() ? listen<T.RuntimeDownloadProgress>("runtime:download-progress", (e) => handler(e.payload)) : Promise.resolve(mockApi.subscribeDownloadProgress(handler)),
  onUpdaterProgress: (handler: (progress: T.UpdaterProgressEvent) => void): Promise<UnlistenFn> =>
    isTauriRuntime() ? listen<T.UpdaterProgressEvent>("updater:progress", (e) => handler(e.payload)) : Promise.resolve(() => {}),
};
