import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { open as openDialog } from "@tauri-apps/plugin-dialog";
import type {
  AppSettings,
  BootstrapPayload,
  CaptureFingerprintResult,
  CloneMode,
  CredentialCreateInput,
  CredentialSummary,
  CredentialUpdateInput,
  ExtensionRecord,
  FingerprintConfig,
  FingerprintVerdict,
  GroupRecord,
  LaunchOutcome,
  McpClientId,
  McpClientInstallStatus,
  McpStatusPayload,
  ObservedFingerprint,
  PingResponse,
  PlatformOs,
  Profile,
  ProfileCreateInput,
  ProfileListFilter,
  ProfileRuntimeView,
  ProfileUpdateInput,
  ProxyCheckResult,
  ProxyScheme,
  ProxySpec,
  RuntimeDownloadProgress,
  RuntimeInfo,
} from "../types";
import { mockApi } from "./mock";

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export function formatError(err: unknown): string {
  if (err instanceof Error) return err.message;
  if (typeof err === "string") return err;
  if (err && typeof err === "object" && "message" in err) {
    return String((err as { message: unknown }).message);
  }
  return String(err);
}

export const api = {
  async ping(): Promise<PingResponse> {
    if (!isTauriRuntime()) return mockApi.ping();
    return invoke<PingResponse>("ping");
  },

  async getBootstrap(): Promise<BootstrapPayload> {
    if (!isTauriRuntime()) return mockApi.getBootstrap();
    const raw = await invoke<Record<string, unknown>>("get_bootstrap");
    const profiles = (raw.profiles as Profile[] | undefined) ?? [];
    const groups = (raw.groups as GroupRecord[] | undefined) ?? [];
    const extensions = (raw.extensions as ExtensionRecord[] | undefined) ?? [];
    const runtimes =
      (raw.runtimes as RuntimeInfo[] | undefined) ??
      (raw.chromium_runtimes as RuntimeInfo[] | undefined) ??
      [];
    let runtimeViews =
      (raw.runtime_views as ProfileRuntimeView[] | undefined) ??
      (raw.runtimeViews as ProfileRuntimeView[] | undefined) ??
      (raw.profile_runtimes as ProfileRuntimeView[] | undefined) ??
      (raw.statuses as ProfileRuntimeView[] | undefined);
    if (!runtimeViews) {
      runtimeViews = await invoke<ProfileRuntimeView[]>("get_runtime_views");
    }
    const settings =
      (raw.settings as AppSettings | undefined) ??
      (await invoke<AppSettings>("get_settings"));
    return {
      profiles,
      groups,
      extensions,
      runtimes,
      runtime_views: runtimeViews,
      settings,
    };
  },

  async listProfiles(filter?: ProfileListFilter): Promise<Profile[]> {
    if (!isTauriRuntime()) return mockApi.listProfiles(filter);
    return invoke<Profile[]>("list_profiles", { filter: filter ?? {} });
  },

  async createProfile(input: ProfileCreateInput): Promise<Profile> {
    if (!isTauriRuntime()) return mockApi.createProfile(input);
    return invoke<Profile>("create_profile", { input });
  },

  async updateProfile(
    profileId: string,
    patch: ProfileUpdateInput,
  ): Promise<Profile> {
    if (!isTauriRuntime()) return mockApi.updateProfile(profileId, patch);
    return invoke<Profile>("update_profile", { profileId, patch });
  },

  async trashProfile(profileId: string): Promise<Profile> {
    if (!isTauriRuntime()) return mockApi.trashProfile(profileId);
    return invoke<Profile>("trash_profile", { profileId });
  },

  async restoreProfile(profileId: string): Promise<Profile> {
    if (!isTauriRuntime()) return mockApi.restoreProfile(profileId);
    return invoke<Profile>("restore_profile", { profileId });
  },

  async purgeProfile(profileId: string): Promise<void> {
    if (!isTauriRuntime()) return mockApi.purgeProfile(profileId);
    await invoke("purge_profile", { profileId });
  },

  async cloneProfile(
    profileId: string,
    newName: string,
    mode: CloneMode,
  ): Promise<Profile> {
    if (!isTauriRuntime()) return mockApi.cloneProfile(profileId, newName, mode);
    return invoke<Profile>("clone_profile", { profileId, newName, mode });
  },

  async setKeepOpen(profileId: string, keepOpen: boolean): Promise<Profile> {
    if (!isTauriRuntime()) return mockApi.setKeepOpen(profileId, keepOpen);
    return invoke<Profile>("set_keep_open", { profileId, keepOpen });
  },

  async startProfile(
    profileId: string,
    syncGeoip = false,
  ): Promise<LaunchOutcome> {
    if (!isTauriRuntime()) return mockApi.startProfile(profileId);
    const res = await invoke<
      ProfileRuntimeView | Partial<LaunchOutcome>
    >("start_profile", { profileId, syncGeoip });
    if (res && typeof res === "object" && "runtime" in res && res.runtime) {
      return {
        runtime: res.runtime,
        already_open: Boolean(res.already_open),
        owned_by_connection: Boolean(res.owned_by_connection),
        keep_open: Boolean(res.keep_open),
        warning: typeof res.warning === "string" && res.warning.trim() ? res.warning : null,
      };
    }
    const runtime = res as ProfileRuntimeView;
    return {
      runtime,
      already_open: false,
      owned_by_connection: false,
      keep_open: Boolean(runtime.keep_open),
      warning: null,
    };
  },

  async stopProfile(profileId: string): Promise<ProfileRuntimeView | null> {
    if (!isTauriRuntime()) return mockApi.stopProfile(profileId);
    const res = await invoke<unknown>("stop_profile", { profileId });
    if (res && typeof res === "object" && "profile_id" in res && "state" in res) {
      return res as ProfileRuntimeView;
    }
    return null;
  },

  async focusProfile(profileId: string): Promise<void> {
    if (!isTauriRuntime()) return mockApi.focusProfile(profileId);
    await invoke("focus_profile", { profileId });
  },

  async getRuntimeViews(): Promise<ProfileRuntimeView[]> {
    if (!isTauriRuntime()) return mockApi.getRuntimeViews();
    return invoke<ProfileRuntimeView[]>("get_runtime_views");
  },

  async generateFingerprintPreview(
    platformOs: PlatformOs,
    timezone?: string | null,
    locale?: string | null,
  ): Promise<FingerprintConfig> {
    if (!isTauriRuntime()) {
      return mockApi.generateFingerprintPreview(platformOs, timezone, locale);
    }
    return invoke<FingerprintConfig>("generate_fingerprint_preview", {
      platformOs,
      timezone: timezone ?? null,
      locale: locale ?? null,
    });
  },

  async captureProfileFingerprint(
    profileId: string,
  ): Promise<CaptureFingerprintResult> {
    if (!isTauriRuntime()) return mockApi.captureProfileFingerprint(profileId);
    const res = await invoke<unknown>("capture_profile_fingerprint", {
      profileId,
    });
    if (Array.isArray(res) && res.length >= 2) {
      return {
        profile: null,
        observed: res[0] as ObservedFingerprint,
        verdict: res[1] as FingerprintVerdict,
      };
    }
    if (res && typeof res === "object") {
      const obj = res as Record<string, unknown>;
      if ("id" in obj && "fingerprint" in obj) {
        const prof = obj as unknown as Profile;
        return {
          profile: prof,
          observed: prof.fp_observed,
          verdict: prof.fp_verdict,
        };
      }
      return {
        profile: (obj.profile as Profile | undefined) ?? null,
        observed:
          (obj.observed as ObservedFingerprint | undefined) ??
          (obj.fp_observed as ObservedFingerprint | undefined) ??
          null,
        verdict:
          (obj.verdict as FingerprintVerdict | undefined) ??
          (obj.fp_verdict as FingerprintVerdict | undefined) ??
          null,
      };
    }
    return { profile: null, observed: null, verdict: null };
  },

  async parseProxyInput(
    raw: string,
    defaultScheme: ProxyScheme = "socks5",
  ): Promise<ProxySpec> {
    if (!isTauriRuntime()) return mockApi.parseProxyInput(raw, defaultScheme);
    return invoke<ProxySpec>("parse_proxy_input", { raw, defaultScheme });
  },

  async checkProxySpec(
    proxy: ProxySpec,
    profileId?: string | null,
  ): Promise<ProxyCheckResult> {
    if (!isTauriRuntime()) return mockApi.checkProxySpec(proxy, profileId);
    return invoke<ProxyCheckResult>("check_proxy_spec", {
      proxy,
      profileId: profileId ?? null,
    });
  },

  async checkLocaleTimezoneMismatch(
    locale: string,
    timezone: string,
  ): Promise<string | null> {
    if (!isTauriRuntime()) {
      return mockApi.checkLocaleTimezoneMismatch(locale, timezone);
    }
    const res = await invoke<unknown>("check_locale_timezone_mismatch", {
      locale,
      timezone,
    });
    if (typeof res === "string") return res;
    if (res && typeof res === "object") {
      const obj = res as Record<string, unknown>;
      if (typeof obj.warning === "string") return obj.warning;
      if (typeof obj.message === "string") return obj.message;
    }
    return null;
  },

  async listGroups(): Promise<GroupRecord[]> {
    if (!isTauriRuntime()) return mockApi.listGroups();
    return invoke<GroupRecord[]>("list_groups");
  },

  async createGroup(
    name: string,
    parentName?: string | null,
    label?: string | null,
  ): Promise<GroupRecord> {
    if (!isTauriRuntime()) return mockApi.createGroup(name, parentName, label);
    return invoke<GroupRecord>("create_group", {
      name,
      parentName: parentName ?? null,
      label: label ?? null,
    });
  },

  async renameGroup(
    oldName: string,
    newName: string,
    label?: string | null,
  ): Promise<void> {
    if (!isTauriRuntime()) return mockApi.renameGroup(oldName, newName, label);
    await invoke("rename_group", {
      oldName,
      newName,
      label: label ?? null,
    });
  },

  async deleteGroup(name: string): Promise<void> {
    if (!isTauriRuntime()) return mockApi.deleteGroup(name);
    await invoke("delete_group", { name });
  },

  async listExtensions(): Promise<ExtensionRecord[]> {
    if (!isTauriRuntime()) return mockApi.listExtensions();
    return invoke<ExtensionRecord[]>("list_extensions");
  },

  async installExtension(path: string): Promise<ExtensionRecord> {
    if (!isTauriRuntime()) return mockApi.installExtension(path);
    return invoke<ExtensionRecord>("install_extension", { path });
  },

  async installExtensionFromWebstore(input: string): Promise<ExtensionRecord> {
    if (!isTauriRuntime()) return mockApi.installExtensionFromWebstore(input);
    return invoke<ExtensionRecord>("install_extension_from_webstore", { input });
  },

  async deleteExtension(id: string): Promise<void> {
    if (!isTauriRuntime()) return mockApi.deleteExtension(id);
    await invoke("delete_extension", { id });
  },

  async listRuntimes(): Promise<RuntimeInfo[]> {
    if (!isTauriRuntime()) return mockApi.listRuntimes();
    return invoke<RuntimeInfo[]>("list_runtimes");
  },

  async downloadCftRuntime(): Promise<RuntimeInfo> {
    if (!isTauriRuntime()) return mockApi.downloadCftRuntime();
    return invoke<RuntimeInfo>("download_cft_runtime");
  },

  async downloadPatchedChromiumRuntime(): Promise<RuntimeInfo> {
    if (!isTauriRuntime()) return mockApi.downloadPatchedChromiumRuntime();
    return invoke<RuntimeInfo>("download_patched_chromium_runtime");
  },

  async getSettings(): Promise<AppSettings> {
    if (!isTauriRuntime()) return mockApi.getSettings();
    return invoke<AppSettings>("get_settings");
  },

  async saveSettings(settings: AppSettings): Promise<AppSettings> {
    if (!isTauriRuntime()) return mockApi.saveSettings(settings);
    return invoke<AppSettings>("save_settings", { settings });
  },

  async getMcpStatus(): Promise<McpStatusPayload> {
    if (!isTauriRuntime()) return mockApi.getMcpStatus();
    return invoke<McpStatusPayload>("get_mcp_status");
  },

  async listProfileCredentials(profileId: string): Promise<CredentialSummary[]> {
    if (!isTauriRuntime()) return mockApi.listProfileCredentials(profileId);
    return invoke<CredentialSummary[]>("list_profile_credentials", { profileId });
  },

  async createProfileCredential(
    profileId: string,
    input: CredentialCreateInput,
  ): Promise<CredentialSummary> {
    if (!isTauriRuntime()) return mockApi.createProfileCredential(profileId, input);
    return invoke<CredentialSummary>("create_profile_credential", {
      profileId,
      input,
    });
  },

  async updateProfileCredential(
    credentialId: string,
    input: CredentialUpdateInput,
  ): Promise<CredentialSummary> {
    if (!isTauriRuntime()) {
      return mockApi.updateProfileCredential(credentialId, input);
    }
    return invoke<CredentialSummary>("update_profile_credential", {
      credentialId,
      input,
    });
  },

  async deleteProfileCredential(credentialId: string): Promise<boolean> {
    if (!isTauriRuntime()) return mockApi.deleteProfileCredential(credentialId);
    return invoke<boolean>("delete_profile_credential", { credentialId });
  },

  async getMcpClientsStatus(): Promise<McpClientInstallStatus[]> {
    if (!isTauriRuntime()) return mockApi.getMcpClientsStatus();
    return invoke<McpClientInstallStatus[]>("get_mcp_clients_status");
  },

  async installMcpForClient(
    clientId: McpClientId,
  ): Promise<McpClientInstallStatus> {
    if (!isTauriRuntime()) return mockApi.installMcpForClient(clientId);
    return invoke<McpClientInstallStatus>("install_mcp_for_client", {
      clientId,
    });
  },

  async uninstallMcpForClient(
    clientId: McpClientId,
  ): Promise<McpClientInstallStatus> {
    if (!isTauriRuntime()) return mockApi.uninstallMcpForClient(clientId);
    return invoke<McpClientInstallStatus>("uninstall_mcp_for_client", {
      clientId,
    });
  },

  async pickFile(options: {
    title: string;
    directory?: boolean;
    extensions?: string[];
  }): Promise<string | null> {
    if (!isTauriRuntime()) {
      const sample = options.directory
        ? "/Users/yury/Extensions/MyCustomExtension"
        : options.extensions?.includes("zip")
          ? "/Users/yury/Downloads/DarkReader-MV3.zip"
          : "/Applications/Chromium.app/Contents/MacOS/Chromium";
      const entered = window.prompt(options.title, sample);
      return entered && entered.trim() ? entered.trim() : null;
    }

    const picked = await openDialog({
      title: options.title,
      directory: Boolean(options.directory),
      multiple: false,
      filters:
        !options.directory && options.extensions && options.extensions.length > 0
          ? [{ name: "Файлы", extensions: options.extensions }]
          : undefined,
    });
    if (typeof picked === "string") return picked;
    return null;
  },

  async onProfileStatus(
    handler: (view: ProfileRuntimeView) => void,
  ): Promise<UnlistenFn> {
    if (!isTauriRuntime()) {
      return mockApi.subscribeProfileStatus(handler);
    }
    return listen<ProfileRuntimeView>("profile:status", (event) => {
      handler(event.payload);
    });
  },

  /** Fired when profile data may have changed outside this window (MCP agents, dropped status events). */
  async onProfilesChanged(handler: () => void): Promise<UnlistenFn> {
    if (!isTauriRuntime()) return () => {};
    return listen("profiles:changed", () => {
      handler();
    });
  },

  async onRuntimeDownloadProgress(
    handler: (progress: RuntimeDownloadProgress) => void,
  ): Promise<UnlistenFn> {
    if (!isTauriRuntime()) {
      return mockApi.subscribeDownloadProgress(handler);
    }
    return listen<RuntimeDownloadProgress>("runtime:download-progress", (event) => {
      handler(event.payload);
    });
  },
};
