//! Deterministic FNV-1a / Mulberry32 fingerprint identity, persona digest,
//! window sizing, 9-field attestation verdict, and MV3 stealth extension generator.

use std::path::{Path, PathBuf};

use chrono::Utc;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::locale;
use crate::models::{
    FingerprintConfig, FingerprintMismatch, FingerprintVerdict, GeolocationConfig,
    ObservedFingerprint, PlatformOs, ProxySpec, UaChBrand, WebRtcPolicy,
};

const SALT_SCREEN: u32 = 0x243f_6a88;
const SALT_GPU: u32 = 0x85a3_08d3;
const SALT_CORES: u32 = 0x9e37_79b9;
const SALT_OS_VER: u32 = 0x1319_8a2e;
const SALT_GEO: u32 = 0x0370_7344;

const DEFAULT_CHROMIUM_MAJOR: u32 = 136;

const WEIGHTED_DESKTOP_CORES: &[u32] = &[4, 8, 8, 8, 12, 12, 16];

struct ScreenSpec {
    width: u32,
    height: u32,
    avail_width: u32,
    avail_height: u32,
    dpr: f64,
}

const MACOS_SCREENS: &[ScreenSpec] = &[
    ScreenSpec {
        width: 1440,
        height: 900,
        avail_width: 1440,
        avail_height: 875,
        dpr: 2.0,
    },
    ScreenSpec {
        width: 1512,
        height: 982,
        avail_width: 1512,
        avail_height: 945,
        dpr: 2.0,
    },
    ScreenSpec {
        width: 1680,
        height: 1050,
        avail_width: 1680,
        avail_height: 1025,
        dpr: 2.0,
    },
    ScreenSpec {
        width: 1728,
        height: 1117,
        avail_width: 1728,
        avail_height: 1080,
        dpr: 2.0,
    },
    ScreenSpec {
        width: 1920,
        height: 1080,
        avail_width: 1920,
        avail_height: 1055,
        dpr: 2.0,
    },
    ScreenSpec {
        width: 2560,
        height: 1440,
        avail_width: 2560,
        avail_height: 1415,
        dpr: 2.0,
    },
];

const WINDOWS_SCREENS: &[ScreenSpec] = &[
    ScreenSpec {
        width: 1920,
        height: 1080,
        avail_width: 1920,
        avail_height: 1040,
        dpr: 1.0,
    },
    ScreenSpec {
        width: 1920,
        height: 1080,
        avail_width: 1920,
        avail_height: 1032,
        dpr: 1.25,
    },
    ScreenSpec {
        width: 1536,
        height: 864,
        avail_width: 1536,
        avail_height: 824,
        dpr: 1.25,
    },
    ScreenSpec {
        width: 1366,
        height: 768,
        avail_width: 1366,
        avail_height: 728,
        dpr: 1.0,
    },
    ScreenSpec {
        width: 1600,
        height: 900,
        avail_width: 1600,
        avail_height: 860,
        dpr: 1.0,
    },
    ScreenSpec {
        width: 2560,
        height: 1440,
        avail_width: 2560,
        avail_height: 1400,
        dpr: 1.0,
    },
];

const LINUX_SCREENS: &[ScreenSpec] = &[
    ScreenSpec {
        width: 1920,
        height: 1080,
        avail_width: 1920,
        avail_height: 1053,
        dpr: 1.0,
    },
    ScreenSpec {
        width: 1920,
        height: 1200,
        avail_width: 1920,
        avail_height: 1173,
        dpr: 1.0,
    },
    ScreenSpec {
        width: 2560,
        height: 1440,
        avail_width: 2560,
        avail_height: 1413,
        dpr: 1.0,
    },
    ScreenSpec {
        width: 1600,
        height: 900,
        avail_width: 1600,
        avail_height: 873,
        dpr: 1.0,
    },
    ScreenSpec {
        width: 1440,
        height: 900,
        avail_width: 1440,
        avail_height: 873,
        dpr: 1.0,
    },
];

const MACOS_GPUS: &[(&str, &str)] = &[
    (
        "Google Inc. (Apple)",
        "ANGLE (Apple, ANGLE Metal Renderer: Apple M1, Unspecified Version)",
    ),
    (
        "Google Inc. (Apple)",
        "ANGLE (Apple, ANGLE Metal Renderer: Apple M1 Pro, Unspecified Version)",
    ),
    (
        "Google Inc. (Apple)",
        "ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)",
    ),
    (
        "Google Inc. (Apple)",
        "ANGLE (Apple, ANGLE Metal Renderer: Apple M2 Pro, Unspecified Version)",
    ),
    (
        "Google Inc. (Apple)",
        "ANGLE (Apple, ANGLE Metal Renderer: Apple M3, Unspecified Version)",
    ),
    (
        "Google Inc. (Apple)",
        "ANGLE (Apple, ANGLE Metal Renderer: Apple M3 Pro, Unspecified Version)",
    ),
    (
        "Google Inc. (Apple)",
        "ANGLE (Apple, ANGLE Metal Renderer: Apple M4, Unspecified Version)",
    ),
];

const WINDOWS_GPUS: &[(&str, &str)] = &[
    (
        "Google Inc. (NVIDIA)",
        "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 (0x00002504) Direct3D11 vs_5_0 ps_5_0, D3D11)",
    ),
    (
        "Google Inc. (NVIDIA)",
        "ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 (0x00002882) Direct3D11 vs_5_0 ps_5_0, D3D11)",
    ),
    (
        "Google Inc. (NVIDIA)",
        "ANGLE (NVIDIA, NVIDIA GeForce GTX 1660 SUPER (0x000021C4) Direct3D11 vs_5_0 ps_5_0, D3D11)",
    ),
    (
        "Google Inc. (Intel)",
        "ANGLE (Intel, Intel(R) UHD Graphics 630 (0x00003E92) Direct3D11 vs_5_0 ps_5_0, D3D11)",
    ),
    (
        "Google Inc. (Intel)",
        "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics (0x00009A49) Direct3D11 vs_5_0 ps_5_0, D3D11)",
    ),
    (
        "Google Inc. (AMD)",
        "ANGLE (AMD, AMD Radeon RX 6600 (0x000073FF) Direct3D11 vs_5_0 ps_5_0, D3D11)",
    ),
];

const LINUX_GPUS: &[(&str, &str)] = &[
    (
        "Google Inc. (Intel)",
        "ANGLE (Intel, Mesa Intel(R) UHD Graphics 630 (CFL GT2), OpenGL 4.6)",
    ),
    (
        "Google Inc. (Intel)",
        "ANGLE (Intel, Mesa Intel(R) Xe Graphics (TGL GT2), OpenGL 4.6)",
    ),
    (
        "Google Inc. (AMD)",
        "ANGLE (AMD, AMD Radeon RX 6700 XT (radeonsi, navi22, LLVM 15.0.7, DRM 3.54), OpenGL 4.6)",
    ),
    (
        "Google Inc. (NVIDIA Corporation)",
        "ANGLE (NVIDIA Corporation, NVIDIA GeForce RTX 3070/PCIe/SSE2, OpenGL 4.6.0)",
    ),
];

const MACOS_VERSIONS: &[&str] = &["14.6.1", "14.7.0", "15.1.0", "15.2.0", "15.3.1", "15.4.1"];
const WINDOWS_VERSIONS: &[&str] = &["10.0.0", "15.0.0", "15.0.0", "15.0.0"];
const LINUX_VERSIONS: &[&str] = &["6.1.0", "6.5.0", "6.6.0", "6.8.0"];

/// Deterministic 32-bit FNV-1a hash used to derive non-zero profile fingerprint seeds.
/// Always returns `1` if the raw hash equals `0`.
pub fn fnv1a_32(input: &str) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for byte in input.as_bytes() {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    if hash == 0 {
        1
    } else {
        hash
    }
}

/// Deterministic 32-bit Mulberry32 PRNG matching the JavaScript implementation used in `inject.js`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mulberry32(u32);

impl Mulberry32 {
    /// Creates a new Mulberry32 generator from a 32-bit seed.
    pub fn new(seed: u32) -> Self {
        Self(seed)
    }

    /// Advances the generator and returns the next uniformly distributed `u32`.
    pub fn next_u32(&mut self) -> u32 {
        self.0 = self.0.wrapping_add(0x6D2B_79F5);
        let mut t = self.0;
        t = (t ^ (t >> 15)).wrapping_mul(t | 1);
        t ^= t.wrapping_add((t ^ (t >> 7)).wrapping_mul(t | 61));
        t ^ (t >> 14)
    }

    /// Advances the generator and returns a floating-point value in `[0.0, 1.0)`.
    pub fn next_f64(&mut self) -> f64 {
        f64::from(self.next_u32()) / 4_294_967_296.0
    }

    fn pick_index(&mut self, len: usize) -> usize {
        debug_assert!(len > 0);
        (self.next_u32() as usize) % len
    }
}

/// Constructs a domain-separated `Mulberry32` PRNG by mixing `seed` with `salt`.
pub fn seeded_rng(seed: u32, salt: u32) -> Mulberry32 {
    Mulberry32::new(seed ^ salt)
}

/// Generates a deterministic, internally coherent desktop `FingerprintConfig` from `profile_id`.
pub fn generate_fingerprint(
    profile_id: &str,
    platform_os: PlatformOs,
    chromium_major: u32,
    host_cores: u32,
    timezone: Option<&str>,
    locale: Option<&str>,
) -> FingerprintConfig {
    let seed = fnv1a_32(profile_id);
    regenerate_fingerprint_with_seed(seed, platform_os, chromium_major, host_cores, timezone, locale)
}

/// Generates a deterministic, internally coherent desktop `FingerprintConfig` from an explicit `seed`.
/// Used for "Generate new fingerprint" and profile cloning.
pub fn regenerate_fingerprint_with_seed(
    seed: u32,
    platform_os: PlatformOs,
    chromium_major: u32,
    host_cores: u32,
    timezone: Option<&str>,
    locale_override: Option<&str>,
) -> FingerprintConfig {
    let seed = if seed == 0 { 1 } else { seed };
    let major = if chromium_major == 0 {
        DEFAULT_CHROMIUM_MAJOR
    } else {
        chromium_major
    };

    let mut screen_rng = seeded_rng(seed, SALT_SCREEN);
    let mut gpu_rng = seeded_rng(seed, SALT_GPU);
    let mut cores_rng = seeded_rng(seed, SALT_CORES);
    let mut os_ver_rng = seeded_rng(seed, SALT_OS_VER);

    let (user_agent, ua_ch_platform, ua_ch_platform_version, screen, gpu) = match platform_os {
        PlatformOs::MacOs => {
            let ua = format!(
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major}.0.0.0 Safari/537.36"
            );
            let ver = MACOS_VERSIONS[os_ver_rng.pick_index(MACOS_VERSIONS.len())];
            let scr = &MACOS_SCREENS[screen_rng.pick_index(MACOS_SCREENS.len())];
            let g = MACOS_GPUS[gpu_rng.pick_index(MACOS_GPUS.len())];
            (ua, "macOS", ver, scr, g)
        }
        PlatformOs::Windows => {
            let ua = format!(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major}.0.0.0 Safari/537.36"
            );
            let ver = WINDOWS_VERSIONS[os_ver_rng.pick_index(WINDOWS_VERSIONS.len())];
            let scr = &WINDOWS_SCREENS[screen_rng.pick_index(WINDOWS_SCREENS.len())];
            let g = WINDOWS_GPUS[gpu_rng.pick_index(WINDOWS_GPUS.len())];
            (ua, "Windows", ver, scr, g)
        }
        PlatformOs::Linux => {
            let ua = format!(
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major}.0.0.0 Safari/537.36"
            );
            let ver = LINUX_VERSIONS[os_ver_rng.pick_index(LINUX_VERSIONS.len())];
            let scr = &LINUX_SCREENS[screen_rng.pick_index(LINUX_SCREENS.len())];
            let g = LINUX_GPUS[gpu_rng.pick_index(LINUX_GPUS.len())];
            (ua, "Linux", ver, scr, g)
        }
    };

    let major_str = major.to_string();
    let ua_ch_brands = vec![
        UaChBrand {
            brand: "Chromium".to_owned(),
            version: major_str.clone(),
        },
        UaChBrand {
            brand: "Google Chrome".to_owned(),
            version: major_str,
        },
        UaChBrand {
            brand: "Not.A/Brand".to_owned(),
            version: "99".to_owned(),
        },
    ];

    let cores_cap = host_cores.clamp(2, 32);
    let eligible_cores: Vec<u32> = WEIGHTED_DESKTOP_CORES
        .iter()
        .copied()
        .filter(|&c| c <= cores_cap)
        .collect();
    let hardware_concurrency = if eligible_cores.is_empty() {
        cores_cap
    } else {
        eligible_cores[cores_rng.pick_index(eligible_cores.len())]
    };

    let explicit_tz = timezone.map(str::trim).filter(|s| !s.is_empty());
    let tz = match explicit_tz {
        Some(explicit) => explicit.to_owned(),
        None => locale::system_timezone(),
    };

    let resolved_locale = locale_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(locale::normalize_chromium_locale)
        .unwrap_or_else(|| match explicit_tz {
            Some(explicit) => locale::locale_for_country_or_tz(None, Some(explicit)),
            None => "en-US".to_owned(),
        });

    let languages = locale::languages_for_locale(&resolved_locale);

    let geolocation = geolocation_for_timezone(seed, &tz);

    FingerprintConfig {
        seed,
        platform_os,
        user_agent,
        ua_ch_platform: ua_ch_platform.to_owned(),
        ua_ch_platform_version: ua_ch_platform_version.to_owned(),
        ua_ch_brands,
        screen_width: screen.width,
        screen_height: screen.height,
        avail_width: screen.avail_width,
        avail_height: screen.avail_height,
        device_pixel_ratio: screen.dpr,
        color_depth: 24,
        webgl_vendor: gpu.0.to_owned(),
        webgl_renderer: gpu.1.to_owned(),
        canvas_noise: true,
        audio_noise: true,
        webgl_noise: true,
        hardware_concurrency,
        device_memory: 8,
        timezone: tz,
        timezone_manual: false,
        locale: resolved_locale,
        languages,
        geolocation,
        stealth_extension_enabled: true,
    }
}

/// Computes deterministic city-level geolocation with small per-seed jitter (~±1.5 km)
/// for a given IANA timezone, returning `None` if no approximate coordinates are known.
pub fn geolocation_for_timezone(seed: u32, timezone: &str) -> Option<GeolocationConfig> {
    let seed = if seed == 0 { 1 } else { seed };
    let mut geo_rng = seeded_rng(seed, SALT_GEO);
    locale::approx_coordinates_for_timezone(timezone).map(|(lat, lon)| {
        // Apply small deterministic jitter (~±1.5 km) so profiles in the same city do not share exact GPS coordinates.
        let d_lat = (geo_rng.next_f64() - 0.5) * 0.03;
        let d_lon = (geo_rng.next_f64() - 0.5) * 0.03;
        let accuracy = 20.0 + (geo_rng.next_f64() * 35.0).round();
        GeolocationConfig {
            latitude: ((lat + d_lat).clamp(-90.0, 90.0) * 10_000.0).round() / 10_000.0,
            longitude: ((lon + d_lon).clamp(-180.0, 180.0) * 10_000.0).round() / 10_000.0,
            accuracy,
            manual: false,
        }
    })
}

/// Computes a deterministic SHA-256 hex digest over the active profile persona
/// (fingerprint + proxy + WebRTC policy + enabled extensions) to power the `needs_restart` indicator.
/// Extension IDs are trimmed, de-duplicated and sorted, so their order never matters.
pub fn compute_persona_digest(
    fp: &FingerprintConfig,
    proxy: Option<&ProxySpec>,
    webrtc: WebRtcPolicy,
    extensions: &[String],
) -> String {
    #[derive(Serialize)]
    struct PersonaDigestInput<'a> {
        fingerprint: &'a FingerprintConfig,
        proxy: Option<&'a ProxySpec>,
        webrtc: WebRtcPolicy,
        extensions: Vec<&'a str>,
    }

    let mut normalized_extensions: Vec<&str> = extensions
        .iter()
        .map(|id| id.trim())
        .filter(|id| !id.is_empty())
        .collect();
    normalized_extensions.sort_unstable();
    normalized_extensions.dedup();

    let payload = serde_json::to_vec(&PersonaDigestInput {
        fingerprint: fp,
        proxy,
        webrtc,
        extensions: normalized_extensions,
    })
    .unwrap_or_default();

    let digest = Sha256::digest(&payload);
    hex_encode_lower(&digest)
}

/// Computes the initial OS window dimensions for a given declared profile screen:
/// `width = min(screenW, max(800, round(screenW * 0.65)))`
/// `height = min(screenH, max(480, round(screenH * 0.90)))`
pub fn compute_window_size(screen_width: u32, screen_height: u32) -> (u32, u32) {
    let target_w = ((f64::from(screen_width) * 0.65).round() as u32).max(800);
    let target_h = ((f64::from(screen_height) * 0.90).round() as u32).max(480);
    (screen_width.min(target_w), screen_height.min(target_h))
}

/// Evaluates fingerprint attestation by comparing exactly the 9 stable verdict fields:
/// `canvas`, `audio`, `webgl_vendor`, `webgl_renderer`, `hardware_concurrency`,
/// `device_memory`, `languages`, `screen`, `platform`.
///
/// Volatile fields (`ua`, `chrome`, `webrtc`, `captured_at`, etc.) are deliberately ignored
/// so routine Chromium upgrades do not trigger false mismatch alerts.
pub fn evaluate_attestation(
    expected: &ObservedFingerprint,
    observed: &ObservedFingerprint,
) -> FingerprintVerdict {
    let mut mismatches = Vec::new();

    compare_opt_str(
        "canvas",
        expected.canvas.as_deref(),
        observed.canvas.as_deref(),
        &mut mismatches,
    );
    compare_opt_str(
        "audio",
        expected.audio.as_deref(),
        observed.audio.as_deref(),
        &mut mismatches,
    );
    compare_opt_str(
        "webgl_vendor",
        expected.webgl_vendor.as_deref(),
        observed.webgl_vendor.as_deref(),
        &mut mismatches,
    );
    compare_opt_str(
        "webgl_renderer",
        expected.webgl_renderer.as_deref(),
        observed.webgl_renderer.as_deref(),
        &mut mismatches,
    );
    compare_opt_u32(
        "hardware_concurrency",
        expected.hardware_concurrency,
        observed.hardware_concurrency,
        &mut mismatches,
    );
    compare_opt_f64(
        "device_memory",
        expected.device_memory,
        observed.device_memory,
        &mut mismatches,
    );
    if expected.languages != observed.languages {
        mismatches.push(FingerprintMismatch {
            field: "languages".to_owned(),
            expected: expected.languages.join(","),
            observed: observed.languages.join(","),
        });
    }
    compare_opt_str(
        "screen",
        expected.screen.as_deref(),
        observed.screen.as_deref(),
        &mut mismatches,
    );
    compare_opt_str(
        "platform",
        expected.platform.as_deref(),
        observed.platform.as_deref(),
        &mut mismatches,
    );

    FingerprintVerdict {
        matched: mismatches.is_empty(),
        mismatches,
        checked_at: Utc::now().timestamp_millis(),
    }
}

/// Generates a valid MV3 Chromium extension in `ext_dir` providing WebRTC privacy enforcement
/// (`background.js`) and, on unpatched runtimes when `fp.stealth_extension_enabled` is true,
/// deterministic MAIN-world fingerprint overrides (`inject.js`).
///
/// On unpatched runtimes the real `navigator.userAgent` and `Sec-CH-UA-*` headers always report
/// the host OS, so `inject.js` never touches OS or GPU identity (`navigator.platform`,
/// `navigator.userAgentData`, WebGL vendor/renderer): spoofing them would contradict the headers.
pub fn generate_stealth_extension(
    ext_dir: &Path,
    fp: &FingerprintConfig,
    webrtc_policy: WebRtcPolicy,
    is_patched_runtime: bool,
) -> Result<PathBuf, std::io::Error> {
    std::fs::create_dir_all(ext_dir)?;

    let include_inject = !is_patched_runtime && fp.stealth_extension_enabled;

    let mut manifest = serde_json::json!({
        "manifest_version": 3,
        "name": "AntiDebrowser Shield",
        "version": "1.0.0",
        "description": "WebRTC privacy policy and optional deterministic fingerprint shield",
        "permissions": ["privacy"],
        "background": {
            "service_worker": "background.js"
        }
    });

    if include_inject {
        manifest["content_scripts"] = serde_json::json!([
            {
                "matches": ["<all_urls>"],
                "js": ["inject.js"],
                "run_at": "document_start",
                "all_frames": true,
                "world": "MAIN"
            }
        ]);
    }

    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    std::fs::write(ext_dir.join("manifest.json"), manifest_bytes)?;

    let policy_json = safe_js_json(&webrtc_policy.as_chromium_flag_value())?;
    let background_js = format!(
        r#"'use strict';
const WEBRTC_POLICY = {policy_json};

function applyWebRtcPolicy() {{
  try {{
    if (
      typeof chrome !== 'undefined' &&
      chrome.privacy &&
      chrome.privacy.network &&
      chrome.privacy.network.webRTCIPHandlingPolicy &&
      typeof chrome.privacy.network.webRTCIPHandlingPolicy.set === 'function'
    ) {{
      chrome.privacy.network.webRTCIPHandlingPolicy.set(
        {{ value: WEBRTC_POLICY }},
        () => {{
          if (chrome.runtime && chrome.runtime.lastError) {{
            // Ignore transient startup errors; policy is also enforced via CLI flags and Preferences.
          }}
        }}
      );
    }}
  }} catch (_) {{}}
}}

applyWebRtcPolicy();
if (typeof chrome !== 'undefined' && chrome.runtime) {{
  if (chrome.runtime.onInstalled) {{
    chrome.runtime.onInstalled.addListener(applyWebRtcPolicy);
  }}
  if (chrome.runtime.onStartup) {{
    chrome.runtime.onStartup.addListener(applyWebRtcPolicy);
  }}
}}
"#
    );
    std::fs::write(ext_dir.join("background.js"), background_js)?;

    let inject_path = ext_dir.join("inject.js");
    if include_inject {
        let inject_js = build_inject_js(fp)?;
        std::fs::write(&inject_path, inject_js)?;
    } else if inject_path.exists() {
        let _ = std::fs::remove_file(&inject_path);
    }

    Ok(ext_dir.to_path_buf())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StealthInjectConfig<'a> {
    seed: u32,
    hardware_concurrency: u32,
    device_memory: u32,
    language: &'a str,
    languages: &'a [String],
    screen_width: u32,
    screen_height: u32,
    avail_width: u32,
    avail_height: u32,
    color_depth: u32,
    device_pixel_ratio: f64,
    canvas_noise: bool,
    audio_noise: bool,
    webgl_noise: bool,
    geolocation: Option<&'a GeolocationConfig>,
}

fn build_inject_js(fp: &FingerprintConfig) -> Result<String, std::io::Error> {
    let cfg = StealthInjectConfig {
        seed: fp.seed,
        hardware_concurrency: fp.hardware_concurrency,
        device_memory: fp.device_memory,
        language: &fp.locale,
        languages: &fp.languages,
        screen_width: fp.screen_width,
        screen_height: fp.screen_height,
        avail_width: fp.avail_width,
        avail_height: fp.avail_height,
        color_depth: fp.color_depth,
        device_pixel_ratio: fp.device_pixel_ratio,
        canvas_noise: fp.canvas_noise,
        audio_noise: fp.audio_noise,
        webgl_noise: fp.webgl_noise,
        geolocation: fp.geolocation.as_ref(),
    };

    let cfg_json = safe_js_json(&cfg)?;

    Ok(format!(
        r#"(() => {{
  'use strict';
  const GUARD = Symbol.for('__adb_shield_v1__');
  if (globalThis[GUARD]) return;
  try {{
    Object.defineProperty(globalThis, GUARD, {{ value: true, configurable: false, enumerable: false }});
  }} catch (_) {{
    return;
  }}

  const CFG = {cfg_json};

  function mulberry32(seed) {{
    let a = seed >>> 0;
    return function next() {{
      a = (a + 0x6D2B79F5) >>> 0;
      let t = Math.imul(a ^ (a >>> 15), 1 | a);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    }};
  }}

  const nativeMap = new WeakMap();
  const origFnToString = Function.prototype.toString;
  function maskAsNative(fn, name) {{
    if (typeof fn === 'function') {{
      nativeMap.set(fn, `function ${{name || fn.name || ''}}() {{ [native code] }}`);
    }}
    return fn;
  }}

  const patchedToString = maskAsNative(function toString() {{
    if (nativeMap.has(this)) {{
      return nativeMap.get(this);
    }}
    return origFnToString.call(this);
  }}, 'toString');

  try {{
    Object.defineProperty(Function.prototype, 'toString', {{
      value: patchedToString,
      writable: true,
      configurable: true,
    }});
  }} catch (_) {{}}

  function defineGetter(target, prop, value) {{
    if (!target) return;
    try {{
      const getter = maskAsNative(function () {{ return value; }}, `get ${{prop}}`);
      Object.defineProperty(target, prop, {{
        get: getter,
        configurable: true,
      }});
    }} catch (_) {{}}
  }}

  // 1. Navigator identity overrides
  const navProto = typeof Navigator !== 'undefined' ? Navigator.prototype : Object.getPrototypeOf(navigator);
  defineGetter(navProto, 'webdriver', false);
  defineGetter(navProto, 'hardwareConcurrency', CFG.hardwareConcurrency);
  defineGetter(navProto, 'deviceMemory', CFG.deviceMemory);
  defineGetter(navProto, 'language', CFG.language);
  defineGetter(navProto, 'languages', Object.freeze([...CFG.languages]));

  // 2. navigator.platform and navigator.userAgentData stay native (they must match the real UA).

  // 3. Screen & Device Pixel Ratio
  const screenProto = typeof Screen !== 'undefined' ? Screen.prototype : (typeof screen !== 'undefined' ? Object.getPrototypeOf(screen) : null);
  defineGetter(screenProto, 'width', CFG.screenWidth);
  defineGetter(screenProto, 'height', CFG.screenHeight);
  defineGetter(screenProto, 'availWidth', CFG.availWidth);
  defineGetter(screenProto, 'availHeight', CFG.availHeight);
  defineGetter(screenProto, 'colorDepth', CFG.colorDepth);
  defineGetter(screenProto, 'pixelDepth', CFG.colorDepth);
  defineGetter(window, 'devicePixelRatio', CFG.devicePixelRatio);

  // 4. Deterministic Canvas noise (non-destructive clone on export + subtle LSB perturbation)
  if (CFG.canvasNoise && typeof HTMLCanvasElement !== 'undefined' && typeof CanvasRenderingContext2D !== 'undefined') {{
    const origGetImageData = CanvasRenderingContext2D.prototype.getImageData;
    const origToDataURL = HTMLCanvasElement.prototype.toDataURL;
    const origToBlob = HTMLCanvasElement.prototype.toBlob;

    function perturbImageData(imageData, salt) {{
      const data = imageData && imageData.data;
      if (!data || data.length < 4) return imageData;
      const rng = mulberry32((CFG.seed ^ salt ^ (imageData.width << 16) ^ imageData.height) >>> 0);
      const pixels = Math.floor(data.length / 4);
      const touches = Math.min(16, Math.max(4, Math.floor(pixels / 64)));
      for (let i = 0; i < touches; i++) {{
        const px = Math.floor(rng() * pixels);
        const channel = Math.floor(rng() * 3);
        const idx = px * 4 + channel;
        const delta = rng() < 0.5 ? -1 : 1;
        const nextVal = data[idx] + delta;
        data[idx] = nextVal < 0 ? 1 : (nextVal > 255 ? 254 : nextVal);
      }}
      return imageData;
    }}

    function makeNoisyClone(canvas) {{
      if (!canvas || canvas.width === 0 || canvas.height === 0) return null;
      try {{
        const clone = document.createElement('canvas');
        clone.width = canvas.width;
        clone.height = canvas.height;
        const ctx = clone.getContext('2d');
        if (!ctx) return null;
        ctx.drawImage(canvas, 0, 0);
        const img = origGetImageData.call(ctx, 0, 0, clone.width, clone.height);
        perturbImageData(img, 0x51a7c3);
        ctx.putImageData(img, 0, 0);
        return clone;
      }} catch (_) {{
        return null;
      }}
    }}

    CanvasRenderingContext2D.prototype.getImageData = maskAsNative(function getImageData(sx, sy, sw, sh, settings) {{
      const img = origGetImageData.apply(this, arguments);
      try {{
        perturbImageData(img, 0x51a7c3);
      }} catch (_) {{}}
      return img;
    }}, 'getImageData');

    HTMLCanvasElement.prototype.toDataURL = maskAsNative(function toDataURL() {{
      const clone = makeNoisyClone(this);
      if (clone) {{
        return origToDataURL.apply(clone, arguments);
      }}
      return origToDataURL.apply(this, arguments);
    }}, 'toDataURL');

    if (typeof origToBlob === 'function') {{
      HTMLCanvasElement.prototype.toBlob = maskAsNative(function toBlob() {{
        const clone = makeNoisyClone(this);
        if (clone) {{
          return origToBlob.apply(clone, arguments);
        }}
        return origToBlob.apply(this, arguments);
      }}, 'toBlob');
    }}
  }}

  // 5. Deterministic Audio noise
  if (CFG.audioNoise) {{
    if (typeof AudioBuffer !== 'undefined' && AudioBuffer.prototype.getChannelData) {{
      const origGetChannelData = AudioBuffer.prototype.getChannelData;
      const perturbedChannels = new WeakSet();
      AudioBuffer.prototype.getChannelData = maskAsNative(function getChannelData(channel) {{
        const data = origGetChannelData.apply(this, arguments);
        if (data && !perturbedChannels.has(data)) {{
          perturbedChannels.add(data);
          const rng = mulberry32((CFG.seed ^ 0x9e3779b9 ^ ((channel | 0) * 2654435761)) >>> 0);
          const step = Math.max(1, Math.floor(data.length / 64));
          for (let i = 0; i < data.length; i += step) {{
            data[i] += (rng() - 0.5) * 1e-7;
          }}
        }}
        return data;
      }}, 'getChannelData');
    }}

    if (typeof AnalyserNode !== 'undefined' && AnalyserNode.prototype.getFloatFrequencyData) {{
      const origGetFloatFreq = AnalyserNode.prototype.getFloatFrequencyData;
      AnalyserNode.prototype.getFloatFrequencyData = maskAsNative(function getFloatFrequencyData(array) {{
        origGetFloatFreq.apply(this, arguments);
        if (array && array.length > 0) {{
          const rng = mulberry32((CFG.seed ^ 0x7f4a7c15 ^ array.length) >>> 0);
          const step = Math.max(1, Math.floor(array.length / 32));
          for (let i = 0; i < array.length; i += step) {{
            if (Number.isFinite(array[i])) {{
              array[i] += (rng() - 0.5) * 1e-5;
            }}
          }}
        }}
      }}, 'getFloatFrequencyData');
    }}
  }}

  // 6. Deterministic WebGL readPixels noise (vendor/renderer stay native to match the real GPU/OS)
  if (CFG.webglNoise) {{
    function patchWebGL(Ctor) {{
      if (typeof Ctor === 'undefined' || !Ctor.prototype || !Ctor.prototype.readPixels) return;
      const origReadPixels = Ctor.prototype.readPixels;
      Ctor.prototype.readPixels = maskAsNative(function readPixels(x, y, width, height, format, type, pixels) {{
        const result = origReadPixels.apply(this, arguments);
        try {{
          if (pixels && pixels.BYTES_PER_ELEMENT === 1 && pixels.length >= 4) {{
            const rng = mulberry32((CFG.seed ^ 0x3c6ef372 ^ ((width | 0) << 16) ^ (height | 0)) >>> 0);
            const touches = Math.min(16, Math.max(4, Math.floor(pixels.length / 256)));
            for (let i = 0; i < touches; i++) {{
              const idx = Math.floor(rng() * pixels.length);
              const nextVal = pixels[idx] + (rng() < 0.5 ? -1 : 1);
              pixels[idx] = nextVal < 0 ? 1 : (nextVal > 255 ? 254 : nextVal);
            }}
          }}
        }} catch (_) {{}}
        return result;
      }}, 'readPixels');
    }}
    patchWebGL(typeof WebGLRenderingContext !== 'undefined' ? WebGLRenderingContext : undefined);
    patchWebGL(typeof WebGL2RenderingContext !== 'undefined' ? WebGL2RenderingContext : undefined);
  }}

  // 7. Geolocation override
  if (CFG.geolocation && typeof navigator !== 'undefined' && navigator.geolocation) {{
    const geoProto = Object.getPrototypeOf(navigator.geolocation);
    const makePosition = () => ({{
      coords: {{
        latitude: CFG.geolocation.latitude,
        longitude: CFG.geolocation.longitude,
        accuracy: CFG.geolocation.accuracy || 30,
        altitude: null,
        altitudeAccuracy: null,
        heading: null,
        speed: null,
      }},
      timestamp: Date.now(),
    }});

    if (geoProto) {{
      geoProto.getCurrentPosition = maskAsNative(function getCurrentPosition(success) {{
        if (typeof success === 'function') {{
          setTimeout(() => success(makePosition()), 15);
        }}
      }}, 'getCurrentPosition');

      let watchSeq = 1;
      geoProto.watchPosition = maskAsNative(function watchPosition(success) {{
        const id = watchSeq++;
        if (typeof success === 'function') {{
          setTimeout(() => success(makePosition()), 15);
        }}
        return id;
      }}, 'watchPosition');
    }}
  }}
}})();
"#
    ))
}

fn safe_js_json<T: Serialize>(value: &T) -> Result<String, std::io::Error> {
    let raw = serde_json::to_string(value)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    Ok(raw
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
        .replace("</", "<\\/"))
}

fn hex_encode_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn compare_opt_str(
    field: &str,
    expected: Option<&str>,
    observed: Option<&str>,
    mismatches: &mut Vec<FingerprintMismatch>,
) {
    if expected != observed {
        mismatches.push(FingerprintMismatch {
            field: field.to_owned(),
            expected: expected.unwrap_or("").to_owned(),
            observed: observed.unwrap_or("").to_owned(),
        });
    }
}

fn compare_opt_u32(
    field: &str,
    expected: Option<u32>,
    observed: Option<u32>,
    mismatches: &mut Vec<FingerprintMismatch>,
) {
    if expected != observed {
        mismatches.push(FingerprintMismatch {
            field: field.to_owned(),
            expected: expected.map(|v| v.to_string()).unwrap_or_default(),
            observed: observed.map(|v| v.to_string()).unwrap_or_default(),
        });
    }
}

fn compare_opt_f64(
    field: &str,
    expected: Option<f64>,
    observed: Option<f64>,
    mismatches: &mut Vec<FingerprintMismatch>,
) {
    let equal = match (expected, observed) {
        (Some(a), Some(b)) => (a - b).abs() < 1e-6,
        (None, None) => true,
        _ => false,
    };
    if !equal {
        mismatches.push(FingerprintMismatch {
            field: field.to_owned(),
            expected: expected.map(|v| v.to_string()).unwrap_or_default(),
            observed: observed.map(|v| v.to_string()).unwrap_or_default(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{ProxyScheme, RedactedString};
    use uuid::Uuid;

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "antidebrowser-{prefix}-{}",
                Uuid::new_v4().simple()
            ));
            std::fs::create_dir_all(&dir).expect("create temp test dir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn fnv1a_32_is_deterministic_and_never_zero() {
        let a = fnv1a_32("p_1234567890ab");
        let b = fnv1a_32("p_1234567890ab");
        let c = fnv1a_32("p_1234567890ac");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, 0);
        // Known FNV-1a 32-bit zero-collision string ("liquid" is non-zero; "costarring" non-zero;
        // verify general non-zero guarantee across inputs including empty string).
        assert_ne!(fnv1a_32(""), 0);
        // Known exact 32-bit FNV-1a zero preimage: "2404133519" -> test generic invariant too.
        assert_eq!(fnv1a_32("hello"), 0x4f9f_2cab);
    }

    #[test]
    fn mulberry32_is_deterministic_and_bounded() {
        let mut r1 = seeded_rng(42, SALT_CORES);
        let mut r2 = seeded_rng(42, SALT_CORES);
        let mut r3 = seeded_rng(42, SALT_GPU);

        let seq1: Vec<u32> = (0..10).map(|_| r1.next_u32()).collect();
        let seq2: Vec<u32> = (0..10).map(|_| r2.next_u32()).collect();
        let seq3: Vec<u32> = (0..10).map(|_| r3.next_u32()).collect();

        assert_eq!(seq1, seq2);
        assert_ne!(seq1, seq3);

        for _ in 0..50 {
            let f = r1.next_f64();
            assert!((0.0..1.0).contains(&f));
        }
    }

    #[test]
    fn generate_fingerprint_is_deterministic_and_coherent_across_platforms() {
        for os in [PlatformOs::MacOs, PlatformOs::Windows, PlatformOs::Linux] {
            let fp1 = generate_fingerprint(
                "p_deadbeef1234",
                os,
                140,
                8,
                Some("Europe/Berlin"),
                None,
            );
            let fp2 = generate_fingerprint(
                "p_deadbeef1234",
                os,
                140,
                8,
                Some("Europe/Berlin"),
                None,
            );
            assert_eq!(fp1, fp2);
            assert!(fp1.user_agent.contains("Chrome/140.0.0.0"));
            assert!(fp1
                .ua_ch_brands
                .iter()
                .any(|b| b.brand == "Chromium" && b.version == "140"));
            assert!(fp1.hardware_concurrency <= 8);
            assert!(fp1.hardware_concurrency >= 2);
            assert_eq!(fp1.device_memory, 8);
            assert_eq!(fp1.timezone, "Europe/Berlin");
            assert_eq!(fp1.locale, "de");
            assert_eq!(fp1.languages, vec!["de", "en-US", "en"]);
            assert!(fp1.geolocation.is_some());
            assert!(fp1.canvas_noise);
            assert!(fp1.audio_noise);
            assert!(fp1.webgl_noise);
            assert!(fp1.stealth_extension_enabled);
            assert!(fp1.avail_height < fp1.screen_height);

            match os {
                PlatformOs::MacOs => {
                    assert_eq!(fp1.ua_ch_platform, "macOS");
                    assert!((fp1.device_pixel_ratio - 2.0).abs() < f64::EPSILON);
                    assert!(fp1.webgl_renderer.contains("Apple"));
                }
                PlatformOs::Windows => {
                    assert_eq!(fp1.ua_ch_platform, "Windows");
                    assert!(
                        (fp1.device_pixel_ratio - 1.0).abs() < f64::EPSILON
                            || (fp1.device_pixel_ratio - 1.25).abs() < f64::EPSILON
                    );
                    assert!(fp1.webgl_renderer.contains("Direct3D11"));
                }
                PlatformOs::Linux => {
                    assert_eq!(fp1.ua_ch_platform, "Linux");
                    assert!((fp1.device_pixel_ratio - 1.0).abs() < f64::EPSILON);
                    assert!(fp1.webgl_renderer.contains("OpenGL"));
                }
            }
        }
    }

    #[test]
    fn generate_fingerprint_without_explicit_timezone_uses_system_timezone_and_en_us_locale() {
        let fp = generate_fingerprint("p_sys_tz_test", PlatformOs::MacOs, 140, 8, None, None);
        let expected_tz = locale::system_timezone();
        assert_eq!(fp.timezone, expected_tz);
        assert_eq!(fp.locale, "en-US");
        assert_eq!(fp.languages, vec!["en-US", "en"]);
        assert_eq!(fp.geolocation, geolocation_for_timezone(fp.seed, &expected_tz));
    }

    #[test]
    fn hardware_concurrency_is_capped_by_clamped_host_cores() {
        for seed in 1..=50 {
            let fp_low =
                regenerate_fingerprint_with_seed(seed, PlatformOs::Windows, 136, 1, None, None);
            assert_eq!(fp_low.hardware_concurrency, 2);

            let fp_mid =
                regenerate_fingerprint_with_seed(seed, PlatformOs::MacOs, 136, 6, None, None);
            assert!(fp_mid.hardware_concurrency <= 6);

            let fp_high =
                regenerate_fingerprint_with_seed(seed, PlatformOs::Linux, 136, 64, None, None);
            assert!(fp_high.hardware_concurrency <= 32);
        }
    }

    #[test]
    fn compute_persona_digest_changes_when_fingerprint_proxy_or_webrtc_changes() {
        let fp = generate_fingerprint("p_001122334455", PlatformOs::MacOs, 136, 8, None, None);
        let proxy_a = ProxySpec {
            scheme: ProxyScheme::Socks5,
            host: "198.51.100.10".to_owned(),
            port: 1080,
            username: "u1".to_owned(),
            password: RedactedString::new("secret-a"),
        };
        let proxy_b = ProxySpec {
            password: RedactedString::new("secret-b"),
            ..proxy_a.clone()
        };

        let no_ext: [String; 0] = [];
        let d1 = compute_persona_digest(&fp, Some(&proxy_a), WebRtcPolicy::DisableNonProxiedUdp, &no_ext);
        let d1_repeat =
            compute_persona_digest(&fp, Some(&proxy_a), WebRtcPolicy::DisableNonProxiedUdp, &no_ext);
        let d2 = compute_persona_digest(&fp, Some(&proxy_b), WebRtcPolicy::DisableNonProxiedUdp, &no_ext);
        let d3 = compute_persona_digest(&fp, Some(&proxy_a), WebRtcPolicy::Disabled, &no_ext);
        let d4 = compute_persona_digest(&fp, None, WebRtcPolicy::DisableNonProxiedUdp, &no_ext);

        let ext_ab = ["ext_a".to_owned(), "ext_b".to_owned()];
        let ext_ba_dup = [" ext_b ".to_owned(), "ext_a".to_owned(), "ext_a".to_owned()];
        let d5 = compute_persona_digest(&fp, Some(&proxy_a), WebRtcPolicy::DisableNonProxiedUdp, &ext_ab);
        let d5_reordered =
            compute_persona_digest(&fp, Some(&proxy_a), WebRtcPolicy::DisableNonProxiedUdp, &ext_ba_dup);

        assert_eq!(d1.len(), 64);
        assert_eq!(d1, d1_repeat);
        assert_ne!(d1, d2);
        assert_ne!(d1, d3);
        assert_ne!(d1, d4);
        assert_ne!(d1, d5, "enabling extensions must change the persona digest");
        assert_eq!(d5, d5_reordered, "extension order and duplicates must not matter");
        assert!(!d1.contains("secret-a"));
    }

    #[test]
    fn compute_window_size_matches_formula_and_bounds() {
        assert_eq!(compute_window_size(1920, 1080), (1248, 972));
        assert_eq!(compute_window_size(1366, 768), (888, 691));
        assert_eq!(compute_window_size(1024, 768), (800, 691));
        assert_eq!(compute_window_size(640, 400), (640, 400));
    }

    #[test]
    fn evaluate_attestation_checks_exact_nine_stable_fields_only() {
        let base = ObservedFingerprint {
            ua: Some("Chrome/136".to_owned()),
            chrome: Some("136.0.0.0".to_owned()),
            platform: Some("MacIntel".to_owned()),
            language: Some("en-US".to_owned()),
            languages: vec!["en-US".to_owned(), "en".to_owned()],
            timezone: Some("America/New_York".to_owned()),
            hardware_concurrency: Some(8),
            device_memory: Some(8.0),
            webgl_vendor: Some("Google Inc. (Apple)".to_owned()),
            webgl_renderer: Some("ANGLE Metal Apple M2".to_owned()),
            canvas: Some("hash_canvas_1".to_owned()),
            audio: Some("hash_audio_1".to_owned()),
            screen: Some("1512x982".to_owned()),
            webrtc: Some("disabled".to_owned()),
            captured_at: 1000,
            ..ObservedFingerprint::default()
        };

        // Volatile fields change (ua, chrome, webrtc, timezone, captured_at): must still match!
        let mut volatile_changed = base.clone();
        volatile_changed.ua = Some("Chrome/140".to_owned());
        volatile_changed.chrome = Some("140.0.0.0".to_owned());
        volatile_changed.webrtc = Some("1.2.3.4".to_owned());
        volatile_changed.timezone = Some("Europe/Berlin".to_owned());
        volatile_changed.captured_at = 9999;

        let ok_verdict = evaluate_attestation(&base, &volatile_changed);
        assert!(ok_verdict.matched);
        assert!(ok_verdict.mismatches.is_empty());

        // Change all 9 stable fields: all 9 must be reported.
        let mut all_9_changed = base.clone();
        all_9_changed.canvas = Some("hash_canvas_2".to_owned());
        all_9_changed.audio = Some("hash_audio_2".to_owned());
        all_9_changed.webgl_vendor = Some("Other Vendor".to_owned());
        all_9_changed.webgl_renderer = Some("Other Renderer".to_owned());
        all_9_changed.hardware_concurrency = Some(4);
        all_9_changed.device_memory = Some(4.0);
        all_9_changed.languages = vec!["de-DE".to_owned()];
        all_9_changed.screen = Some("1920x1080".to_owned());
        all_9_changed.platform = Some("Win32".to_owned());

        let bad_verdict = evaluate_attestation(&base, &all_9_changed);
        assert!(!bad_verdict.matched);
        let fields: Vec<&str> = bad_verdict
            .mismatches
            .iter()
            .map(|m| m.field.as_str())
            .collect();
        assert_eq!(
            fields,
            vec![
                "canvas",
                "audio",
                "webgl_vendor",
                "webgl_renderer",
                "hardware_concurrency",
                "device_memory",
                "languages",
                "screen",
                "platform",
            ]
        );
    }

    #[test]
    fn generate_stealth_extension_creates_valid_mv3_for_stock_and_patched_runtimes() {
        let tmp = TempDirGuard::new("stealth-ext");
        let stock_dir = tmp.path().join("stock");
        let fp = generate_fingerprint(
            "p_cafebabe1234",
            PlatformOs::MacOs,
            136,
            8,
            Some("Asia/Singapore"),
            None,
        );

        let returned = generate_stealth_extension(
            &stock_dir,
            &fp,
            WebRtcPolicy::DisableNonProxiedUdp,
            false,
        )
        .expect("generate stock stealth ext");
        assert_eq!(returned, stock_dir);

        let manifest: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(stock_dir.join("manifest.json")).unwrap(),
        )
        .expect("valid manifest.json");
        assert_eq!(manifest["manifest_version"], 3);
        assert_eq!(manifest["name"], "AntiDebrowser Shield");
        assert_eq!(manifest["permissions"], serde_json::json!(["privacy"]));
        assert_eq!(manifest["background"]["service_worker"], "background.js");
        assert_eq!(manifest["content_scripts"][0]["world"], "MAIN");
        assert_eq!(manifest["content_scripts"][0]["run_at"], "document_start");
        assert_eq!(manifest["content_scripts"][0]["all_frames"], true);
        assert_eq!(
            manifest["content_scripts"][0]["js"],
            serde_json::json!(["inject.js"])
        );

        let bg = std::fs::read_to_string(stock_dir.join("background.js")).unwrap();
        assert!(bg.contains("disable_non_proxied_udp"));
        assert!(bg.contains("webRTCIPHandlingPolicy.set"));
        assert!(bg.contains("onInstalled"));
        assert!(bg.contains("onStartup"));

        let inject = std::fs::read_to_string(stock_dir.join("inject.js")).unwrap();
        assert!(inject.contains("mulberry32"));
        assert!(inject.contains("[native code]"));
        assert!(inject.contains("webdriver"));
        assert!(inject.contains("getChannelData"));
        assert!(inject.contains("getFloatFrequencyData"));
        assert!(inject.contains("toDataURL"));
        assert!(inject.contains("getImageData"));
        assert!(inject.contains("readPixels"));
        assert!(inject.contains("hardwareConcurrency"));
        assert!(inject.contains("deviceMemory"));
        // OS and GPU identity must stay native on unpatched runtimes (must match the real UA/headers).
        assert!(!inject.contains("37445"), "WebGL vendor must not be spoofed");
        assert!(!inject.contains("37446"), "WebGL renderer must not be spoofed");
        assert!(!inject.contains("'platform'"), "navigator.platform must not be spoofed");
        assert!(!inject.contains("'userAgentData'"), "userAgentData must not be spoofed");
        assert!(inject.contains("getCurrentPosition"));
        assert!(inject.contains("watchPosition"));

        // Patched runtime must omit content_scripts and inject.js!
        let patched_dir = tmp.path().join("patched");
        generate_stealth_extension(
            &patched_dir,
            &fp,
            WebRtcPolicy::DefaultPublicInterfaceOnly,
            true,
        )
        .expect("generate patched stealth ext");

        let patched_manifest: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(patched_dir.join("manifest.json")).unwrap(),
        )
        .expect("valid patched manifest");
        assert!(patched_manifest.get("content_scripts").is_none());
        assert!(!patched_dir.join("inject.js").exists());
        let patched_bg = std::fs::read_to_string(patched_dir.join("background.js")).unwrap();
        assert!(patched_bg.contains("default_public_interface_only"));
    }
}
