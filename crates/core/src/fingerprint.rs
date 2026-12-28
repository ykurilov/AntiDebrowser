//! Deterministic FNV-1a / Mulberry32 fingerprint identity, persona digest,
//! window sizing, 9-field attestation verdict, and MV3 stealth extension generator.

use std::path::{Path, PathBuf};

use chrono::Utc;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::device_catalog;
use crate::locale;
use crate::models::{
    FingerprintConfig, FingerprintMismatch, FingerprintVerdict, GeolocationConfig,
    ObservedFingerprint, PlatformOs, ProxySpec, UaChBrand, WebRtcPolicy,
};

const SALT_GEO: u32 = 0x0370_7344;
const DEFAULT_CHROMIUM_MAJOR: u32 = 136;

/// Deterministic 32-bit FNV-1a hash (always non-zero).
pub fn fnv1a_32(input: &str) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for &byte in input.as_bytes() {
        hash = (hash ^ u32::from(byte)).wrapping_mul(0x0100_0193);
    }
    if hash == 0 { 1 } else { hash }
}

/// Deterministic 32-bit Mulberry32 PRNG matching the JS implementation in `inject.js`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mulberry32(u32);

impl Mulberry32 {
    pub fn new(seed: u32) -> Self { Self(seed) }

    pub fn next_u32(&mut self) -> u32 {
        self.0 = self.0.wrapping_add(0x6D2B_79F5);
        let mut t = self.0;
        t = (t ^ (t >> 15)).wrapping_mul(t | 1);
        t ^= t.wrapping_add((t ^ (t >> 7)).wrapping_mul(t | 61));
        t ^ (t >> 14)
    }

    pub fn next_f64(&mut self) -> f64 {
        f64::from(self.next_u32()) / 4_294_967_296.0
    }
}

pub fn seeded_rng(seed: u32, salt: u32) -> Mulberry32 {
    Mulberry32::new(seed ^ salt)
}

pub fn generate_fingerprint(
    profile_id: &str,
    platform_os: PlatformOs,
    chromium_major: u32,
    host_cores: u32,
    timezone: Option<&str>,
    locale: Option<&str>,
) -> FingerprintConfig {
    regenerate_fingerprint_with_seed(fnv1a_32(profile_id), platform_os, chromium_major, host_cores, timezone, locale)
}

pub fn regenerate_fingerprint_with_seed(
    seed: u32,
    platform_os: PlatformOs,
    chromium_major: u32,
    host_cores: u32,
    timezone: Option<&str>,
    locale_override: Option<&str>,
) -> FingerprintConfig {
    let seed = if seed == 0 { 1 } else { seed };
    let major = if chromium_major == 0 { DEFAULT_CHROMIUM_MAJOR } else { chromium_major };
    let device = device_catalog::select_device(platform_os, u64::from(seed));

    let major_str = major.to_string();
    let cores_cap = host_cores.clamp(2, 32);
    let hardware_concurrency = device.hardware_concurrency.min(cores_cap);

    let explicit_tz = timezone.map(str::trim).filter(|s| !s.is_empty());
    let tz = explicit_tz.map(str::to_owned).unwrap_or_else(locale::system_timezone);
    let resolved_locale = locale_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(locale::canonicalize_bcp47_locale)
        .unwrap_or_else(|| explicit_tz.map_or_else(|| "en-US".to_owned(), |t| locale::locale_for_country_or_tz(None, Some(t))));
    let languages = locale::languages_for_locale(&resolved_locale);

    FingerprintConfig {
        seed,
        platform_os,
        user_agent: format!(
            "Mozilla/5.0 ({}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major}.0.0.0 Safari/537.36",
            device.ua_os
        ),
        ua_ch_platform: device.ua_ch_platform.to_owned(),
        ua_ch_platform_version: device.os_version.to_owned(),
        ua_ch_brands: vec![
            UaChBrand { brand: "Chromium".to_owned(), version: major_str.clone() },
            UaChBrand { brand: "Google Chrome".to_owned(), version: major_str },
            UaChBrand { brand: "Not.A/Brand".to_owned(), version: "99".to_owned() },
        ],
        screen_width: device.screen_width,
        screen_height: device.screen_height,
        screen_override: false,
        avail_width: device.avail_width,
        avail_height: device.avail_height,
        device_pixel_ratio: device.scale_factor,
        color_depth: device.color_depth,
        webgl_vendor: device.webgl_vendor.to_owned(),
        webgl_renderer: device.webgl_renderer.to_owned(),
        canvas_noise: true,
        audio_noise: true,
        webgl_noise: true,
        hardware_concurrency,
        device_memory: device.device_memory,
        geolocation: geolocation_for_timezone(seed, &tz),
        timezone: tz,
        timezone_manual: false,
        locale: resolved_locale,
        languages,
        stealth_extension_enabled: true,
    }
}

/// Deterministic city-level geolocation with small per-seed jitter (~±1.5 km).
pub fn geolocation_for_timezone(seed: u32, timezone: &str) -> Option<GeolocationConfig> {
    let mut rng = seeded_rng(if seed == 0 { 1 } else { seed }, SALT_GEO);
    locale::approx_coordinates_for_timezone(timezone).map(|(lat, lon)| {
        let (d_lat, d_lon) = ((rng.next_f64() - 0.5) * 0.03, (rng.next_f64() - 0.5) * 0.03);
        GeolocationConfig {
            latitude: ((lat + d_lat).clamp(-90.0, 90.0) * 10_000.0).round() / 10_000.0,
            longitude: ((lon + d_lon).clamp(-180.0, 180.0) * 10_000.0).round() / 10_000.0,
            accuracy: 20.0 + (rng.next_f64() * 35.0).round(),
            manual: false,
        }
    })
}

pub fn compute_persona_digest(
    fp: &FingerprintConfig,
    proxy: Option<&ProxySpec>,
    webrtc: WebRtcPolicy,
    extensions: &[String],
    block_agent_access: bool,
) -> String {
    #[derive(Serialize)]
    struct ProxyDigestInput<'a> {
        scheme: crate::models::ProxyScheme,
        host: &'a str,
        port: u16,
        username: &'a str,
        password: &'a str,
    }
    #[derive(Serialize)]
    struct PersonaDigestInput<'a> {
        fingerprint: &'a FingerprintConfig,
        proxy: Option<ProxyDigestInput<'a>>,
        webrtc: WebRtcPolicy,
        extensions: Vec<&'a str>,
        block_agent_access: bool,
    }
    let mut norm_exts: Vec<&str> = extensions.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
    norm_exts.sort_unstable();
    norm_exts.dedup();
    let norm_proxy = proxy.map(|p| ProxyDigestInput {
        scheme: p.scheme,
        host: &p.host,
        port: p.port,
        username: &p.username,
        password: p.password.expose(),
    });
    let payload = serde_json::to_vec(&PersonaDigestInput {
        fingerprint: fp,
        proxy: norm_proxy,
        webrtc,
        extensions: norm_exts,
        block_agent_access,
    })
    .unwrap_or_default();
    hex_encode_lower(&Sha256::digest(&payload))
}

/// Computes legacy `persona_digest` hashes from prior app versions (before `block_agent_access`
/// and/or `screen_override` were added to the digest input) so upgrading the app does not trigger
/// a false `needs_restart` on already-running survivor profiles.
pub fn compute_legacy_persona_digests(
    fp: &FingerprintConfig,
    proxy: Option<&ProxySpec>,
    webrtc: WebRtcPolicy,
    extensions: &[String],
) -> Vec<String> {
    #[derive(Serialize)]
    struct ProxyDigestInput<'a> {
        scheme: crate::models::ProxyScheme,
        host: &'a str,
        port: u16,
        username: &'a str,
        password: &'a str,
    }
    #[derive(Serialize)]
    struct LegacyNoBlockInput<'a, F: Serialize> {
        fingerprint: F,
        proxy: Option<ProxyDigestInput<'a>>,
        webrtc: WebRtcPolicy,
        extensions: Vec<&'a str>,
    }
    #[derive(Serialize)]
    struct LegacyWithBlockInput<'a, F: Serialize> {
        fingerprint: F,
        proxy: Option<ProxyDigestInput<'a>>,
        webrtc: WebRtcPolicy,
        extensions: Vec<&'a str>,
        block_agent_access: bool,
    }

    let mut norm_exts: Vec<&str> = extensions.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
    norm_exts.sort_unstable();
    norm_exts.dedup();
    let make_proxy = || {
        proxy.map(|p| ProxyDigestInput {
            scheme: p.scheme,
            host: &p.host,
            port: p.port,
            username: &p.username,
            password: p.password.expose(),
        })
    };

    let mut out = Vec::with_capacity(3);

    // 1. Pre-block_agent_access (with current FingerprintConfig)
    let p1 = serde_json::to_vec(&LegacyNoBlockInput {
        fingerprint: fp,
        proxy: make_proxy(),
        webrtc,
        extensions: norm_exts.clone(),
    })
    .unwrap_or_default();
    out.push(hex_encode_lower(&Sha256::digest(&p1)));

    // 2 & 3. Pre-screen_override (FingerprintConfig JSON without "screen_override")
    if let Ok(mut fp_val) = serde_json::to_value(fp) {
        if let Some(obj) = fp_val.as_object_mut() {
            obj.remove("screen_override");
        }
        let p2 = serde_json::to_vec(&LegacyNoBlockInput {
            fingerprint: &fp_val,
            proxy: make_proxy(),
            webrtc,
            extensions: norm_exts.clone(),
        })
        .unwrap_or_default();
        out.push(hex_encode_lower(&Sha256::digest(&p2)));

        let p3 = serde_json::to_vec(&LegacyWithBlockInput {
            fingerprint: &fp_val,
            proxy: make_proxy(),
            webrtc,
            extensions: norm_exts,
            block_agent_access: false,
        })
        .unwrap_or_default();
        out.push(hex_encode_lower(&Sha256::digest(&p3)));
    }

    out
}

pub fn compute_window_size(screen_width: u32, screen_height: u32) -> (u32, u32) {
    let w = ((f64::from(screen_width) * 0.65).round() as u32).max(800);
    let h = ((f64::from(screen_height) * 0.90).round() as u32).max(480);
    (screen_width.min(w), screen_height.min(h))
}

/// Compares the 9 stable verdict fields, ignoring volatile fields like `ua`/`chrome`/`webrtc`.
/// Missing (`None` or empty) fields are never treated as matched.
pub fn evaluate_attestation(expected: &ObservedFingerprint, observed: &ObservedFingerprint) -> FingerprintVerdict {
    const MISSING: &str = "<missing>";
    let mut mismatches = Vec::new();
    let cmp_opt_str = |out: &mut Vec<FingerprintMismatch>, field: &str, exp: &Option<String>, obs: &Option<String>| {
        let e = exp.as_deref().map(str::trim).filter(|v| !v.is_empty());
        let o = obs.as_deref().map(str::trim).filter(|v| !v.is_empty());
        if !(e.is_some() && e == o) {
            out.push(FingerprintMismatch {
                field: field.to_owned(),
                expected: e.unwrap_or(MISSING).to_owned(),
                observed: o.unwrap_or(MISSING).to_owned(),
            });
        }
    };
    cmp_opt_str(&mut mismatches, "canvas", &expected.canvas, &observed.canvas);
    cmp_opt_str(&mut mismatches, "audio", &expected.audio, &observed.audio);
    cmp_opt_str(&mut mismatches, "webgl_vendor", &expected.webgl_vendor, &observed.webgl_vendor);
    cmp_opt_str(&mut mismatches, "webgl_renderer", &expected.webgl_renderer, &observed.webgl_renderer);

    let hc_exp = expected.hardware_concurrency.filter(|&v| v > 0);
    let hc_obs = observed.hardware_concurrency.filter(|&v| v > 0);
    if !(hc_exp.is_some() && hc_exp == hc_obs) {
        mismatches.push(FingerprintMismatch {
            field: "hardware_concurrency".to_owned(),
            expected: hc_exp.map_or_else(|| MISSING.to_owned(), |v| v.to_string()),
            observed: hc_obs.map_or_else(|| MISSING.to_owned(), |v| v.to_string()),
        });
    }

    let mem_exp = expected.device_memory.filter(|v| v.is_finite() && *v > 0.0);
    let mem_obs = observed.device_memory.filter(|v| v.is_finite() && *v > 0.0);
    let mem_eq = matches!((mem_exp, mem_obs), (Some(a), Some(b)) if (a - b).abs() < 1e-6);
    if !mem_eq {
        mismatches.push(FingerprintMismatch {
            field: "device_memory".to_owned(),
            expected: mem_exp.map_or_else(|| MISSING.to_owned(), |v| v.to_string()),
            observed: mem_obs.map_or_else(|| MISSING.to_owned(), |v| v.to_string()),
        });
    }

    if expected.languages.is_empty() || expected.languages != observed.languages {
        mismatches.push(FingerprintMismatch {
            field: "languages".to_owned(),
            expected: if expected.languages.is_empty() { MISSING.to_owned() } else { expected.languages.join(",") },
            observed: if observed.languages.is_empty() { MISSING.to_owned() } else { observed.languages.join(",") },
        });
    }
    cmp_opt_str(&mut mismatches, "screen", &expected.screen, &observed.screen);
    cmp_opt_str(&mut mismatches, "platform", &expected.platform, &observed.platform);

    FingerprintVerdict { matched: mismatches.is_empty(), mismatches, checked_at: Utc::now().timestamp_millis() }
}

/// Generates an MV3 stealth extension in `ext_dir` (`background.js` for WebRTC privacy, plus
/// MAIN-world `inject.js` only on unpatched runtimes when `fp.stealth_extension_enabled`).
pub fn generate_stealth_extension(
    ext_dir: &Path,
    fp: &FingerprintConfig,
    webrtc_policy: WebRtcPolicy,
    is_patched_runtime: bool,
) -> Result<PathBuf, std::io::Error> {
    std::fs::create_dir_all(ext_dir)?;
    let apply_fp_patches = !is_patched_runtime && fp.stealth_extension_enabled;
    let block_webrtc = webrtc_policy == WebRtcPolicy::Disabled;
    let include_inject = apply_fp_patches || block_webrtc;

    let mut manifest = serde_json::json!({
        "manifest_version": 3, "name": "AntiDebrowser Shield", "version": "1.0.0",
        "description": "WebRTC privacy policy and optional deterministic fingerprint shield",
        "permissions": ["privacy"], "background": { "service_worker": "background.js" }
    });
    if include_inject {
        manifest["content_scripts"] = serde_json::json!([{
            "matches": ["<all_urls>"], "js": ["inject.js"], "run_at": "document_start",
            "all_frames": true, "world": "MAIN"
        }]);
    }
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    std::fs::write(ext_dir.join("manifest.json"), manifest_bytes)?;

    let policy_json = safe_js_json(&webrtc_policy.as_chromium_flag_value())?;
    std::fs::write(
        ext_dir.join("background.js"),
        format!(
            r#"'use strict';
const WEBRTC_POLICY = {policy_json};
function applyWebRtcPolicy() {{
  try {{
    const api = typeof chrome !== 'undefined' && chrome.privacy?.network?.webRTCIPHandlingPolicy;
    if (api?.set) api.set({{ value: WEBRTC_POLICY }}, () => {{ void chrome.runtime?.lastError; }});
  }} catch (_) {{}}
}}
applyWebRtcPolicy();
chrome?.runtime?.onInstalled?.addListener(applyWebRtcPolicy);
chrome?.runtime?.onStartup?.addListener(applyWebRtcPolicy);
"#
        ),
    )?;

    let inject_path = ext_dir.join("inject.js");
    if include_inject {
        std::fs::write(&inject_path, build_inject_js(fp, apply_fp_patches, block_webrtc)?)?;
    } else if inject_path.exists() {
        let _ = std::fs::remove_file(&inject_path);
    }
    Ok(ext_dir.to_path_buf())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StealthInjectConfig<'a> {
    seed: u32,
    apply_fp_patches: bool,
    block_webrtc: bool,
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

fn build_inject_js(fp: &FingerprintConfig, apply_fp_patches: bool, block_webrtc: bool) -> Result<String, std::io::Error> {
    let cfg_json = safe_js_json(&StealthInjectConfig {
        seed: fp.seed, apply_fp_patches, block_webrtc, hardware_concurrency: fp.hardware_concurrency, device_memory: fp.device_memory,
        language: &fp.locale, languages: &fp.languages, screen_width: fp.screen_width,
        screen_height: fp.screen_height, avail_width: fp.avail_width, avail_height: fp.avail_height,
        color_depth: fp.color_depth, device_pixel_ratio: fp.device_pixel_ratio,
        canvas_noise: fp.canvas_noise, audio_noise: fp.audio_noise, webgl_noise: fp.webgl_noise,
        geolocation: fp.geolocation.as_ref(),
    })?;

    Ok(format!(
        r#"(() => {{
  'use strict';
  const GUARD = Symbol.for('__adb_shield_v1__');
  if (globalThis[GUARD]) return;
  try {{ Object.defineProperty(globalThis, GUARD, {{ value: true }}); }} catch (_) {{ return; }}
  const CFG = {cfg_json};

  if (CFG.blockWebrtc) {{
    for (const rtcName of ['RTCPeerConnection', 'webkitRTCPeerConnection', 'mozRTCPeerConnection']) {{
      try {{
        Object.defineProperty(globalThis, rtcName, {{ value: undefined, writable: false, configurable: false }});
      }} catch (_) {{
        try {{ globalThis[rtcName] = undefined; }} catch (__) {{}}
      }}
    }}
  }}
  if (!CFG.applyFpPatches) return;

  function mulberry32(seed) {{
    let a = seed >>> 0;
    return () => {{
      a = (a + 0x6D2B79F5) >>> 0;
      let t = Math.imul(a ^ (a >>> 15), 1 | a);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    }};
  }}

  const nativeMap = new WeakMap();
  const origFnToString = Function.prototype.toString;
  const maskAsNative = (fn, name) => {{
    if (typeof fn === 'function') nativeMap.set(fn, `function ${{name || fn.name || ''}}() {{ [native code] }}`);
    return fn;
  }};
  try {{
    Object.defineProperty(Function.prototype, 'toString', {{
      value: maskAsNative(function toString() {{ return nativeMap.has(this) ? nativeMap.get(this) : origFnToString.call(this); }}, 'toString'),
      writable: true, configurable: true,
    }});
  }} catch (_) {{}}

  const defineGetters = (target, entries) => {{
    if (!target) return;
    for (const [prop, value] of entries) {{
      try {{
        Object.defineProperty(target, prop, {{ get: maskAsNative(function () {{ return value; }}, `get ${{prop}}`), configurable: true }});
      }} catch (_) {{}}
    }}
  }};

  const navProto = typeof Navigator !== 'undefined' ? Navigator.prototype : Object.getPrototypeOf(navigator);
  defineGetters(navProto, [
    ['webdriver', false], ['hardwareConcurrency', CFG.hardwareConcurrency],
    ['deviceMemory', CFG.deviceMemory], ['language', CFG.language], ['languages', Object.freeze([...CFG.languages])],
  ]);
  const screenProto = typeof Screen !== 'undefined' ? Screen.prototype : (typeof screen !== 'undefined' ? Object.getPrototypeOf(screen) : null);
  defineGetters(screenProto, [
    ['width', CFG.screenWidth], ['height', CFG.screenHeight], ['availWidth', CFG.availWidth],
    ['availHeight', CFG.availHeight], ['colorDepth', CFG.colorDepth], ['pixelDepth', CFG.colorDepth],
  ]);
  defineGetters(window, [['devicePixelRatio', CFG.devicePixelRatio]]);

  if (CFG.canvasNoise && typeof HTMLCanvasElement !== 'undefined' && typeof CanvasRenderingContext2D !== 'undefined') {{
    const origGetImageData = CanvasRenderingContext2D.prototype.getImageData;
    const origToDataURL = HTMLCanvasElement.prototype.toDataURL;
    const origToBlob = HTMLCanvasElement.prototype.toBlob;
    const perturb = (img, salt) => {{
      const d = img?.data;
      if (!d || d.length < 4) return img;
      const rng = mulberry32((CFG.seed ^ salt ^ (img.width << 16) ^ img.height) >>> 0);
      const px = Math.floor(d.length / 4), n = Math.min(16, Math.max(4, Math.floor(px / 64)));
      for (let i = 0; i < n; i++) {{
        const idx = Math.floor(rng() * px) * 4 + Math.floor(rng() * 3);
        const v = d[idx] + (rng() < 0.5 ? -1 : 1);
        d[idx] = v < 0 ? 1 : (v > 255 ? 254 : v);
      }}
      return img;
    }};
    const cloneCanvas = (c) => {{
      if (!c || !c.width || !c.height) return null;
      try {{
        const cl = document.createElement('canvas');
        cl.width = c.width; cl.height = c.height;
        const ctx = cl.getContext('2d');
        if (!ctx) return null;
        ctx.drawImage(c, 0, 0);
        const img = origGetImageData.call(ctx, 0, 0, cl.width, cl.height);
        ctx.putImageData(perturb(img, 0x51a7c3), 0, 0);
        return cl;
      }} catch (_) {{ return null; }}
    }};
    CanvasRenderingContext2D.prototype.getImageData = maskAsNative(function getImageData() {{
      const img = origGetImageData.apply(this, arguments);
      try {{ perturb(img, 0x51a7c3); }} catch (_) {{}}
      return img;
    }}, 'getImageData');
    HTMLCanvasElement.prototype.toDataURL = maskAsNative(function toDataURL() {{ return origToDataURL.apply(cloneCanvas(this) || this, arguments); }}, 'toDataURL');
    if (typeof origToBlob === 'function') {{
      HTMLCanvasElement.prototype.toBlob = maskAsNative(function toBlob() {{ return origToBlob.apply(cloneCanvas(this) || this, arguments); }}, 'toBlob');
    }}
  }}

  if (CFG.audioNoise) {{
    if (typeof AudioBuffer !== 'undefined' && AudioBuffer.prototype.getChannelData) {{
      const orig = AudioBuffer.prototype.getChannelData, seen = new WeakSet();
      AudioBuffer.prototype.getChannelData = maskAsNative(function getChannelData(ch) {{
        const data = orig.apply(this, arguments);
        if (data && !seen.has(data)) {{
          seen.add(data);
          const rng = mulberry32((CFG.seed ^ 0x9e3779b9 ^ ((ch | 0) * 2654435761)) >>> 0);
          const step = Math.max(1, Math.floor(data.length / 64));
          for (let i = 0; i < data.length; i += step) data[i] += (rng() - 0.5) * 1e-7;
        }}
        return data;
      }}, 'getChannelData');
    }}
    if (typeof AnalyserNode !== 'undefined' && AnalyserNode.prototype.getFloatFrequencyData) {{
      const orig = AnalyserNode.prototype.getFloatFrequencyData;
      AnalyserNode.prototype.getFloatFrequencyData = maskAsNative(function getFloatFrequencyData(arr) {{
        orig.apply(this, arguments);
        if (arr?.length) {{
          const rng = mulberry32((CFG.seed ^ 0x7f4a7c15 ^ arr.length) >>> 0);
          const step = Math.max(1, Math.floor(arr.length / 32));
          for (let i = 0; i < arr.length; i += step) if (Number.isFinite(arr[i])) arr[i] += (rng() - 0.5) * 1e-5;
        }}
      }}, 'getFloatFrequencyData');
    }}
  }}

  if (CFG.webglNoise) {{
    for (const Ctor of [typeof WebGLRenderingContext !== 'undefined' ? WebGLRenderingContext : null, typeof WebGL2RenderingContext !== 'undefined' ? WebGL2RenderingContext : null]) {{
      if (!Ctor?.prototype?.readPixels) continue;
      const orig = Ctor.prototype.readPixels;
      Ctor.prototype.readPixels = maskAsNative(function readPixels(x, y, w, h, f, t, pixels) {{
        const res = orig.apply(this, arguments);
        try {{
          if (pixels?.BYTES_PER_ELEMENT === 1 && pixels.length >= 4) {{
            const rng = mulberry32((CFG.seed ^ 0x3c6ef372 ^ ((w | 0) << 16) ^ (h | 0)) >>> 0);
            const n = Math.min(16, Math.max(4, Math.floor(pixels.length / 256)));
            for (let i = 0; i < n; i++) {{
              const idx = Math.floor(rng() * pixels.length), v = pixels[idx] + (rng() < 0.5 ? -1 : 1);
              pixels[idx] = v < 0 ? 1 : (v > 255 ? 254 : v);
            }}
          }}
        }} catch (_) {{}}
        return res;
      }}, 'readPixels');
    }}
  }}

  if (CFG.geolocation && typeof navigator !== 'undefined' && navigator.geolocation) {{
    const geoProto = Object.getPrototypeOf(navigator.geolocation);
    const makePos = () => ({{
      coords: {{ latitude: CFG.geolocation.latitude, longitude: CFG.geolocation.longitude, accuracy: CFG.geolocation.accuracy || 30, altitude: null, altitudeAccuracy: null, heading: null, speed: null }},
      timestamp: Date.now(),
    }});
    if (geoProto) {{
      geoProto.getCurrentPosition = maskAsNative(function getCurrentPosition(ok) {{ if (typeof ok === 'function') setTimeout(() => ok(makePos()), 15); }}, 'getCurrentPosition');
      let seq = 1;
      geoProto.watchPosition = maskAsNative(function watchPosition(ok) {{ const id = seq++; if (typeof ok === 'function') setTimeout(() => ok(makePos()), 15); return id; }}, 'watchPosition');
    }}
  }}
}})();
"#
    ))
}

fn safe_js_json<T: Serialize>(value: &T) -> Result<String, std::io::Error> {
    let raw = serde_json::to_string(value).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    Ok(raw.replace('\u{2028}', "\\u2028").replace('\u{2029}', "\\u2029").replace("</", "<\\/"))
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{ProxyScheme, RedactedString};
    use uuid::Uuid;

    struct TempDirGuard(PathBuf);
    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("antidebrowser-{prefix}-{}", Uuid::new_v4().simple()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn path(&self) -> &Path { &self.0 }
    }
    impl Drop for TempDirGuard {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }

    #[test]
    fn fnv1a_32_mulberry32_and_fingerprint_coherence() {
        let a = fnv1a_32("p_1234567890ab");
        assert!(a != 0 && a == fnv1a_32("p_1234567890ab") && a != fnv1a_32("p_1234567890ac"));
        assert!(fnv1a_32("") != 0 && fnv1a_32("hello") == 0x4f9f_2cab);

        let (mut r1, mut r2, mut r3) = (seeded_rng(42, 0x9e37_79b9), seeded_rng(42, 0x9e37_79b9), seeded_rng(42, 0x85a3_08d3));
        let s1: Vec<u32> = (0..10).map(|_| r1.next_u32()).collect();
        assert_eq!(s1, (0..10).map(|_| r2.next_u32()).collect::<Vec<_>>());
        assert_ne!(s1, (0..10).map(|_| r3.next_u32()).collect::<Vec<_>>());
        assert!((0..50).all(|_| (0.0..1.0).contains(&r1.next_f64())));

        for (os, ch_plat) in [
            (PlatformOs::MacOs, "macOS"),
            (PlatformOs::Windows, "Windows"),
            (PlatformOs::Linux, "Linux"),
        ] {
            let fp = generate_fingerprint("p_deadbeef1234", os, 140, 8, Some("Europe/Berlin"), None);
            assert_eq!(fp, generate_fingerprint("p_deadbeef1234", os, 140, 8, Some("Europe/Berlin"), None));
            let expected_device = device_catalog::select_device(os, u64::from(fp.seed));
            assert!(fp.user_agent.contains("Chrome/140.0.0.0") && fp.ua_ch_brands.iter().any(|b| b.brand == "Chromium" && b.version == "140"));
            assert!((2..=8).contains(&fp.hardware_concurrency) && matches!(fp.device_memory, 2 | 4 | 8) && fp.timezone == "Europe/Berlin");
            assert_eq!((fp.locale.as_str(), fp.languages.as_slice()), ("de-DE", &["de-DE".to_owned(), "de".to_owned(), "en-US".to_owned(), "en".to_owned()][..]));
            assert!(fp.geolocation.is_some() && fp.canvas_noise && fp.audio_noise && fp.webgl_noise && fp.stealth_extension_enabled);
            assert!(fp.avail_height < fp.screen_height && fp.ua_ch_platform == ch_plat);
            assert_eq!(fp.webgl_vendor, expected_device.webgl_vendor);
            assert_eq!(fp.webgl_renderer, expected_device.webgl_renderer);
            assert_eq!(fp.ua_ch_platform_version, expected_device.os_version);
            assert_eq!((fp.screen_width, fp.screen_height, fp.avail_height), (expected_device.screen_width, expected_device.screen_height, expected_device.avail_height));
            match os {
                PlatformOs::MacOs => assert!(!fp.webgl_renderer.contains("Direct3D11")),
                PlatformOs::Windows => assert!(fp.webgl_renderer.contains("Direct3D11")),
                PlatformOs::Linux => assert!(fp.webgl_renderer.contains("OpenGL")),
            }
        }

        let sys = generate_fingerprint("p_sys_tz_test", PlatformOs::MacOs, 140, 8, None, None);
        let expected_tz = locale::system_timezone();
        assert_eq!((sys.timezone.as_str(), sys.locale.as_str()), (expected_tz.as_str(), "en-US"));
        assert_eq!(sys.geolocation, geolocation_for_timezone(sys.seed, &expected_tz));

        for seed in 1..=50 {
            assert_eq!(regenerate_fingerprint_with_seed(seed, PlatformOs::Windows, 136, 1, None, None).hardware_concurrency, 2);
            assert!(regenerate_fingerprint_with_seed(seed, PlatformOs::MacOs, 136, 6, None, None).hardware_concurrency <= 6);
            assert!(regenerate_fingerprint_with_seed(seed, PlatformOs::Linux, 136, 64, None, None).hardware_concurrency <= 32);
        }
    }

    #[test]
    fn persona_digest_window_size_attestation_and_stealth_extension() {
        let fp = generate_fingerprint("p_001122334455", PlatformOs::MacOs, 136, 8, None, None);
        let pa = ProxySpec { scheme: ProxyScheme::Socks5, host: "198.51.100.10".into(), port: 1080, username: "u1".into(), password: RedactedString::new("secret-a"), has_password: true };
        let pb = ProxySpec { password: RedactedString::new("secret-b"), ..pa.clone() };
        let d1 = compute_persona_digest(&fp, Some(&pa), WebRtcPolicy::DisableNonProxiedUdp, &[], false);
        assert!(d1.len() == 64 && !d1.contains("secret-a") && d1 == compute_persona_digest(&fp, Some(&pa), WebRtcPolicy::DisableNonProxiedUdp, &[], false));
        assert!(d1 != compute_persona_digest(&fp, Some(&pb), WebRtcPolicy::DisableNonProxiedUdp, &[], false));
        assert!(d1 != compute_persona_digest(&fp, Some(&pa), WebRtcPolicy::Disabled, &[], false));
        assert!(d1 != compute_persona_digest(&fp, None, WebRtcPolicy::DisableNonProxiedUdp, &[], false));
        assert!(d1 != compute_persona_digest(&fp, Some(&pa), WebRtcPolicy::DisableNonProxiedUdp, &[], true), "block_agent_access must change persona_digest");
        let de1 = compute_persona_digest(&fp, Some(&pa), WebRtcPolicy::DisableNonProxiedUdp, &["ext_a".into(), "ext_b".into()], false);
        let de2 = compute_persona_digest(&fp, Some(&pa), WebRtcPolicy::DisableNonProxiedUdp, &[" ext_b ".into(), "ext_a".into(), "ext_a".into()], false);
        assert!(de1 != d1 && de1 == de2);

        for ((w, h), exp) in [((1920, 1080), (1248, 972)), ((1366, 768), (888, 691)), ((1024, 768), (800, 691)), ((640, 400), (640, 400))] {
            assert_eq!(compute_window_size(w, h), exp);
        }

        let base = ObservedFingerprint {
            ua: Some("Chrome/136".into()), chrome: Some("136.0.0.0".into()), platform: Some("MacIntel".into()),
            language: Some("en-US".into()), languages: vec!["en-US".into(), "en".into()],
            timezone: Some("America/New_York".into()), hardware_concurrency: Some(8), device_memory: Some(8.0),
            webgl_vendor: Some("Google Inc. (Apple)".into()), webgl_renderer: Some("ANGLE Metal Apple M2".into()),
            canvas: Some("c1".into()), audio: Some("a1".into()), screen: Some("1512x982".into()),
            webrtc: Some("disabled".into()), captured_at: 1000, ..Default::default()
        };
        let volatile = ObservedFingerprint { ua: Some("Chrome/140".into()), chrome: Some("140".into()), webrtc: Some("1.2.3.4".into()), timezone: Some("Europe/Berlin".into()), captured_at: 9999, ..base.clone() };
        assert!(evaluate_attestation(&base, &volatile).matched);
        let all_9 = ObservedFingerprint {
            canvas: Some("c2".into()), audio: Some("a2".into()), webgl_vendor: Some("V2".into()),
            webgl_renderer: Some("R2".into()), hardware_concurrency: Some(4), device_memory: Some(4.0),
            languages: vec!["de-DE".into()], screen: Some("1920x1080".into()), platform: Some("Win32".into()), ..base.clone()
        };
        let fields: Vec<String> = evaluate_attestation(&base, &all_9).mismatches.into_iter().map(|m| m.field).collect();
        assert_eq!(fields, vec!["canvas", "audio", "webgl_vendor", "webgl_renderer", "hardware_concurrency", "device_memory", "languages", "screen", "platform"]);

        // Stealth MV3 extension for stock vs patched runtimes
        let tmp = TempDirGuard::new("stealth-ext");
        let stock = tmp.path().join("stock");
        assert_eq!(generate_stealth_extension(&stock, &fp, WebRtcPolicy::DisableNonProxiedUdp, false).unwrap(), stock);
        let manifest: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(stock.join("manifest.json")).unwrap()).unwrap();
        assert_eq!((&manifest["manifest_version"], &manifest["content_scripts"][0]["world"]), (&serde_json::json!(3), &serde_json::json!("MAIN")));
        let bg = std::fs::read_to_string(stock.join("background.js")).unwrap();
        assert!(["disable_non_proxied_udp", "webRTCIPHandlingPolicy", "onInstalled", "onStartup"].iter().all(|s| bg.contains(s)));
        let inject = std::fs::read_to_string(stock.join("inject.js")).unwrap();
        assert!(["mulberry32", "[native code]", "webdriver", "getChannelData", "getFloatFrequencyData", "toDataURL", "getImageData", "readPixels", "hardwareConcurrency", "deviceMemory", "getCurrentPosition", "watchPosition"].iter().all(|s| inject.contains(s)));
        assert!(["37445", "37446", "'platform'", "'userAgentData'"].iter().all(|s| !inject.contains(s)));

        let patched = tmp.path().join("patched");
        generate_stealth_extension(&patched, &fp, WebRtcPolicy::DefaultPublicInterfaceOnly, true).unwrap();
        let pm: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(patched.join("manifest.json")).unwrap()).unwrap();
        assert!(pm.get("content_scripts").is_none() && !patched.join("inject.js").exists());
        assert!(std::fs::read_to_string(patched.join("background.js")).unwrap().contains("default_public_interface_only"));

        // WebRtcPolicy::Disabled generates inject.js blocking RTCPeerConnection variants even on patched runtimes
        let rtc_disabled = tmp.path().join("rtc_disabled");
        generate_stealth_extension(&rtc_disabled, &fp, WebRtcPolicy::Disabled, true).unwrap();
        let dm: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(rtc_disabled.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(dm["content_scripts"][0]["world"], serde_json::json!("MAIN"));
        let rtc_inject = std::fs::read_to_string(rtc_disabled.join("inject.js")).unwrap();
        assert!(["\"blockWebrtc\":true", "\"applyFpPatches\":false", "RTCPeerConnection", "webkitRTCPeerConnection", "mozRTCPeerConnection"].iter().all(|s| rtc_inject.contains(s)));
    }

    #[test]
    fn audit2_attestation_rejects_missing_or_empty_fields() {
        let empty = ObservedFingerprint::default();
        let v_empty = evaluate_attestation(&empty, &empty);
        assert!(!v_empty.matched, "all-None fingerprints must never report matched=true");
        assert_eq!(v_empty.mismatches.len(), 9);

        let partial = ObservedFingerprint {
            platform: Some("MacIntel".into()), languages: vec!["en-US".into()],
            hardware_concurrency: Some(8), device_memory: None,
            webgl_vendor: Some("Google Inc. (Apple)".into()), webgl_renderer: Some("ANGLE".into()),
            canvas: None, audio: Some("a1".into()), screen: Some("1440x900".into()),
            ..Default::default()
        };
        let v_partial = evaluate_attestation(&partial, &partial);
        assert!(!v_partial.matched, "partial baseline with None fields must not match");
        let missing_fields: Vec<&str> = v_partial.mismatches.iter().map(|m| m.field.as_str()).collect();
        assert_eq!(missing_fields, vec!["canvas", "device_memory"]);
    }
}
