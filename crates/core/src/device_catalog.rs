//! Curated static catalog of realistic desktop and laptop device configurations
//! (2021–2026) for coherent browser fingerprint generation.

use crate::models::PlatformOs;

/// Coherent hardware, OS, display, and WebGL profile of a real desktop/laptop device.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DeviceProfile {
    pub os: PlatformOs,
    pub model_label: &'static str,
    pub weight: u16,
    pub platform: &'static str,
    pub architecture: &'static str,
    pub ua_os: &'static str,
    pub ua_ch_platform: &'static str,
    pub os_version: &'static str,
    pub webgl_vendor: &'static str,
    pub webgl_renderer: &'static str,
    pub hardware_concurrency: u32,
    pub device_memory: u32,
    pub screen_width: u32,
    pub screen_height: u32,
    pub avail_width: u32,
    pub avail_height: u32,
    pub scale_factor: f64,
    pub color_depth: u32,
}

/// Summary counts of device profiles in the static catalog by OS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CatalogStats {
    pub total: usize,
    pub macos: usize,
    pub windows: usize,
    pub linux: usize,
}

#[allow(clippy::too_many_arguments)]
const fn mac_apple(
    model_label: &'static str,
    weight: u16,
    os_version: &'static str,
    webgl_renderer: &'static str,
    hardware_concurrency: u32,
    screen_width: u32,
    screen_height: u32,
    avail_height: u32,
    scale_factor: f64,
) -> DeviceProfile {
    DeviceProfile {
        os: PlatformOs::MacOs,
        model_label,
        weight,
        platform: "MacIntel",
        architecture: "arm",
        ua_os: "Macintosh; Intel Mac OS X 10_15_7",
        ua_ch_platform: "macOS",
        os_version,
        webgl_vendor: "Google Inc. (Apple)",
        webgl_renderer,
        hardware_concurrency,
        device_memory: 8,
        screen_width,
        screen_height,
        avail_width: screen_width,
        avail_height,
        scale_factor,
        color_depth: 24,
    }
}

#[allow(clippy::too_many_arguments)]
const fn mac_intel(
    model_label: &'static str,
    weight: u16,
    os_version: &'static str,
    webgl_vendor: &'static str,
    webgl_renderer: &'static str,
    hardware_concurrency: u32,
    screen_width: u32,
    screen_height: u32,
    avail_height: u32,
    scale_factor: f64,
) -> DeviceProfile {
    DeviceProfile {
        os: PlatformOs::MacOs,
        model_label,
        weight,
        platform: "MacIntel",
        architecture: "x86",
        ua_os: "Macintosh; Intel Mac OS X 10_15_7",
        ua_ch_platform: "macOS",
        os_version,
        webgl_vendor,
        webgl_renderer,
        hardware_concurrency,
        device_memory: 8,
        screen_width,
        screen_height,
        avail_width: screen_width,
        avail_height,
        scale_factor,
        color_depth: 24,
    }
}

#[allow(clippy::too_many_arguments)]
const fn win(
    model_label: &'static str,
    weight: u16,
    os_version: &'static str,
    webgl_vendor: &'static str,
    webgl_renderer: &'static str,
    hardware_concurrency: u32,
    device_memory: u32,
    screen_width: u32,
    screen_height: u32,
    taskbar_height: u32,
    scale_factor: f64,
) -> DeviceProfile {
    DeviceProfile {
        os: PlatformOs::Windows,
        model_label,
        weight,
        platform: "Win32",
        architecture: "x86",
        ua_os: "Windows NT 10.0; Win64; x64",
        ua_ch_platform: "Windows",
        os_version,
        webgl_vendor,
        webgl_renderer,
        hardware_concurrency,
        device_memory,
        screen_width,
        screen_height,
        avail_width: screen_width,
        avail_height: screen_height - taskbar_height,
        scale_factor,
        color_depth: 24,
    }
}

#[allow(clippy::too_many_arguments)]
const fn linux(
    model_label: &'static str,
    weight: u16,
    os_version: &'static str,
    webgl_vendor: &'static str,
    webgl_renderer: &'static str,
    hardware_concurrency: u32,
    device_memory: u32,
    screen_width: u32,
    screen_height: u32,
    panel_height: u32,
    scale_factor: f64,
) -> DeviceProfile {
    DeviceProfile {
        os: PlatformOs::Linux,
        model_label,
        weight,
        platform: "Linux x86_64",
        architecture: "x86",
        ua_os: "X11; Linux x86_64",
        ua_ch_platform: "Linux",
        os_version,
        webgl_vendor,
        webgl_renderer,
        hardware_concurrency,
        device_memory,
        screen_width,
        screen_height,
        avail_width: screen_width,
        avail_height: screen_height - panel_height,
        scale_factor,
        color_depth: 24,
    }
}

const V_INTEL: &str = "Google Inc. (Intel)";
const V_AMD: &str = "Google Inc. (AMD)";
const V_NVIDIA: &str = "Google Inc. (NVIDIA)";
const V_NVIDIA_LINUX: &str = "Google Inc. (NVIDIA Corporation)";

const CATALOG: &[DeviceProfile] = &[
    // =========================================================================
    // macOS — Apple Silicon M1 Family (12)
    // =========================================================================
    mac_apple("MacBook Air 13\" M1", 10, "14.6.1", "ANGLE (Apple, ANGLE Metal Renderer: Apple M1, Unspecified Version)", 8, 1440, 900, 825, 2.0),
    mac_apple("MacBook Air 13\" M1 (Scaled)", 6, "14.7.1", "ANGLE (Apple, ANGLE Metal Renderer: Apple M1, Unspecified Version)", 8, 1680, 1050, 975, 2.0),
    mac_apple("MacBook Air 13\" M1 (Sequoia)", 8, "15.2.0", "ANGLE (Apple, ANGLE Metal Renderer: Apple M1, Unspecified Version)", 8, 1440, 900, 875, 2.0),
    mac_apple("MacBook Pro 13\" M1", 6, "14.7.2", "ANGLE (Apple, ANGLE Metal Renderer: Apple M1, Unspecified Version)", 8, 1440, 900, 820, 2.0),
    mac_apple("iMac 24\" M1", 4, "14.6.1", "ANGLE (Apple, ANGLE Metal Renderer: Apple M1, Unspecified Version)", 8, 2240, 1260, 1185, 2.0),
    mac_apple("Mac mini M1 (1080p)", 4, "14.5.0", "ANGLE (Apple, ANGLE Metal Renderer: Apple M1, Unspecified Version)", 8, 1920, 1080, 1015, 1.0),
    mac_apple("Mac mini M1 (QHD)", 4, "15.1.1", "ANGLE (Apple, ANGLE Metal Renderer: Apple M1, Unspecified Version)", 8, 2560, 1440, 1370, 2.0),
    mac_apple("MacBook Pro 14\" M1 Pro (8c)", 5, "14.7.1", "ANGLE (Apple, ANGLE Metal Renderer: Apple M1 Pro, Unspecified Version)", 8, 1512, 982, 908, 2.0),
    mac_apple("MacBook Pro 14\" M1 Pro (10c)", 7, "15.2.0", "ANGLE (Apple, ANGLE Metal Renderer: Apple M1 Pro, Unspecified Version)", 10, 1512, 982, 945, 2.0),
    mac_apple("MacBook Pro 16\" M1 Pro", 6, "14.6.1", "ANGLE (Apple, ANGLE Metal Renderer: Apple M1 Pro, Unspecified Version)", 10, 1728, 1117, 1042, 2.0),
    mac_apple("MacBook Pro 16\" M1 Max", 4, "15.3.1", "ANGLE (Apple, ANGLE Metal Renderer: Apple M1 Max, Unspecified Version)", 10, 1728, 1117, 1080, 2.0),
    mac_apple("Mac Studio M1 Max", 3, "14.7.4", "ANGLE (Apple, ANGLE Metal Renderer: Apple M1 Max, Unspecified Version)", 10, 2560, 1440, 1380, 2.0),

    // =========================================================================
    // macOS — Apple Silicon M2 Family (13)
    // =========================================================================
    mac_apple("MacBook Air 13\" M2", 11, "15.2.0", "ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)", 8, 1470, 956, 882, 2.0),
    mac_apple("MacBook Air 13\" M2 (Sonoma)", 7, "14.7.1", "ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)", 8, 1470, 956, 919, 2.0),
    mac_apple("MacBook Air 15\" M2", 8, "15.3.1", "ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)", 8, 1680, 1050, 976, 2.0),
    mac_apple("MacBook Pro 13\" M2", 5, "14.6.1", "ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)", 8, 1440, 900, 825, 2.0),
    mac_apple("Mac mini M2 (FHD)", 5, "15.1.1", "ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)", 8, 1920, 1080, 1020, 2.0),
    mac_apple("Mac mini M2 (QHD)", 4, "15.3.1", "ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)", 8, 2560, 1440, 1375, 2.0),
    mac_apple("MacBook Pro 14\" M2 Pro (10c)", 7, "15.2.0", "ANGLE (Apple, ANGLE Metal Renderer: Apple M2 Pro, Unspecified Version)", 10, 1512, 982, 908, 2.0),
    mac_apple("MacBook Pro 14\" M2 Pro (12c)", 6, "15.3.1", "ANGLE (Apple, ANGLE Metal Renderer: Apple M2 Pro, Unspecified Version)", 12, 1512, 982, 945, 2.0),
    mac_apple("MacBook Pro 16\" M2 Pro", 6, "14.7.2", "ANGLE (Apple, ANGLE Metal Renderer: Apple M2 Pro, Unspecified Version)", 12, 1728, 1117, 1040, 2.0),
    mac_apple("Mac mini M2 Pro", 4, "15.2.0", "ANGLE (Apple, ANGLE Metal Renderer: Apple M2 Pro, Unspecified Version)", 10, 2560, 1440, 1385, 2.0),
    mac_apple("MacBook Pro 14\" M2 Max", 3, "15.3.1", "ANGLE (Apple, ANGLE Metal Renderer: Apple M2 Max, Unspecified Version)", 12, 1512, 982, 912, 2.0),
    mac_apple("MacBook Pro 16\" M2 Max", 4, "15.4.1", "ANGLE (Apple, ANGLE Metal Renderer: Apple M2 Max, Unspecified Version)", 12, 2056, 1329, 1255, 2.0),
    mac_apple("Mac Studio M2 Max", 4, "15.3.1", "ANGLE (Apple, ANGLE Metal Renderer: Apple M2 Max, Unspecified Version)", 12, 2560, 1440, 1415, 2.0),

    // =========================================================================
    // macOS — Apple Silicon M3 Family (13)
    // =========================================================================
    mac_apple("MacBook Air 13\" M3", 11, "15.3.1", "ANGLE (Apple, ANGLE Metal Renderer: Apple M3, Unspecified Version)", 8, 1470, 956, 882, 2.0),
    mac_apple("MacBook Air 13\" M3 (Scaled)", 6, "15.4.1", "ANGLE (Apple, ANGLE Metal Renderer: Apple M3, Unspecified Version)", 8, 1680, 1050, 976, 2.0),
    mac_apple("MacBook Air 15\" M3", 9, "15.3.1", "ANGLE (Apple, ANGLE Metal Renderer: Apple M3, Unspecified Version)", 8, 1680, 1050, 1013, 2.0),
    mac_apple("MacBook Pro 14\" M3", 7, "15.2.0", "ANGLE (Apple, ANGLE Metal Renderer: Apple M3, Unspecified Version)", 8, 1512, 982, 908, 2.0),
    mac_apple("iMac 24\" M3", 5, "15.1.1", "ANGLE (Apple, ANGLE Metal Renderer: Apple M3, Unspecified Version)", 8, 2240, 1260, 1185, 2.0),
    mac_apple("MacBook Pro 14\" M3 Pro (11c)", 8, "15.3.1", "ANGLE (Apple, ANGLE Metal Renderer: Apple M3 Pro, Unspecified Version)", 11, 1512, 982, 908, 2.0),
    mac_apple("MacBook Pro 14\" M3 Pro (12c)", 7, "15.4.1", "ANGLE (Apple, ANGLE Metal Renderer: Apple M3 Pro, Unspecified Version)", 12, 1512, 982, 945, 2.0),
    mac_apple("MacBook Pro 16\" M3 Pro", 7, "15.3.1", "ANGLE (Apple, ANGLE Metal Renderer: Apple M3 Pro, Unspecified Version)", 12, 1728, 1117, 1042, 2.0),
    mac_apple("MacBook Pro 16\" M3 Pro (More Space)", 4, "15.4.1", "ANGLE (Apple, ANGLE Metal Renderer: Apple M3 Pro, Unspecified Version)", 12, 2056, 1329, 1255, 2.0),
    mac_apple("MacBook Pro 14\" M3 Max (14c)", 4, "15.3.1", "ANGLE (Apple, ANGLE Metal Renderer: Apple M3 Max, Unspecified Version)", 14, 1512, 982, 912, 2.0),
    mac_apple("MacBook Pro 16\" M3 Max (14c)", 4, "15.2.0", "ANGLE (Apple, ANGLE Metal Renderer: Apple M3 Max, Unspecified Version)", 14, 1728, 1117, 1045, 2.0),
    mac_apple("MacBook Pro 16\" M3 Max (16c)", 3, "15.4.1", "ANGLE (Apple, ANGLE Metal Renderer: Apple M3 Max, Unspecified Version)", 16, 1728, 1117, 1080, 2.0),
    mac_apple("MacBook Pro 16\" M3 Max (External 5K)", 2, "15.4.1", "ANGLE (Apple, ANGLE Metal Renderer: Apple M3 Max, Unspecified Version)", 16, 2560, 1440, 1380, 2.0),

    // =========================================================================
    // macOS — Apple Silicon M4 Family (12)
    // =========================================================================
    mac_apple("MacBook Air 13\" M4", 9, "15.4.1", "ANGLE (Apple, ANGLE Metal Renderer: Apple M4, Unspecified Version)", 10, 1470, 956, 882, 2.0),
    mac_apple("MacBook Air 15\" M4", 7, "15.4.1", "ANGLE (Apple, ANGLE Metal Renderer: Apple M4, Unspecified Version)", 10, 1680, 1050, 976, 2.0),
    mac_apple("MacBook Pro 14\" M4", 8, "15.3.1", "ANGLE (Apple, ANGLE Metal Renderer: Apple M4, Unspecified Version)", 10, 1512, 982, 908, 2.0),
    mac_apple("iMac 24\" M4", 5, "15.3.1", "ANGLE (Apple, ANGLE Metal Renderer: Apple M4, Unspecified Version)", 10, 2240, 1260, 1190, 2.0),
    mac_apple("Mac mini M4 (1080p)", 5, "15.2.0", "ANGLE (Apple, ANGLE Metal Renderer: Apple M4, Unspecified Version)", 10, 1920, 1080, 1015, 2.0),
    mac_apple("Mac mini M4 (QHD)", 6, "15.4.1", "ANGLE (Apple, ANGLE Metal Renderer: Apple M4, Unspecified Version)", 10, 2560, 1440, 1375, 2.0),
    mac_apple("MacBook Pro 14\" M4 Pro (12c)", 6, "15.3.1", "ANGLE (Apple, ANGLE Metal Renderer: Apple M4 Pro, Unspecified Version)", 12, 1512, 982, 912, 2.0),
    mac_apple("MacBook Pro 14\" M4 Pro (14c)", 5, "15.4.1", "ANGLE (Apple, ANGLE Metal Renderer: Apple M4 Pro, Unspecified Version)", 14, 1512, 982, 945, 2.0),
    mac_apple("MacBook Pro 16\" M4 Pro", 6, "15.4.1", "ANGLE (Apple, ANGLE Metal Renderer: Apple M4 Pro, Unspecified Version)", 14, 1728, 1117, 1042, 2.0),
    mac_apple("Mac mini M4 Pro", 4, "15.3.2", "ANGLE (Apple, ANGLE Metal Renderer: Apple M4 Pro, Unspecified Version)", 14, 2560, 1440, 1380, 2.0),
    mac_apple("MacBook Pro 14\" M4 Max", 3, "15.4.0", "ANGLE (Apple, ANGLE Metal Renderer: Apple M4 Max, Unspecified Version)", 14, 1512, 982, 912, 2.0),
    mac_apple("MacBook Pro 16\" M4 Max", 3, "15.4.1", "ANGLE (Apple, ANGLE Metal Renderer: Apple M4 Max, Unspecified Version)", 16, 2056, 1329, 1255, 2.0),

    // =========================================================================
    // macOS — Popular Intel MacBook Pro / iMac / Mac mini (10)
    // =========================================================================
    mac_intel("MacBook Pro 13\" Intel (Iris Plus 645)", 3, "13.6.9", V_INTEL, "ANGLE (Intel, Intel(R) Iris(TM) Plus Graphics 645, OpenGL 4.1)", 8, 1440, 900, 825, 2.0),
    mac_intel("MacBook Pro 13\" Intel (Iris Plus)", 3, "14.6.1", V_INTEL, "ANGLE (Intel, Intel(R) Iris(TM) Plus Graphics OpenGL Engine, OpenGL 4.1)", 8, 1440, 900, 875, 2.0),
    mac_intel("MacBook Air 13\" Intel (2020)", 2, "13.6.9", V_INTEL, "ANGLE (Intel, Intel(R) Iris(TM) Plus Graphics OpenGL Engine, OpenGL 4.1)", 8, 1680, 1050, 975, 2.0),
    mac_intel("Mac mini Intel (UHD 630)", 2, "14.5.0", V_INTEL, "ANGLE (Intel, Intel(R) UHD Graphics 630, OpenGL 4.1)", 12, 1920, 1080, 1015, 1.0),
    mac_intel("MacBook Pro 16\" Intel (Radeon Pro 5300M)", 3, "14.6.1", V_AMD, "ANGLE (AMD, AMD Radeon Pro 5300M OpenGL Engine, OpenGL 4.1)", 12, 1792, 1120, 1045, 2.0),
    mac_intel("MacBook Pro 16\" Intel (Radeon Pro 5500M)", 3, "14.7.1", V_AMD, "ANGLE (AMD, AMD Radeon Pro 5500M OpenGL Engine, OpenGL 4.1)", 16, 1792, 1120, 1095, 2.0),
    mac_intel("MacBook Pro 16\" Intel (5500M Metal)", 3, "15.2.0", V_AMD, "ANGLE (AMD, ANGLE Metal Renderer: AMD Radeon Pro 5500M, Unspecified Version)", 16, 1792, 1120, 1045, 2.0),
    mac_intel("MacBook Pro 16\" Intel (Radeon Pro 5600M)", 2, "14.7.2", V_AMD, "ANGLE (AMD, AMD Radeon Pro 5600M OpenGL Engine, OpenGL 4.1)", 16, 2048, 1280, 1205, 2.0),
    mac_intel("iMac 27\" Intel (Radeon Pro 5500 XT)", 2, "14.6.1", V_AMD, "ANGLE (AMD, AMD Radeon Pro 5500 XT OpenGL Engine, OpenGL 4.1)", 12, 2560, 1440, 1365, 2.0),
    mac_intel("iMac 27\" Intel (Radeon Pro 5700 XT)", 2, "14.7.1", V_AMD, "ANGLE (AMD, AMD Radeon Pro 5700 XT OpenGL Engine, OpenGL 4.1)", 16, 2560, 1440, 1415, 2.0),

    // =========================================================================
    // Windows — Intel UHD / Iris Xe / Arc (28)
    // =========================================================================
    win("Lenovo ThinkPad T14 (UHD 620)", 5, "10.0.0", V_INTEL, "ANGLE (Intel, Intel(R) UHD Graphics 620 (0x00003EA0) Direct3D11 vs_5_0 ps_5_0, D3D11)", 8, 8, 1920, 1080, 40, 1.0),
    win("HP ProBook 450 G7 (UHD 620, 4GB)", 4, "10.0.0", V_INTEL, "ANGLE (Intel, Intel(R) UHD Graphics 620 (0x00003EA0) Direct3D11 vs_5_0 ps_5_0, D3D11)", 4, 4, 1366, 768, 40, 1.0),
    win("Dell OptiPlex 7080 (UHD 630)", 7, "10.0.0", V_INTEL, "ANGLE (Intel, Intel(R) UHD Graphics 630 (0x00003E92) Direct3D11 vs_5_0 ps_5_0, D3D11)", 8, 8, 1920, 1080, 40, 1.0),
    win("HP EliteDesk 800 G6 (UHD 630)", 6, "15.0.0", V_INTEL, "ANGLE (Intel, Intel(R) UHD Graphics 630 (0x00003E92) Direct3D11 vs_5_0 ps_5_0, D3D11)", 12, 8, 1920, 1080, 48, 1.0),
    win("Lenovo ThinkCentre M70q (UHD 630)", 4, "10.0.0", V_INTEL, "ANGLE (Intel, Intel(R) UHD Graphics 630 (0x00009BC5) Direct3D11 vs_5_0 ps_5_0, D3D11)", 6, 8, 1600, 900, 40, 1.0),
    win("Acer Aspire 5 (UHD Graphics)", 6, "15.0.0", V_INTEL, "ANGLE (Intel, Intel(R) UHD Graphics (0x00009A78) Direct3D11 vs_5_0 ps_5_0, D3D11)", 4, 4, 1366, 768, 48, 1.0),
    win("ASUS VivoBook 15 (UHD Graphics)", 7, "15.0.0", V_INTEL, "ANGLE (Intel, Intel(R) UHD Graphics (0x000046A8) Direct3D11 vs_5_0 ps_5_0, D3D11)", 8, 8, 1536, 864, 48, 1.25),
    win("Dell OptiPlex 7000 (UHD 730)", 6, "15.0.0", V_INTEL, "ANGLE (Intel, Intel(R) UHD Graphics 730 (0x00004692) Direct3D11 vs_5_0 ps_5_0, D3D11)", 8, 8, 1920, 1080, 48, 1.0),
    win("HP ProDesk 400 G9 (UHD 730)", 5, "15.0.0", V_INTEL, "ANGLE (Intel, Intel(R) UHD Graphics 730 (0x00004692) Direct3D11 vs_5_0 ps_5_0, D3D11)", 12, 8, 2560, 1440, 48, 1.0),
    win("Lenovo IdeaCentre 5 (UHD 750)", 4, "15.0.0", V_INTEL, "ANGLE (Intel, Intel(R) UHD Graphics 750 (0x00004C8A) Direct3D11 vs_5_0 ps_5_0, D3D11)", 12, 8, 1920, 1080, 48, 1.0),
    win("Dell Precision 3660 (UHD 770)", 6, "15.0.0", V_INTEL, "ANGLE (Intel, Intel(R) UHD Graphics 770 (0x00004680) Direct3D11 vs_5_0 ps_5_0, D3D11)", 16, 8, 2560, 1440, 48, 1.0),
    win("Intel Core i7-13700 Desktop (UHD 770)", 5, "19.0.0", V_INTEL, "ANGLE (Intel, Intel(R) UHD Graphics 770 (0x0000A780) Direct3D11 vs_5_0 ps_5_0, D3D11)", 24, 8, 1920, 1080, 48, 1.0),
    win("Dell XPS 13 9315 (Iris Xe)", 10, "15.0.0", V_INTEL, "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics (0x000046A6) Direct3D11 vs_5_0 ps_5_0, D3D11)", 12, 8, 1536, 864, 48, 1.25),
    win("Lenovo ThinkPad X1 Carbon Gen 10 (Iris Xe)", 9, "15.0.0", V_INTEL, "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics (0x000046A6) Direct3D11 vs_5_0 ps_5_0, D3D11)", 12, 8, 1536, 864, 48, 1.25),
    win("HP EliteBook 840 G9 (Iris Xe)", 8, "15.0.0", V_INTEL, "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics (0x000046A6) Direct3D11 vs_5_0 ps_5_0, D3D11)", 12, 8, 1536, 864, 48, 1.25),
    win("Dell Latitude 5430 (Iris Xe, Win10)", 7, "10.0.0", V_INTEL, "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics (0x000046A6) Direct3D11 vs_5_0 ps_5_0, D3D11)", 12, 8, 1536, 864, 40, 1.25),
    win("Lenovo IdeaPad 5 (Iris Xe 11th Gen)", 9, "15.0.0", V_INTEL, "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics (0x00009A49) Direct3D11 vs_5_0 ps_5_0, D3D11)", 8, 8, 1536, 864, 48, 1.25),
    win("Acer Swift 3 (Iris Xe 11th Gen)", 7, "10.0.0", V_INTEL, "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics (0x00009A49) Direct3D11 vs_5_0 ps_5_0, D3D11)", 8, 8, 1536, 864, 40, 1.25),
    win("HP Pavilion 15 (Iris Xe, 4GB)", 4, "10.0.0", V_INTEL, "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics (0x00009A49) Direct3D11 vs_5_0 ps_5_0, D3D11)", 8, 4, 1366, 768, 40, 1.0),
    win("ASUS Zenbook 14 (Iris Xe 13th Gen)", 9, "19.0.0", V_INTEL, "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics (0x0000A7A0) Direct3D11 vs_5_0 ps_5_0, D3D11)", 16, 8, 1536, 864, 48, 1.25),
    win("Surface Laptop 5 (Iris Xe)", 6, "15.0.0", V_INTEL, "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics (0x000046A6) Direct3D11 vs_5_0 ps_5_0, D3D11)", 12, 8, 1280, 720, 48, 1.5),
    win("HP Spectre x360 14 (Iris Xe 13th Gen)", 6, "19.0.0", V_INTEL, "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics (0x0000A7A0) Direct3D11 vs_5_0 ps_5_0, D3D11)", 12, 8, 2560, 1440, 48, 1.5),
    win("Lenovo Yoga 7i (Iris Xe 13th Gen)", 7, "15.0.0", V_INTEL, "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics (0x0000A7A0) Direct3D11 vs_5_0 ps_5_0, D3D11)", 12, 8, 1536, 864, 48, 1.25),
    win("Dell Inspiron 15 3530 (Iris Xe)", 8, "19.0.0", V_INTEL, "ANGLE (Intel, Intel(R) Iris(R) Xe Graphics (0x0000A7A0) Direct3D11 vs_5_0 ps_5_0, D3D11)", 12, 8, 1536, 864, 48, 1.25),
    win("ASUS Zenbook 14 OLED (Intel Arc)", 7, "19.0.0", V_INTEL, "ANGLE (Intel, Intel(R) Arc(TM) Graphics (0x00007D55) Direct3D11 vs_5_0 ps_5_0, D3D11)", 16, 8, 1920, 1200, 48, 1.5),
    win("ThinkPad X1 Carbon Gen 12 (Intel Arc)", 6, "19.0.0", V_INTEL, "ANGLE (Intel, Intel(R) Arc(TM) Graphics (0x00007D55) Direct3D11 vs_5_0 ps_5_0, D3D11)", 16, 8, 1536, 864, 48, 1.25),
    win("Custom PC (Intel Arc A750)", 3, "15.0.0", V_INTEL, "ANGLE (Intel, Intel(R) Arc(TM) A750 Graphics (0x000056A1) Direct3D11 vs_5_0 ps_5_0, D3D11)", 12, 8, 2560, 1440, 48, 1.0),
    win("Custom PC (Intel Arc A770)", 2, "19.0.0", V_INTEL, "ANGLE (Intel, Intel(R) Arc(TM) A770 Graphics (0x000056A0) Direct3D11 vs_5_0 ps_5_0, D3D11)", 16, 8, 2048, 1152, 48, 1.25),

    // =========================================================================
    // Windows — AMD Radeon iGPU & Discrete RX 6000/7000 (24)
    // =========================================================================
    win("Lenovo IdeaPad 3 (Radeon Vega 8)", 7, "10.0.0", V_AMD, "ANGLE (AMD, AMD Radeon(TM) Graphics (0x00001638) Direct3D11 vs_5_0 ps_5_0, D3D11)", 12, 8, 1536, 864, 40, 1.25),
    win("HP 15s (Ryzen 5, Radeon Vega 8, 4GB)", 4, "10.0.0", V_AMD, "ANGLE (AMD, AMD Radeon(TM) Vega 8 Graphics (0x000015D8) Direct3D11 vs_5_0 ps_5_0, D3D11)", 8, 4, 1366, 768, 40, 1.0),
    win("Acer Aspire 5 AMD (Radeon Graphics)", 6, "15.0.0", V_AMD, "ANGLE (AMD, AMD Radeon(TM) Graphics (0x0000164C) Direct3D11 vs_5_0 ps_5_0, D3D11)", 12, 8, 1536, 864, 48, 1.25),
    win("ThinkPad T14 Gen 3 AMD (Radeon 680M)", 7, "15.0.0", V_AMD, "ANGLE (AMD, AMD Radeon(TM) 680M (0x00001681) Direct3D11 vs_5_0 ps_5_0, D3D11)", 16, 8, 1536, 864, 48, 1.25),
    win("ASUS Zenbook S 13 (Radeon 680M)", 5, "15.0.0", V_AMD, "ANGLE (AMD, AMD Radeon(TM) 680M (0x00001681) Direct3D11 vs_5_0 ps_5_0, D3D11)", 16, 8, 1920, 1200, 48, 1.5),
    win("Lenovo Yoga Pro 7 AMD (Radeon 780M)", 8, "19.0.0", V_AMD, "ANGLE (AMD, AMD Radeon 780M Graphics (0x000015BF) Direct3D11 vs_5_0 ps_5_0, D3D11)", 16, 8, 1920, 1200, 48, 1.5),
    win("Framework Laptop 13 AMD (Radeon 780M)", 5, "19.0.0", V_AMD, "ANGLE (AMD, AMD Radeon 780M Graphics (0x000015BF) Direct3D11 vs_5_0 ps_5_0, D3D11)", 16, 8, 1280, 720, 48, 1.5),
    win("HP EliteBook 845 G10 (Radeon 780M)", 6, "15.0.0", V_AMD, "ANGLE (AMD, AMD Radeon 780M Graphics (0x000015BF) Direct3D11 vs_5_0 ps_5_0, D3D11)", 16, 8, 1536, 864, 48, 1.25),
    win("Mini PC Ryzen 7 7840HS (Radeon 780M)", 5, "19.0.0", V_AMD, "ANGLE (AMD, AMD Radeon 780M Graphics (0x000015BF) Direct3D11 vs_5_0 ps_5_0, D3D11)", 16, 8, 2560, 1440, 48, 1.0),
    win("Gaming PC (Radeon RX 6600, FHD)", 8, "15.0.0", V_AMD, "ANGLE (AMD, AMD Radeon RX 6600 (0x000073FF) Direct3D11 vs_5_0 ps_5_0, D3D11)", 12, 8, 1920, 1080, 48, 1.0),
    win("Gaming PC (Radeon RX 6600, Win10)", 5, "10.0.0", V_AMD, "ANGLE (AMD, AMD Radeon RX 6600 (0x000073FF) Direct3D11 vs_5_0 ps_5_0, D3D11)", 12, 8, 1920, 1080, 40, 1.0),
    win("Gaming PC (Radeon RX 6600 XT)", 6, "15.0.0", V_AMD, "ANGLE (AMD, AMD Radeon RX 6600 XT (0x000073FF) Direct3D11 vs_5_0 ps_5_0, D3D11)", 12, 8, 1920, 1080, 48, 1.0),
    win("Gaming PC (Radeon RX 6700 XT, FHD)", 6, "15.0.0", V_AMD, "ANGLE (AMD, AMD Radeon RX 6700 XT (0x000073DF) Direct3D11 vs_5_0 ps_5_0, D3D11)", 12, 8, 1920, 1080, 48, 1.0),
    win("Gaming PC (Radeon RX 6700 XT, QHD)", 7, "19.0.0", V_AMD, "ANGLE (AMD, AMD Radeon RX 6700 XT (0x000073DF) Direct3D11 vs_5_0 ps_5_0, D3D11)", 16, 8, 2560, 1440, 48, 1.0),
    win("Gaming PC (Radeon RX 6800 XT)", 4, "15.0.0", V_AMD, "ANGLE (AMD, AMD Radeon RX 6800 XT (0x000073BF) Direct3D11 vs_5_0 ps_5_0, D3D11)", 16, 8, 2560, 1440, 48, 1.0),
    win("Gaming PC (Radeon RX 6800 XT, 4K)", 2, "19.0.0", V_AMD, "ANGLE (AMD, AMD Radeon RX 6800 XT (0x000073BF) Direct3D11 vs_5_0 ps_5_0, D3D11)", 16, 8, 2560, 1440, 48, 1.5),
    win("Gaming PC (Radeon RX 7600)", 6, "19.0.0", V_AMD, "ANGLE (AMD, AMD Radeon RX 7600 (0x00007480) Direct3D11 vs_5_0 ps_5_0, D3D11)", 12, 8, 1920, 1080, 48, 1.0),
    win("Gaming PC (Radeon RX 7700 XT)", 5, "19.0.0", V_AMD, "ANGLE (AMD, AMD Radeon RX 7700 XT (0x0000747E) Direct3D11 vs_5_0 ps_5_0, D3D11)", 12, 8, 2560, 1440, 48, 1.0),
    win("Gaming PC (Radeon RX 7800 XT, QHD)", 6, "19.0.0", V_AMD, "ANGLE (AMD, AMD Radeon RX 7800 XT (0x0000747E) Direct3D11 vs_5_0 ps_5_0, D3D11)", 16, 8, 2560, 1440, 48, 1.0),
    win("Gaming PC (Radeon RX 7800 XT, 125%)", 4, "15.0.0", V_AMD, "ANGLE (AMD, AMD Radeon RX 7800 XT (0x0000747E) Direct3D11 vs_5_0 ps_5_0, D3D11)", 16, 8, 2048, 1152, 48, 1.25),
    win("Workstation (Radeon RX 7900 XT)", 3, "19.0.0", V_AMD, "ANGLE (AMD, AMD Radeon RX 7900 XT (0x0000744C) Direct3D11 vs_5_0 ps_5_0, D3D11)", 16, 8, 2560, 1440, 48, 1.0),
    win("Workstation (Radeon RX 7900 XTX, QHD)", 3, "19.0.0", V_AMD, "ANGLE (AMD, AMD Radeon RX 7900 XTX (0x0000744C) Direct3D11 vs_5_0 ps_5_0, D3D11)", 24, 8, 2560, 1440, 48, 1.0),
    win("Workstation (Radeon RX 7900 XTX, 4K)", 2, "19.0.0", V_AMD, "ANGLE (AMD, AMD Radeon RX 7900 XTX (0x0000744C) Direct3D11 vs_5_0 ps_5_0, D3D11)", 24, 8, 2560, 1440, 48, 1.5),
    win("Office Desktop (Radeon RX 580, Win10)", 4, "10.0.0", V_AMD, "ANGLE (AMD, Radeon RX 580 Series (0x000067DF) Direct3D11 vs_5_0 ps_5_0, D3D11)", 12, 8, 1920, 1080, 40, 1.0),

    // =========================================================================
    // Windows — NVIDIA GTX 16xx & RTX 20xx/30xx/40xx (36)
    // =========================================================================
    win("Acer Nitro 5 (GTX 1650)", 7, "10.0.0", V_NVIDIA, "ANGLE (NVIDIA, NVIDIA GeForce GTX 1650 (0x00001F91) Direct3D11 vs_5_0 ps_5_0, D3D11)", 8, 8, 1536, 864, 40, 1.25),
    win("HP Pavilion Gaming (GTX 1650, Win11)", 6, "15.0.0", V_NVIDIA, "ANGLE (NVIDIA, NVIDIA GeForce GTX 1650 (0x00001F82) Direct3D11 vs_5_0 ps_5_0, D3D11)", 12, 8, 1920, 1080, 48, 1.0),
    win("Lenovo IdeaPad Gaming 3 (GTX 1650 Ti)", 5, "10.0.0", V_NVIDIA, "ANGLE (NVIDIA, NVIDIA GeForce GTX 1650 Ti (0x00001F95) Direct3D11 vs_5_0 ps_5_0, D3D11)", 12, 8, 1536, 864, 40, 1.25),
    win("Gaming PC (GTX 1660 SUPER, Win10)", 7, "10.0.0", V_NVIDIA, "ANGLE (NVIDIA, NVIDIA GeForce GTX 1660 SUPER (0x000021C4) Direct3D11 vs_5_0 ps_5_0, D3D11)", 12, 8, 1920, 1080, 40, 1.0),
    win("Gaming PC (GTX 1660 SUPER, Win11)", 6, "15.0.0", V_NVIDIA, "ANGLE (NVIDIA, NVIDIA GeForce GTX 1660 SUPER (0x000021C4) Direct3D11 vs_5_0 ps_5_0, D3D11)", 12, 8, 1920, 1080, 48, 1.0),
    win("ASUS TUF Gaming (GTX 1660 Ti)", 5, "10.0.0", V_NVIDIA, "ANGLE (NVIDIA, NVIDIA GeForce GTX 1660 Ti (0x00002191) Direct3D11 vs_5_0 ps_5_0, D3D11)", 12, 8, 1536, 864, 40, 1.25),
    win("Gaming PC (RTX 2060, Win10)", 6, "10.0.0", V_NVIDIA, "ANGLE (NVIDIA, NVIDIA GeForce RTX 2060 (0x00001F08) Direct3D11 vs_5_0 ps_5_0, D3D11)", 12, 8, 1920, 1080, 40, 1.0),
    win("Gaming PC (RTX 2060, Win11)", 6, "15.0.0", V_NVIDIA, "ANGLE (NVIDIA, NVIDIA GeForce RTX 2060 (0x00001F08) Direct3D11 vs_5_0 ps_5_0, D3D11)", 12, 8, 2560, 1440, 48, 1.0),
    win("Gaming PC (RTX 2070 SUPER)", 4, "15.0.0", V_NVIDIA, "ANGLE (NVIDIA, NVIDIA GeForce RTX 2070 SUPER (0x00001E84) Direct3D11 vs_5_0 ps_5_0, D3D11)", 16, 8, 2560, 1440, 48, 1.0),
    win("HP Victus 15 (RTX 3050 Laptop)", 8, "15.0.0", V_NVIDIA, "ANGLE (NVIDIA, NVIDIA GeForce RTX 3050 Laptop GPU (0x000025A2) Direct3D11 vs_5_0 ps_5_0, D3D11)", 12, 8, 1536, 864, 48, 1.25),
    win("Dell XPS 15 9520 (RTX 3050 Ti Laptop)", 5, "15.0.0", V_NVIDIA, "ANGLE (NVIDIA, NVIDIA GeForce RTX 3050 Ti Laptop GPU (0x000025A0) Direct3D11 vs_5_0 ps_5_0, D3D11)", 20, 8, 1920, 1200, 48, 1.5),
    win("Gaming PC (RTX 3060, FHD)", 12, "15.0.0", V_NVIDIA, "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 (0x00002504) Direct3D11 vs_5_0 ps_5_0, D3D11)", 12, 8, 1920, 1080, 48, 1.0),
    win("Gaming PC (RTX 3060, QHD)", 8, "19.0.0", V_NVIDIA, "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 (0x00002504) Direct3D11 vs_5_0 ps_5_0, D3D11)", 16, 8, 2560, 1440, 48, 1.0),
    win("Gaming PC (RTX 3060, Win10)", 7, "10.0.0", V_NVIDIA, "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 (0x00002504) Direct3D11 vs_5_0 ps_5_0, D3D11)", 12, 8, 1920, 1080, 40, 1.0),
    win("Lenovo Legion 5 (RTX 3060 Laptop)", 9, "15.0.0", V_NVIDIA, "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Laptop GPU (0x00002520) Direct3D11 vs_5_0 ps_5_0, D3D11)", 16, 8, 1536, 864, 48, 1.25),
    win("Gaming PC (RTX 3060 Ti, FHD)", 8, "15.0.0", V_NVIDIA, "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Ti (0x00002489) Direct3D11 vs_5_0 ps_5_0, D3D11)", 12, 8, 1920, 1080, 48, 1.0),
    win("Gaming PC (RTX 3060 Ti, QHD)", 7, "19.0.0", V_NVIDIA, "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Ti (0x00002489) Direct3D11 vs_5_0 ps_5_0, D3D11)", 16, 8, 2560, 1440, 48, 1.0),
    win("Gaming PC (RTX 3070, QHD)", 8, "15.0.0", V_NVIDIA, "ANGLE (NVIDIA, NVIDIA GeForce RTX 3070 (0x00002484) Direct3D11 vs_5_0 ps_5_0, D3D11)", 16, 8, 2560, 1440, 48, 1.0),
    win("ASUS ROG Zephyrus G15 (RTX 3070 Laptop)", 5, "15.0.0", V_NVIDIA, "ANGLE (NVIDIA, NVIDIA GeForce RTX 3070 Laptop GPU (0x0000249D) Direct3D11 vs_5_0 ps_5_0, D3D11)", 16, 8, 2560, 1440, 48, 1.5),
    win("Gaming PC (RTX 3080, QHD)", 5, "15.0.0", V_NVIDIA, "ANGLE (NVIDIA, NVIDIA GeForce RTX 3080 (0x00002206) Direct3D11 vs_5_0 ps_5_0, D3D11)", 16, 8, 2560, 1440, 48, 1.0),
    win("Gaming PC (RTX 3080, 4K)", 3, "19.0.0", V_NVIDIA, "ANGLE (NVIDIA, NVIDIA GeForce RTX 3080 (0x00002206) Direct3D11 vs_5_0 ps_5_0, D3D11)", 20, 8, 2560, 1440, 48, 1.5),
    win("Acer Nitro V 15 (RTX 4050 Laptop)", 7, "19.0.0", V_NVIDIA, "ANGLE (NVIDIA, NVIDIA GeForce RTX 4050 Laptop GPU (0x000028A1) Direct3D11 vs_5_0 ps_5_0, D3D11)", 12, 8, 1536, 864, 48, 1.25),
    win("Gaming PC (RTX 4060, FHD)", 12, "19.0.0", V_NVIDIA, "ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 (0x00002882) Direct3D11 vs_5_0 ps_5_0, D3D11)", 12, 8, 1920, 1080, 48, 1.0),
    win("Gaming PC (RTX 4060, QHD)", 9, "19.0.0", V_NVIDIA, "ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 (0x00002882) Direct3D11 vs_5_0 ps_5_0, D3D11)", 16, 8, 2560, 1440, 48, 1.0),
    win("Lenovo LOQ 15 (RTX 4060 Laptop)", 10, "19.0.0", V_NVIDIA, "ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 Laptop GPU (0x000028E0) Direct3D11 vs_5_0 ps_5_0, D3D11)", 16, 8, 1536, 864, 48, 1.25),
    win("ASUS ROG Zephyrus G14 (RTX 4060 Laptop)", 7, "19.0.0", V_NVIDIA, "ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 Laptop GPU (0x000028E0) Direct3D11 vs_5_0 ps_5_0, D3D11)", 16, 8, 2560, 1440, 48, 1.5),
    win("Gaming PC (RTX 4060 Ti, FHD)", 7, "19.0.0", V_NVIDIA, "ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 Ti (0x00002803) Direct3D11 vs_5_0 ps_5_0, D3D11)", 16, 8, 1920, 1080, 48, 1.0),
    win("Gaming PC (RTX 4070, QHD)", 9, "19.0.0", V_NVIDIA, "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 (0x00002786) Direct3D11 vs_5_0 ps_5_0, D3D11)", 16, 8, 2560, 1440, 48, 1.0),
    win("Lenovo Legion Pro 5 (RTX 4070 Laptop)", 6, "19.0.0", V_NVIDIA, "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 Laptop GPU (0x00002820) Direct3D11 vs_5_0 ps_5_0, D3D11)", 24, 8, 2560, 1440, 48, 1.5),
    win("Gaming PC (RTX 4070 SUPER, QHD)", 8, "19.0.0", V_NVIDIA, "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 SUPER (0x00002783) Direct3D11 vs_5_0 ps_5_0, D3D11)", 16, 8, 2560, 1440, 48, 1.0),
    win("Gaming PC (RTX 4070 Ti, QHD)", 5, "19.0.0", V_NVIDIA, "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 Ti (0x00002782) Direct3D11 vs_5_0 ps_5_0, D3D11)", 20, 8, 2560, 1440, 48, 1.0),
    win("Gaming PC (RTX 4070 Ti SUPER, 4K)", 4, "19.0.0", V_NVIDIA, "ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 Ti SUPER (0x00002705) Direct3D11 vs_5_0 ps_5_0, D3D11)", 16, 8, 2560, 1440, 48, 1.5),
    win("Workstation (RTX 4080, QHD)", 4, "19.0.0", V_NVIDIA, "ANGLE (NVIDIA, NVIDIA GeForce RTX 4080 (0x00002704) Direct3D11 vs_5_0 ps_5_0, D3D11)", 24, 8, 2560, 1440, 48, 1.0),
    win("Workstation (RTX 4080 SUPER, 4K)", 3, "19.0.0", V_NVIDIA, "ANGLE (NVIDIA, NVIDIA GeForce RTX 4080 SUPER (0x00002702) Direct3D11 vs_5_0 ps_5_0, D3D11)", 24, 8, 1920, 1080, 48, 2.0),
    win("Creator PC (RTX 4090, QHD)", 2, "19.0.0", V_NVIDIA, "ANGLE (NVIDIA, NVIDIA GeForce RTX 4090 (0x00002684) Direct3D11 vs_5_0 ps_5_0, D3D11)", 24, 8, 2560, 1440, 48, 1.0),
    win("Creator PC (RTX 4090, 4K)", 2, "19.0.0", V_NVIDIA, "ANGLE (NVIDIA, NVIDIA GeForce RTX 4090 (0x00002684) Direct3D11 vs_5_0 ps_5_0, D3D11)", 24, 8, 2560, 1440, 48, 1.5),

    // =========================================================================
    // Linux — Desktop & Laptop (12)
    // =========================================================================
    linux("ThinkPad X1 Carbon (Linux, Intel UHD 630)", 8, "6.6.0", V_INTEL, "ANGLE (Intel, Mesa Intel(R) UHD Graphics 630 (CFL GT2), OpenGL 4.6)", 8, 8, 1920, 1080, 27, 1.0),
    linux("Dell XPS 13 Dev (Linux, Intel Xe)", 10, "6.8.0", V_INTEL, "ANGLE (Intel, Mesa Intel(R) Xe Graphics (TGL GT2), OpenGL 4.6)", 8, 8, 1920, 1080, 27, 1.0),
    linux("ThinkPad T14s (Linux, Intel Iris Xe ADL)", 9, "6.8.0", V_INTEL, "ANGLE (Intel, Mesa Intel(R) Graphics (ADL GT2), OpenGL 4.6)", 12, 8, 1920, 1200, 27, 1.0),
    linux("Office Laptop (Linux, Intel UHD, 4GB)", 4, "6.1.0", V_INTEL, "ANGLE (Intel, Mesa Intel(R) UHD Graphics 620 (WHL GT2), OpenGL 4.6)", 4, 4, 1366, 768, 27, 1.0),
    linux("Framework 13 AMD (Linux, Radeon 780M)", 8, "6.8.0", V_AMD, "ANGLE (AMD, AMD Radeon 780M (radeonsi, gfx1103_r1, LLVM 17.0.6, DRM 3.57), OpenGL 4.6)", 16, 8, 1920, 1200, 27, 1.0),
    linux("Desktop (Linux, Radeon RX 6600)", 7, "6.6.0", V_AMD, "ANGLE (AMD, AMD Radeon RX 6600 (radeonsi, navi23, LLVM 16.0.6, DRM 3.54), OpenGL 4.6)", 12, 8, 1920, 1080, 27, 1.0),
    linux("Desktop (Linux, Radeon RX 6700 XT)", 7, "6.8.0", V_AMD, "ANGLE (AMD, AMD Radeon RX 6700 XT (radeonsi, navi22, LLVM 17.0.6, DRM 3.57), OpenGL 4.6)", 16, 8, 2560, 1440, 27, 1.0),
    linux("Workstation (Linux, Radeon RX 7800 XT)", 5, "6.8.0", V_AMD, "ANGLE (AMD, AMD Radeon RX 7800 XT (radeonsi, navi32, LLVM 18.1.3, DRM 3.57), OpenGL 4.6)", 16, 8, 2560, 1440, 27, 1.0),
    linux("Desktop (Linux, RTX 3060)", 8, "6.6.0", V_NVIDIA_LINUX, "ANGLE (NVIDIA Corporation, NVIDIA GeForce RTX 3060/PCIe/SSE2, OpenGL 4.6.0)", 12, 8, 1920, 1080, 27, 1.0),
    linux("Desktop (Linux, RTX 3070)", 6, "6.5.0", V_NVIDIA_LINUX, "ANGLE (NVIDIA Corporation, NVIDIA GeForce RTX 3070/PCIe/SSE2, OpenGL 4.6.0)", 16, 8, 2560, 1440, 27, 1.0),
    linux("Desktop (Linux, RTX 4060)", 7, "6.8.0", V_NVIDIA_LINUX, "ANGLE (NVIDIA Corporation, NVIDIA GeForce RTX 4060/PCIe/SSE2, OpenGL 4.6.0)", 12, 8, 1920, 1080, 27, 1.0),
    linux("Workstation (Linux, RTX 4070)", 5, "6.8.0", V_NVIDIA_LINUX, "ANGLE (NVIDIA Corporation, NVIDIA GeForce RTX 4070/PCIe/SSE2, OpenGL 4.6.0)", 16, 8, 2560, 1440, 27, 1.0),
];

/// Returns the complete static device catalog.
pub fn all_devices() -> &'static [DeviceProfile] {
    CATALOG
}

/// Returns profile counts broken down by operating system.
pub fn catalog_stats() -> CatalogStats {
    let mut macos = 0;
    let mut windows = 0;
    let mut linux = 0;
    for d in CATALOG {
        match d.os {
            PlatformOs::MacOs => macos += 1,
            PlatformOs::Windows => windows += 1,
            PlatformOs::Linux => linux += 1,
        }
    }
    CatalogStats {
        total: CATALOG.len(),
        macos,
        windows,
        linux,
    }
}

/// SplitMix64 finalizer for uniform, deterministic 64-bit mixing of sequential seeds.
fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Deterministically selects a device profile for the given OS using popularity weights.
pub fn select_device(os: PlatformOs, seed: u64) -> &'static DeviceProfile {
    let total_weight: u64 = CATALOG
        .iter()
        .filter(|d| d.os == os)
        .map(|d| u64::from(d.weight))
        .sum();
    debug_assert!(total_weight > 0, "device catalog must contain entries for {os}");

    let os_salt: u64 = match os {
        PlatformOs::MacOs => 0x6a09_e667_f3bc_c908,
        PlatformOs::Windows => 0xbb67_ae85_84ca_a73b,
        PlatformOs::Linux => 0x3c6e_f372_fe94_f82b,
    };
    let roll = splitmix64(seed ^ os_salt) % total_weight;

    let mut acc = 0u64;
    let mut last_match = None;
    for d in CATALOG.iter().filter(|d| d.os == os) {
        acc += u64::from(d.weight);
        if roll < acc {
            return d;
        }
        last_match = Some(d);
    }
    last_match.expect("device catalog is non-empty for every PlatformOs")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn catalog_has_minimum_counts_per_os() {
        let stats = catalog_stats();
        assert_eq!(stats.total, all_devices().len());
        assert!(
            stats.total >= 120,
            "expected at least 120 total device profiles, got {}",
            stats.total
        );
        assert!(
            stats.macos >= 50,
            "expected at least 50 macOS profiles, got {}",
            stats.macos
        );
        assert!(
            stats.windows >= 70,
            "expected at least 70 Windows profiles, got {}",
            stats.windows
        );
        assert!(
            stats.linux >= 8,
            "expected at least 8 Linux profiles, got {}",
            stats.linux
        );
    }

    #[test]
    fn catalog_has_zero_duplicate_configurations() {
        let mut seen = HashSet::new();
        for d in all_devices() {
            let key = (
                d.os,
                d.model_label,
                d.webgl_renderer,
                d.screen_width,
                d.screen_height,
                d.hardware_concurrency,
            );
            assert!(
                seen.insert(key),
                "duplicate device configuration found: {:?}",
                key
            );
        }
    }

    #[test]
    fn catalog_enforces_os_platform_gpu_and_hardware_invariants() {
        for d in all_devices() {
            assert!(d.weight > 0, "device '{}' must have positive weight", d.model_label);
            assert!(!d.model_label.trim().is_empty());
            assert!(!d.os_version.trim().is_empty());
            assert_eq!(d.color_depth, 24, "device '{}' color_depth must be 24", d.model_label);

            // W3C Chrome Device Memory spec: only {2, 4, 8}
            assert!(
                matches!(d.device_memory, 2 | 4 | 8),
                "device '{}' has non-spec device_memory {}",
                d.model_label,
                d.device_memory
            );

            // Realistic hardware_concurrency: 4..=24, even or 11 (Apple M3 Pro 11-core)
            assert!(
                (4..=24).contains(&d.hardware_concurrency)
                    && (d.hardware_concurrency % 2 == 0 || d.hardware_concurrency == 11),
                "device '{}' has unrealistic hardware_concurrency {}",
                d.model_label,
                d.hardware_concurrency
            );

            // Screen / avail / scale invariants
            assert!(
                d.screen_width >= 1280 && d.screen_height >= 720,
                "device '{}' screen too small: {}x{}",
                d.model_label,
                d.screen_width,
                d.screen_height
            );
            assert_eq!(d.avail_width, d.screen_width, "device '{}' avail_width mismatch", d.model_label);
            assert!(
                d.avail_height < d.screen_height && d.avail_height + 140 >= d.screen_height,
                "device '{}' invalid avail_height {} for screen_height {}",
                d.model_label,
                d.avail_height,
                d.screen_height
            );
            assert!(
                matches!(
                    (d.scale_factor * 100.0).round() as u32,
                    100 | 125 | 150 | 200
                ),
                "device '{}' invalid scale_factor {}",
                d.model_label,
                d.scale_factor
            );

            // Physical display resolution invariants: CSS * scale_factor must match real monitors
            let phys_w = (f64::from(d.screen_width) * d.scale_factor).round() as u32;
            let phys_h = (f64::from(d.screen_height) * d.scale_factor).round() as u32;
            match d.os {
                PlatformOs::MacOs => {
                    assert!(
                        phys_w <= 5120 && phys_h <= 2880,
                        "macOS '{}' physical resolution {}x{} exceeds 5K (CSS {}x{} @ {})",
                        d.model_label,
                        phys_w,
                        phys_h,
                        d.screen_width,
                        d.screen_height,
                        d.scale_factor
                    );
                    assert!(
                        matches!(
                            (phys_w, phys_h),
                            (1920, 1080)
                                | (2880, 1800)
                                | (2940, 1912)
                                | (3024, 1964)
                                | (3360, 2100)
                                | (3456, 2234)
                                | (3584, 2240)
                                | (3840, 2160)
                                | (4096, 2560)
                                | (4112, 2658)
                                | (4480, 2520)
                                | (5120, 2880)
                        ),
                        "macOS '{}' non-standard physical resolution {}x{} (CSS {}x{} @ {})",
                        d.model_label,
                        phys_w,
                        phys_h,
                        d.screen_width,
                        d.screen_height,
                        d.scale_factor
                    );
                }
                PlatformOs::Windows => {
                    assert!(
                        phys_w <= 3840 && phys_h <= 2160,
                        "Windows '{}' physical resolution {}x{} exceeds 4K (CSS {}x{} @ {})",
                        d.model_label,
                        phys_w,
                        phys_h,
                        d.screen_width,
                        d.screen_height,
                        d.scale_factor
                    );
                    assert!(
                        matches!(
                            (phys_w, phys_h),
                            (1366, 768)
                                | (1600, 900)
                                | (1920, 1080)
                                | (1920, 1200)
                                | (2560, 1440)
                                | (2560, 1600)
                                | (2880, 1800)
                                | (3840, 2160)
                        ),
                        "Windows '{}' non-standard physical resolution {}x{} (CSS {}x{} @ {})",
                        d.model_label,
                        phys_w,
                        phys_h,
                        d.screen_width,
                        d.screen_height,
                        d.scale_factor
                    );
                }
                PlatformOs::Linux => {
                    assert!(
                        phys_w <= 3840 && phys_h <= 2160,
                        "Linux '{}' physical resolution {}x{} exceeds 4K (CSS {}x{} @ {})",
                        d.model_label,
                        phys_w,
                        phys_h,
                        d.screen_width,
                        d.screen_height,
                        d.scale_factor
                    );
                    assert!(
                        matches!(
                            (phys_w, phys_h),
                            (1366, 768) | (1920, 1080) | (1920, 1200) | (2560, 1440) | (3840, 2160)
                        ),
                        "Linux '{}' non-standard physical resolution {}x{} (CSS {}x{} @ {})",
                        d.model_label,
                        phys_w,
                        phys_h,
                        d.screen_width,
                        d.screen_height,
                        d.scale_factor
                    );
                }
            }

            match d.os {
                PlatformOs::MacOs => {
                    assert_eq!(d.platform, "MacIntel", "macOS '{}' platform", d.model_label);
                    assert_eq!(d.ua_ch_platform, "macOS");
                    assert_eq!(d.ua_os, "Macintosh; Intel Mac OS X 10_15_7");
                    assert!(
                        matches!(d.architecture, "arm" | "x86"),
                        "macOS '{}' invalid arch {}",
                        d.model_label,
                        d.architecture
                    );
                    assert!(
                        !d.webgl_renderer.contains("Direct3D11") && !d.webgl_renderer.contains("D3D11"),
                        "macOS '{}' must never have Direct3D11 renderer: {}",
                        d.model_label,
                        d.webgl_renderer
                    );
                    if d.webgl_renderer.contains("Apple M") {
                        assert_eq!(
                            d.architecture, "arm",
                            "Apple Silicon '{}' must have arm architecture",
                            d.model_label
                        );
                        assert_eq!(d.webgl_vendor, "Google Inc. (Apple)");
                        assert!(d.webgl_renderer.contains("ANGLE Metal Renderer: Apple M"));
                        if d.webgl_renderer.contains("Apple M4") {
                            assert!(
                                d.os_version.starts_with("15."),
                                "Apple M4 '{}' must run macOS 15.x, got {}",
                                d.model_label,
                                d.os_version
                            );
                        }
                    } else {
                        assert_eq!(
                            d.architecture, "x86",
                            "Intel Mac '{}' must have x86 architecture",
                            d.model_label
                        );
                        assert!(
                            matches!(d.webgl_vendor, "Google Inc. (AMD)" | "Google Inc. (Intel)"),
                            "Intel Mac '{}' unexpected vendor {}",
                            d.model_label,
                            d.webgl_vendor
                        );
                    }
                }
                PlatformOs::Windows => {
                    assert_eq!(d.platform, "Win32", "Windows '{}' platform", d.model_label);
                    assert_eq!(d.ua_ch_platform, "Windows");
                    assert_eq!(d.ua_os, "Windows NT 10.0; Win64; x64");
                    assert_eq!(d.architecture, "x86");
                    assert!(
                        matches!(d.os_version, "10.0.0" | "15.0.0" | "19.0.0"),
                        "Windows '{}' unexpected platform_version {}",
                        d.model_label,
                        d.os_version
                    );
                    assert!(
                        d.webgl_renderer.contains("Direct3D11") && d.webgl_renderer.contains("D3D11"),
                        "Windows '{}' must use Direct3D11: {}",
                        d.model_label,
                        d.webgl_renderer
                    );
                    assert!(
                        !d.webgl_renderer.contains("Metal") && !d.webgl_renderer.contains("Apple M"),
                        "Windows '{}' must never have Metal/Apple renderer: {}",
                        d.model_label,
                        d.webgl_renderer
                    );
                    assert!(
                        matches!(
                            d.webgl_vendor,
                            "Google Inc. (NVIDIA)" | "Google Inc. (Intel)" | "Google Inc. (AMD)"
                        ),
                        "Windows '{}' unexpected vendor {}",
                        d.model_label,
                        d.webgl_vendor
                    );
                    let taskbar = d.screen_height - d.avail_height;
                    assert!(
                        matches!(taskbar, 40 | 48),
                        "Windows '{}' taskbar height must be 40 or 48, got {}",
                        d.model_label,
                        taskbar
                    );
                }
                PlatformOs::Linux => {
                    assert_eq!(d.platform, "Linux x86_64");
                    assert_eq!(d.ua_ch_platform, "Linux");
                    assert_eq!(d.ua_os, "X11; Linux x86_64");
                    assert_eq!(d.architecture, "x86");
                    assert!(
                        d.webgl_renderer.contains("OpenGL"),
                        "Linux '{}' must use OpenGL: {}",
                        d.model_label,
                        d.webgl_renderer
                    );
                    assert!(
                        !d.webgl_renderer.contains("Direct3D11") && !d.webgl_renderer.contains("Metal"),
                        "Linux '{}' must not use D3D11 or Metal",
                        d.model_label
                    );
                }
            }
        }
    }

    #[test]
    fn select_device_is_deterministic_and_diverse() {
        for os in [PlatformOs::MacOs, PlatformOs::Windows, PlatformOs::Linux] {
            let a = select_device(os, 0xDEAD_BEEF_1234_5678);
            let b = select_device(os, 0xDEAD_BEEF_1234_5678);
            assert_eq!(a, b);
            assert_eq!(a.os, os);
        }

        let mut mac_unique = HashSet::new();
        let mut win_unique = HashSet::new();
        for seed in 1u64..=50 {
            let mac = select_device(PlatformOs::MacOs, seed);
            assert_eq!(mac.os, PlatformOs::MacOs);
            mac_unique.insert((mac.model_label, mac.webgl_renderer, mac.screen_width, mac.screen_height));

            let win = select_device(PlatformOs::Windows, seed);
            assert_eq!(win.os, PlatformOs::Windows);
            win_unique.insert((win.model_label, win.webgl_renderer, win.screen_width, win.screen_height));
        }

        assert!(
            mac_unique.len() >= 25,
            "expected >= 25 unique macOS devices across 50 seeds, got {}",
            mac_unique.len()
        );
        assert!(
            win_unique.len() >= 25,
            "expected >= 25 unique Windows devices across 50 seeds, got {}",
            win_unique.len()
        );
    }

    #[test]
    fn select_device_respects_popularity_weights() {
        let mut popular_hits = 0usize;
        let mut rare_hits = 0usize;
        let popular_count = all_devices().iter().filter(|d| d.os == PlatformOs::Windows && d.weight >= 9).count();
        let rare_count = all_devices().iter().filter(|d| d.os == PlatformOs::Windows && d.weight <= 3).count();
        assert!(popular_count > 0 && rare_count > 0);

        for seed in 0u64..2000 {
            let d = select_device(PlatformOs::Windows, seed);
            if d.weight >= 9 {
                popular_hits += 1;
            } else if d.weight <= 3 {
                rare_hits += 1;
            }
        }
        let avg_popular = popular_hits as f64 / popular_count as f64;
        let avg_rare = rare_hits as f64 / rare_count as f64;
        assert!(
            avg_popular > avg_rare * 2.5,
            "popular Windows profiles (avg {avg_popular:.1} hits) should be selected much more often than rare ones (avg {avg_rare:.1} hits)"
        );
    }
}
