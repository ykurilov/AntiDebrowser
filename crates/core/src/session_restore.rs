//! Read-only parser for Chromium SNSS session files (`Default/Sessions/Session_*`).
//!
//! Used exclusively when launching a windowed automation profile with `--no-startup-window`
//! (zero focus steal on macOS/Windows), so Chromium's previous user tabs can be faithfully
//! recreated via background CDP `Target.createTarget` calls before Chromium overwrites
//! `Default/Sessions/` with a fresh empty session.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

/// Maximum SNSS file size read into memory (32 MiB).
pub const MAX_SESSION_FILE_BYTES: u64 = 32 * 1024 * 1024;
/// Maximum number of windows restored in a single background launch.
pub const MAX_RESTORED_WINDOWS: usize = 10;
/// Maximum total number of tabs restored across all windows in a single background launch.
pub const MAX_RESTORED_TABS: usize = 50;

const MAX_RESTORABLE_URL_BYTES: usize = 32_768;
const SNSS_MAGIC: &[u8; 4] = b"SNSS";
const SNSS_HEADER_LEN: usize = 8;

// Chromium `components/sessions/core/session_service_commands.cc` command IDs.
const CMD_SET_TAB_WINDOW: u8 = 0;
const CMD_SET_TAB_INDEX_IN_WINDOW: u8 = 2;
const CMD_UPDATE_TAB_NAVIGATION: u8 = 6;
const CMD_SET_SELECTED_NAVIGATION_INDEX: u8 = 7;
const CMD_SET_WINDOW_TYPE: u8 = 9;
const CMD_TAB_NAVIGATION_PATH_PRUNED_FROM_FRONT: u8 = 11;
const CMD_TAB_NAVIGATION_PATH_PRUNED_FROM_BACK: u8 = 13;
const CMD_TAB_CLOSED: u8 = 16;
const CMD_WINDOW_CLOSED: u8 = 17;
const CMD_TAB_NAVIGATION_PATH_PRUNED: u8 = 24;

const WINDOW_TYPE_NORMAL: i32 = 0;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SavedWindow {
    pub tabs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SavedSession {
    pub windows: Vec<SavedWindow>,
}

impl SavedSession {
    pub fn is_empty(&self) -> bool {
        self.windows.is_empty()
    }

    pub fn tab_count(&self) -> usize {
        self.windows.iter().map(|w| w.tabs.len()).sum()
    }
}

/// Reads the most recent SNSS session file from `<user_data_dir>/Default/Sessions/Session_*`
/// (falling back to legacy `Default/Current Session` only when no `Session_*` files exist).
///
/// Never resurrects an older `Session_*` file if the newest one has zero open tabs.
pub fn read_saved_session(user_data_dir: &Path) -> SavedSession {
    read_saved_session_with_max_bytes(user_data_dir, MAX_SESSION_FILE_BYTES)
}

fn read_saved_session_with_max_bytes(user_data_dir: &Path, max_bytes: u64) -> SavedSession {
    let Some(path) = find_latest_session_file(user_data_dir) else {
        return SavedSession::default();
    };
    let Ok(meta) = fs::metadata(&path) else {
        return SavedSession::default();
    };
    if !meta.is_file() || meta.len() < SNSS_HEADER_LEN as u64 {
        return SavedSession::default();
    }
    if meta.len() > max_bytes {
        tracing::warn!(
            path = %path.display(),
            bytes = meta.len(),
            max_bytes,
            "skipping oversized Chromium SNSS session file"
        );
        return SavedSession::default();
    }
    let Ok(file) = File::open(&path) else {
        return SavedSession::default();
    };
    let mut bytes = Vec::with_capacity(meta.len().min(max_bytes) as usize);
    if file.take(max_bytes.saturating_add(1)).read_to_end(&mut bytes).is_err() {
        return SavedSession::default();
    }
    if bytes.len() as u64 > max_bytes {
        tracing::warn!(
            path = %path.display(),
            max_bytes,
            "skipping Chromium SNSS session file that exceeded size cap while reading"
        );
        return SavedSession::default();
    }
    parse_snss_session(&bytes)
}

fn find_latest_session_file(user_data_dir: &Path) -> Option<PathBuf> {
    let sessions_dir = user_data_dir.join("Default").join("Sessions");
    if let Ok(entries) = fs::read_dir(&sessions_dir) {
        let mut best: Option<((Option<u64>, u128, String), PathBuf)> = None;
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else { continue };
            if !ft.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let Some(suffix) = name.strip_prefix("Session_") else {
                continue;
            };
            let ts = suffix.parse::<u64>().ok();
            let mtime = entry
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let key = (ts, mtime, name);
            if best.as_ref().is_none_or(|(prev_key, _)| key > *prev_key) {
                best = Some((key, entry.path()));
            }
        }
        if let Some((_, path)) = best {
            return Some(path);
        }
    }

    let legacy = user_data_dir.join("Default").join("Current Session");
    if fs::symlink_metadata(&legacy).is_ok_and(|m| m.is_file()) {
        return Some(legacy);
    }
    None
}

#[derive(Default)]
struct WindowState {
    first_seen_order: usize,
    window_type: Option<i32>,
}

#[derive(Default)]
struct TabState {
    first_seen_order: usize,
    window_id: Option<i32>,
    index_in_window: Option<i32>,
    selected_nav_index: Option<i32>,
    navigations: BTreeMap<i32, String>,
}

/// Parses raw bytes of a Chromium SNSS v1 or v3 session file into ordered windows and URLs.
/// Safely handles truncated, malformed, or unknown commands without panicking.
pub fn parse_snss_session(bytes: &[u8]) -> SavedSession {
    if bytes.len() < SNSS_HEADER_LEN || &bytes[..4] != SNSS_MAGIC {
        return SavedSession::default();
    }
    let version = read_u32_le(bytes, 4).unwrap_or(0);
    // Only unencrypted SNSS v1 (classic) and v3 (with marker, Chromium 87+ / 155) are supported.
    if !matches!(version, 1 | 3) {
        return SavedSession::default();
    }

    let mut windows: HashMap<i32, WindowState> = HashMap::new();
    let mut tabs: HashMap<i32, TabState> = HashMap::new();
    let mut closed_tabs: HashSet<i32> = HashSet::new();
    let mut closed_windows: HashSet<i32> = HashSet::new();
    let mut next_order = 0usize;

    let mut offset = SNSS_HEADER_LEN;
    while let Some(size_bytes) = bytes.get(offset..offset.saturating_add(2)) {
        let size = u16::from_le_bytes([size_bytes[0], size_bytes[1]]) as usize;
        offset = match offset.checked_add(2) {
            Some(v) => v,
            None => break,
        };
        if size == 0 {
            break;
        }
        let Some(end) = offset.checked_add(size) else {
            break;
        };
        let Some(record) = bytes.get(offset..end) else {
            // Truncated trailing record (e.g. crash mid-write): preserve everything parsed so far.
            break;
        };
        offset = end;

        let cmd_id = record[0];
        let payload = &record[1..];

        match cmd_id {
            CMD_SET_TAB_WINDOW => {
                if let (Some(window_id), Some(tab_id)) = (read_i32_le(payload, 0), read_i32_le(payload, 4)) {
                    ensure_window(&mut windows, window_id, &mut next_order);
                    let tab = ensure_tab(&mut tabs, tab_id, &mut next_order);
                    tab.window_id = Some(window_id);
                }
            }
            CMD_SET_TAB_INDEX_IN_WINDOW => {
                if let (Some(tab_id), Some(index)) = (read_i32_le(payload, 0), read_i32_le(payload, 4)) {
                    let tab = ensure_tab(&mut tabs, tab_id, &mut next_order);
                    tab.index_in_window = Some(index);
                }
            }
            CMD_UPDATE_TAB_NAVIGATION => {
                if let Some((tab_id, nav_index, url)) = parse_update_tab_navigation_pickle(payload) {
                    let tab = ensure_tab(&mut tabs, tab_id, &mut next_order);
                    tab.navigations.insert(nav_index, url);
                }
            }
            CMD_SET_SELECTED_NAVIGATION_INDEX => {
                if let (Some(tab_id), Some(nav_index)) = (read_i32_le(payload, 0), read_i32_le(payload, 4)) {
                    let tab = ensure_tab(&mut tabs, tab_id, &mut next_order);
                    tab.selected_nav_index = Some(nav_index);
                }
            }
            CMD_SET_WINDOW_TYPE => {
                if let (Some(window_id), Some(window_type)) = (read_i32_le(payload, 0), read_i32_le(payload, 4)) {
                    let win = ensure_window(&mut windows, window_id, &mut next_order);
                    win.window_type = Some(window_type);
                }
            }
            CMD_TAB_NAVIGATION_PATH_PRUNED_FROM_FRONT => {
                if let (Some(tab_id), Some(count)) = (read_i32_le(payload, 0), read_i32_le(payload, 4)) {
                    if count > 0 {
                        if let Some(tab) = tabs.get_mut(&tab_id) {
                            prune_navigations_from_front(tab, count);
                        }
                    }
                }
            }
            CMD_TAB_NAVIGATION_PATH_PRUNED_FROM_BACK => {
                if let (Some(tab_id), Some(new_size)) = (read_i32_le(payload, 0), read_i32_le(payload, 4)) {
                    if let Some(tab) = tabs.get_mut(&tab_id) {
                        tab.navigations.retain(|&idx, _| idx < new_size);
                    }
                }
            }
            CMD_TAB_NAVIGATION_PATH_PRUNED => {
                if let (Some(tab_id), Some(index), Some(count)) = (
                    read_i32_le(payload, 0),
                    read_i32_le(payload, 4),
                    read_i32_le(payload, 8),
                ) {
                    if count > 0 {
                        if let Some(tab) = tabs.get_mut(&tab_id) {
                            prune_navigations_range(tab, index, count);
                        }
                    }
                }
            }
            CMD_TAB_CLOSED => {
                if let Some(tab_id) = read_i32_le(payload, 0) {
                    closed_tabs.insert(tab_id);
                }
            }
            CMD_WINDOW_CLOSED => {
                if let Some(window_id) = read_i32_le(payload, 0) {
                    closed_windows.insert(window_id);
                }
            }
            _ => {}
        }
    }

    let mut grouped: HashMap<i32, Vec<(i32, usize, i32, String)>> = HashMap::new();
    for (tab_id, tab) in tabs {
        if closed_tabs.contains(&tab_id) {
            continue;
        }
        let Some(window_id) = tab.window_id else {
            continue;
        };
        if closed_windows.contains(&window_id) {
            continue;
        }
        let win_type = windows
            .get(&window_id)
            .and_then(|w| w.window_type)
            .unwrap_or(WINDOW_TYPE_NORMAL);
        if win_type != WINDOW_TYPE_NORMAL {
            continue;
        }
        let Some(url) = resolve_tab_url(&tab) else {
            continue;
        };
        if !is_restorable_url(&url) {
            continue;
        }
        grouped.entry(window_id).or_default().push((
            tab.index_in_window.unwrap_or(i32::MAX),
            tab.first_seen_order,
            tab_id,
            url,
        ));
    }

    let mut ordered_windows: Vec<(usize, i32, Vec<(i32, usize, i32, String)>)> = grouped
        .into_iter()
        .map(|(wid, list)| {
            let order = windows.get(&wid).map(|w| w.first_seen_order).unwrap_or(usize::MAX);
            (order, wid, list)
        })
        .collect();
    ordered_windows.sort_by_key(|(order, wid, _)| (*order, *wid));

    let mut result_windows = Vec::new();
    let mut remaining_tabs = MAX_RESTORED_TABS;
    for (_, _, mut tab_list) in ordered_windows {
        if result_windows.len() >= MAX_RESTORED_WINDOWS || remaining_tabs == 0 {
            break;
        }
        tab_list.sort_by_key(|(idx, seen, tid, _)| (*idx, *seen, *tid));
        let urls: Vec<String> = tab_list
            .into_iter()
            .take(remaining_tabs)
            .map(|(_, _, _, url)| url)
            .collect();
        if !urls.is_empty() {
            remaining_tabs -= urls.len();
            result_windows.push(SavedWindow { tabs: urls });
        }
    }

    SavedSession { windows: result_windows }
}

/// Returns true if `url` uses a safe scheme suitable for background session restoration.
pub fn is_restorable_url(url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_RESTORABLE_URL_BYTES {
        return false;
    }
    let Ok(parsed) = url::Url::parse(trimmed) else {
        return false;
    };
    match parsed.scheme() {
        "http" | "https" | "chrome-extension" => {
            parsed.host_str().is_some_and(|h| !h.is_empty())
        }
        _ => false,
    }
}

fn ensure_window<'a>(
    windows: &'a mut HashMap<i32, WindowState>,
    window_id: i32,
    next_order: &mut usize,
) -> &'a mut WindowState {
    windows.entry(window_id).or_insert_with(|| {
        let order = *next_order;
        *next_order += 1;
        WindowState { first_seen_order: order, window_type: None }
    })
}

fn ensure_tab<'a>(
    tabs: &'a mut HashMap<i32, TabState>,
    tab_id: i32,
    next_order: &mut usize,
) -> &'a mut TabState {
    tabs.entry(tab_id).or_insert_with(|| {
        let order = *next_order;
        *next_order += 1;
        TabState { first_seen_order: order, ..Default::default() }
    })
}

fn read_u32_le(buf: &[u8], offset: usize) -> Option<u32> {
    let slice = buf.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_i32_le(buf: &[u8], offset: usize) -> Option<i32> {
    read_u32_le(buf, offset).map(|v| v as i32)
}

fn parse_update_tab_navigation_pickle(payload: &[u8]) -> Option<(i32, i32, String)> {
    let pickle_payload_size = read_u32_le(payload, 0)? as usize;
    let pickle_end = 4usize.checked_add(pickle_payload_size)?.min(payload.len());
    if pickle_end < 16 {
        return None;
    }
    let tab_id = read_i32_le(payload, 4)?;
    let nav_index = read_i32_le(payload, 8)?;
    let url_len = read_u32_le(payload, 12)? as usize;
    if url_len > MAX_RESTORABLE_URL_BYTES {
        return None;
    }
    let url_end = 16usize.checked_add(url_len)?;
    if url_end > pickle_end {
        return None;
    }
    let url_slice = payload.get(16..url_end)?;
    let url = std::str::from_utf8(url_slice).ok()?.to_owned();
    Some((tab_id, nav_index, url))
}

fn prune_navigations_from_front(tab: &mut TabState, count: i32) {
    let old = std::mem::take(&mut tab.navigations);
    for (idx, url) in old {
        if let Some(shifted) = idx.checked_sub(count) {
            if shifted >= 0 {
                tab.navigations.insert(shifted, url);
            }
        }
    }
    if let Some(sel) = tab.selected_nav_index {
        tab.selected_nav_index = Some(sel.saturating_sub(count).max(0));
    }
}

fn prune_navigations_range(tab: &mut TabState, index: i32, count: i32) {
    let Some(range_end) = index.checked_add(count) else {
        return;
    };
    let old = std::mem::take(&mut tab.navigations);
    for (idx, url) in old {
        if idx < index {
            tab.navigations.insert(idx, url);
        } else if idx >= range_end {
            tab.navigations.insert(idx - count, url);
        }
    }
    if let Some(sel) = tab.selected_nav_index {
        if sel >= range_end {
            tab.selected_nav_index = Some(sel - count);
        } else if sel >= index {
            tab.selected_nav_index = Some(index.saturating_sub(1).max(0));
        }
    }
}

fn resolve_tab_url(tab: &TabState) -> Option<String> {
    if tab.navigations.is_empty() {
        return None;
    }
    if let Some(sel) = tab.selected_nav_index {
        if let Some(url) = tab.navigations.get(&sel) {
            return Some(url.clone());
        }
        if let Some((_, url)) = tab.navigations.range(..=sel).next_back() {
            return Some(url.clone());
        }
    }
    tab.navigations.iter().next_back().map(|(_, url)| url.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use uuid::Uuid;

    struct TempDirGuard(PathBuf);
    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "antidebrowser-session-{prefix}-{}",
                Uuid::new_v4().simple()
            ));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct SnssBuilder {
        buf: Vec<u8>,
    }

    impl SnssBuilder {
        fn new(version: u32) -> Self {
            let mut buf = Vec::new();
            buf.extend_from_slice(b"SNSS");
            buf.extend_from_slice(&version.to_le_bytes());
            Self { buf }
        }

        fn push_cmd(&mut self, id: u8, payload: &[u8]) {
            let total = (1 + payload.len()) as u16;
            self.buf.extend_from_slice(&total.to_le_bytes());
            self.buf.push(id);
            self.buf.extend_from_slice(payload);
        }

        fn set_window_type(&mut self, window_id: i32, window_type: i32) {
            let mut p = Vec::new();
            p.extend_from_slice(&window_id.to_le_bytes());
            p.extend_from_slice(&window_type.to_le_bytes());
            self.push_cmd(9, &p);
        }

        fn set_tab_window(&mut self, window_id: i32, tab_id: i32) {
            let mut p = Vec::new();
            p.extend_from_slice(&window_id.to_le_bytes());
            p.extend_from_slice(&tab_id.to_le_bytes());
            self.push_cmd(0, &p);
        }

        fn set_tab_index(&mut self, tab_id: i32, index: i32) {
            let mut p = Vec::new();
            p.extend_from_slice(&tab_id.to_le_bytes());
            p.extend_from_slice(&index.to_le_bytes());
            self.push_cmd(2, &p);
        }

        fn set_selected_nav(&mut self, tab_id: i32, nav_index: i32) {
            let mut p = Vec::new();
            p.extend_from_slice(&tab_id.to_le_bytes());
            p.extend_from_slice(&nav_index.to_le_bytes());
            self.push_cmd(7, &p);
        }

        fn update_tab_navigation(&mut self, tab_id: i32, nav_index: i32, url: &str) {
            let url_bytes = url.as_bytes();
            let mut body = Vec::new();
            body.extend_from_slice(&tab_id.to_le_bytes());
            body.extend_from_slice(&nav_index.to_le_bytes());
            body.extend_from_slice(&(url_bytes.len() as u32).to_le_bytes());
            body.extend_from_slice(url_bytes);
            while body.len() % 4 != 0 {
                body.push(0);
            }
            let mut payload = Vec::new();
            payload.extend_from_slice(&(body.len() as u32).to_le_bytes());
            payload.extend_from_slice(&body);
            self.push_cmd(6, &payload);
        }

        fn tab_closed(&mut self, tab_id: i32) {
            let mut p = Vec::new();
            p.extend_from_slice(&tab_id.to_le_bytes());
            p.extend_from_slice(&0i32.to_le_bytes());
            p.extend_from_slice(&13_442_474_269_000_000i64.to_le_bytes());
            self.push_cmd(16, &p);
        }

        fn window_closed(&mut self, window_id: i32) {
            let mut p = Vec::new();
            p.extend_from_slice(&window_id.to_le_bytes());
            p.extend_from_slice(&0i32.to_le_bytes());
            p.extend_from_slice(&13_442_474_269_000_000i64.to_le_bytes());
            self.push_cmd(17, &p);
        }

        fn prune_from_front(&mut self, tab_id: i32, count: i32) {
            let mut p = Vec::new();
            p.extend_from_slice(&tab_id.to_le_bytes());
            p.extend_from_slice(&count.to_le_bytes());
            self.push_cmd(11, &p);
        }

        fn prune_from_back(&mut self, tab_id: i32, size: i32) {
            let mut p = Vec::new();
            p.extend_from_slice(&tab_id.to_le_bytes());
            p.extend_from_slice(&size.to_le_bytes());
            self.push_cmd(13, &p);
        }

        fn finish(self) -> Vec<u8> {
            self.buf
        }
    }

    #[test]
    fn parses_multi_window_ordered_tabs_selected_nav_and_closures_v1_and_v3() {
        for version in [1u32, 3u32] {
            let mut b = SnssBuilder::new(version);
            b.set_window_type(100, 0);
            b.set_tab_window(100, 10);
            b.set_tab_index(10, 1);
            b.update_tab_navigation(10, 0, "https://example.org/");
            b.set_selected_nav(10, 0);

            b.set_tab_window(100, 11);
            b.set_tab_index(11, 0);
            b.update_tab_navigation(11, 0, "https://example.com/");
            b.set_selected_nav(11, 0);

            b.set_tab_window(100, 12);
            b.set_tab_index(12, 2);
            b.update_tab_navigation(12, 0, "https://closed-tab.example/");
            b.set_selected_nav(12, 0);
            b.tab_closed(12);

            b.set_tab_window(100, 13);
            b.set_tab_index(13, 2);
            b.update_tab_navigation(13, 0, "https://iana.org/first");
            b.update_tab_navigation(13, 1, "https://iana.org/second");
            b.set_selected_nav(13, 0);

            b.set_window_type(200, 0);
            b.set_tab_window(200, 20);
            b.set_tab_index(20, 0);
            b.update_tab_navigation(20, 0, "https://closed-window.example/");
            b.window_closed(200);

            b.set_window_type(300, 0);
            b.set_tab_window(300, 30);
            b.set_tab_index(30, 0);
            b.update_tab_navigation(30, 0, "https://win2.example/a");
            b.update_tab_navigation(30, 1, "https://win2.example/b");

            b.set_window_type(400, 3);
            b.set_tab_window(400, 40);
            b.set_tab_index(40, 0);
            b.update_tab_navigation(40, 0, "https://should-not-restore-devtools-win.example/");

            b.push_cmd(255, &[1, 2, 3, 4]);

            let session = parse_snss_session(&b.finish());
            assert_eq!(
                session,
                SavedSession {
                    windows: vec![
                        SavedWindow {
                            tabs: vec![
                                "https://example.com/".into(),
                                "https://example.org/".into(),
                                "https://iana.org/first".into(),
                            ],
                        },
                        SavedWindow {
                            tabs: vec!["https://win2.example/b".into()],
                        },
                    ],
                },
                "failed for SNSS version {version}"
            );
        }
    }

    #[test]
    fn filters_unsafe_and_internal_schemes_and_handles_navigation_pruning() {
        assert!(is_restorable_url("https://example.com/path?q=1#h"));
        assert!(is_restorable_url("http://localhost:3000/test"));
        assert!(is_restorable_url("chrome-extension://abcdefghijklmnop/popup.html"));
        for bad in [
            "",
            "about:blank",
            "chrome://newtab",
            "chrome://settings",
            "devtools://devtools/bundled/inspector.html",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "data:text/html,hi",
            "blob:https://example.com/123",
            "http://",
            "not a url",
        ] {
            assert!(!is_restorable_url(bad), "must reject {bad}");
        }

        let mut b = SnssBuilder::new(3);
        b.set_window_type(1, 0);
        for (i, url) in [
            "about:blank",
            "chrome://newtab/",
            "devtools://devtools/bundled/inspector.html",
            "javascript:alert(1)",
            "file:///Users/test/a.html",
            "https://kept.example/",
        ]
        .iter()
        .enumerate()
        {
            let tid = 10 + i as i32;
            b.set_tab_window(1, tid);
            b.set_tab_index(tid, i as i32);
            b.update_tab_navigation(tid, 0, url);
            b.set_selected_nav(tid, 0);
        }

        b.set_tab_window(1, 99);
        b.set_tab_index(99, 10);
        b.update_tab_navigation(99, 0, "https://pruned-old.example/");
        b.update_tab_navigation(99, 1, "https://kept-after-front-prune.example/");
        b.update_tab_navigation(99, 2, "https://pruned-back.example/");
        b.set_selected_nav(99, 1);
        b.prune_from_front(99, 1);
        b.prune_from_back(99, 1);

        let session = parse_snss_session(&b.finish());
        assert_eq!(
            session.windows,
            vec![SavedWindow {
                tabs: vec![
                    "https://kept.example/".into(),
                    "https://kept-after-front-prune.example/".into(),
                ],
            }]
        );
    }

    #[test]
    fn handles_corrupt_truncated_unsupported_and_oversized_files_without_panicking() {
        assert!(parse_snss_session(b"").is_empty());
        assert!(parse_snss_session(b"SNSS").is_empty());
        assert!(parse_snss_session(b"NOPE\x03\x00\x00\x00").is_empty());
        assert!(parse_snss_session(b"SNSS\x02\x00\x00\x00").is_empty());
        assert!(parse_snss_session(b"SNSS\x04\x00\x00\x00").is_empty());

        let mut b = SnssBuilder::new(3);
        b.set_tab_window(1, 2);
        b.set_tab_index(2, 0);
        b.update_tab_navigation(2, 0, "https://survived-crash.example/");
        let mut raw = b.finish();
        raw.extend_from_slice(&[0xff, 0x00, 0x06, 0x10, 0x00]);
        let parsed = parse_snss_session(&raw);
        assert_eq!(
            parsed.windows,
            vec![SavedWindow { tabs: vec!["https://survived-crash.example/".into()] }]
        );

        let mut bad_pickle = SnssBuilder::new(3);
        bad_pickle.set_tab_window(1, 2);
        bad_pickle.push_cmd(6, &[12, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0x7f]);
        assert!(parse_snss_session(&bad_pickle.finish()).is_empty());

        // Oversized file cap
        let tmp = TempDirGuard::new("oversized");
        let sessions_dir = tmp.path().join("Default/Sessions");
        fs::create_dir_all(&sessions_dir).unwrap();
        let mut big = SnssBuilder::new(3);
        big.set_tab_window(1, 2);
        big.update_tab_navigation(2, 0, "https://too-big.example/");
        let bytes = big.finish();
        fs::write(sessions_dir.join("Session_13442474500000000"), &bytes).unwrap();
        assert!(read_saved_session_with_max_bytes(tmp.path(), (bytes.len() - 1) as u64).is_empty());
        assert_eq!(
            read_saved_session_with_max_bytes(tmp.path(), bytes.len() as u64).tab_count(),
            1
        );
    }

    #[test]
    fn enforces_window_and_tab_limits() {
        let mut b = SnssBuilder::new(3);
        for w in 0..(MAX_RESTORED_WINDOWS as i32 + 5) {
            let wid = 1000 + w;
            b.set_window_type(wid, 0);
            for t in 0..8i32 {
                let tid = wid * 100 + t;
                b.set_tab_window(wid, tid);
                b.set_tab_index(tid, t);
                b.update_tab_navigation(tid, 0, &format!("https://w{w}t{t}.example/"));
            }
        }
        let session = parse_snss_session(&b.finish());
        assert!(session.windows.len() <= MAX_RESTORED_WINDOWS);
        assert_eq!(session.tab_count(), MAX_RESTORED_TABS);
    }

    #[test]
    fn read_saved_session_picks_newest_session_only_and_never_resurrects_closed_session() {
        let tmp = TempDirGuard::new("read-newest");
        assert!(read_saved_session(tmp.path()).is_empty());

        let sessions_dir = tmp.path().join("Default/Sessions");
        fs::create_dir_all(&sessions_dir).unwrap();

        let mut older = SnssBuilder::new(3);
        older.set_tab_window(1, 2);
        older.set_tab_index(2, 0);
        older.update_tab_navigation(2, 0, "https://older.example/");
        fs::write(sessions_dir.join("Session_13442474200000000"), older.finish()).unwrap();

        let mut newer = SnssBuilder::new(3);
        newer.set_tab_window(1, 3);
        newer.set_tab_index(3, 0);
        newer.update_tab_navigation(3, 0, "https://newer.example/");
        fs::write(sessions_dir.join("Session_13442474300000000"), newer.finish()).unwrap();

        fs::write(sessions_dir.join("Tabs_99999999999999999"), b"SNSS\x03\x00\x00\x00").unwrap();

        let got = read_saved_session(tmp.path());
        assert_eq!(got.windows, vec![SavedWindow { tabs: vec!["https://newer.example/".into()] }]);

        let mut closed_all = SnssBuilder::new(3);
        closed_all.set_tab_window(1, 4);
        closed_all.update_tab_navigation(4, 0, "https://closed.example/");
        closed_all.tab_closed(4);
        fs::write(sessions_dir.join("Session_13442474400000000"), closed_all.finish()).unwrap();

        assert!(
            read_saved_session(tmp.path()).is_empty(),
            "must not resurrect an older Session_* when the newest session has all tabs closed"
        );
    }
}
