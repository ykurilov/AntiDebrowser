//! Safe one-click installer/uninstaller for `antidebrowser-mcp` across Claude Code, Codex,
//! and Antigravity (preserves `aliasmode`, unrelated keys/comments, `0600` mode, atomic writes).

use std::fs;
use std::path::{Path, PathBuf};

use antidebrowser_core::prefs::write_file_atomic;
use serde::Serialize;
use serde_json::{json, Map, Value};

use crate::commands::CommandError;

const SERVER_KEY: &str = "antidebrowser";
const SERVE_ARG: &str = "serve";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpClientKind {
    Claude,
    Codex,
    Antigravity,
}

impl McpClientKind {
    pub const ALL: [Self; 3] = [Self::Claude, Self::Codex, Self::Antigravity];

    pub fn from_id(id: &str) -> Result<Self, CommandError> {
        match id.trim() {
            "claude" => Ok(Self::Claude),
            "codex" => Ok(Self::Codex),
            "antigravity" => Ok(Self::Antigravity),
            other => Err(CommandError::msg(format!(
                "Неизвестный MCP-клиент: '{other}' (поддерживаются claude, codex, antigravity)"
            ))),
        }
    }

    fn meta(self) -> (&'static str, &'static str, &'static str, Option<u32>) {
        match self {
            Self::Claude => ("claude", "Claude Code", ".claude.json", Some(0o600)),
            Self::Codex => ("codex", "Codex", ".codex/config.toml", None),
            Self::Antigravity => ("antigravity", "Antigravity", ".gemini/config/mcp_config.json", Some(0o600)),
        }
    }

    pub fn id(self) -> &'static str { self.meta().0 }
    pub fn name(self) -> &'static str { self.meta().1 }
    pub fn config_path(self, home: &Path) -> PathBuf { home.join(self.meta().2) }
    fn new_file_mode(self) -> Option<u32> { self.meta().3 }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct McpClientInstallStatus {
    pub id: String,
    pub name: String,
    pub config_path: String,
    pub config_exists: bool,
    pub installed: bool,
    pub command_matches: bool,
    pub current_command: Option<String>,
}

pub fn get_clients_status(home: &Path, expected_bin: &str) -> Vec<McpClientInstallStatus> {
    McpClientKind::ALL.iter().map(|&k| inspect_client(k, home, expected_bin)).collect()
}

pub fn install_for_client(id: &str, home: &Path, bin: &str) -> Result<McpClientInstallStatus, CommandError> {
    apply_client_change(id, home, bin, Some(bin))
}

pub fn uninstall_for_client(id: &str, home: &Path, bin: &str) -> Result<McpClientInstallStatus, CommandError> {
    apply_client_change(id, home, bin, None)
}

fn apply_client_change(
    client_id: &str,
    home: &Path,
    expected_bin: &str,
    install_bin: Option<&str>,
) -> Result<McpClientInstallStatus, CommandError> {
    let kind = McpClientKind::from_id(client_id)?;
    let path = kind.config_path(home);
    match kind {
        McpClientKind::Claude | McpClientKind::Antigravity => edit_json(kind, &path, install_bin)?,
        McpClientKind::Codex => edit_codex_toml(&path, install_bin)?,
    }
    Ok(inspect_client(kind, home, expected_bin))
}

fn inspect_client(kind: McpClientKind, home: &Path, expected_bin: &str) -> McpClientInstallStatus {
    let path = kind.config_path(home);
    let config_exists = path.is_file();
    let (installed, current_command) = if config_exists {
        fs::read_to_string(&path).ok().map_or((false, None), |raw| match kind {
            McpClientKind::Claude | McpClientKind::Antigravity => inspect_json(&raw),
            McpClientKind::Codex => inspect_codex_toml(&raw),
        })
    } else {
        (false, None)
    };
    McpClientInstallStatus {
        id: kind.id().to_owned(),
        name: kind.name().to_owned(),
        config_path: path.to_string_lossy().into_owned(),
        config_exists,
        installed,
        command_matches: installed && current_command.as_deref() == Some(expected_bin),
        current_command,
    }
}

fn inspect_json(raw: &str) -> (bool, Option<String>) {
    let Ok(val) = serde_json::from_str::<Value>(raw) else { return (false, None) };
    let Some(entry) = val.get("mcpServers").and_then(|s| s.get(SERVER_KEY)).filter(|v| !v.is_null()) else {
        return (false, None);
    };
    (true, entry.get("command").and_then(Value::as_str).map(str::to_owned))
}

fn read_cfg(name: &str, path: &Path) -> Result<String, CommandError> {
    fs::read_to_string(path)
        .map_err(|e| CommandError::msg(format!("Не удалось прочитать конфиг {name} ({}): {e}", path.display())))
}

fn edit_json(kind: McpClientKind, path: &Path, install_bin: Option<&str>) -> Result<(), CommandError> {
    if install_bin.is_none() && !path.is_file() {
        return Ok(());
    }
    let mut root = if path.is_file() {
        let raw = read_cfg(kind.name(), path)?;
        if raw.trim().is_empty() {
            if install_bin.is_none() { return Ok(()); }
            json!({})
        } else {
            serde_json::from_str::<Value>(&raw).map_err(|e| {
                CommandError::msg(format!("Конфиг {} ({}) содержит некорректный JSON: {e}", kind.name(), path.display()))
            })?
        }
    } else {
        json!({})
    };

    if let Some(bin) = install_bin {
        let obj = root.as_object_mut().ok_or_else(|| {
            CommandError::msg(format!("Конфиг {} ({}) должен содержать JSON-объект верхнего уровня", kind.name(), path.display()))
        })?;
        if obj.get("mcpServers").is_none_or(Value::is_null) {
            obj.insert("mcpServers".into(), Value::Object(Map::new()));
        }
        let servers = obj.get_mut("mcpServers").and_then(Value::as_object_mut).ok_or_else(|| {
            CommandError::msg(format!("Поле mcpServers в конфиге {} ({}) не является JSON-объектом", kind.name(), path.display()))
        })?;
        let entry = match kind {
            McpClientKind::Claude => json!({ "type": "stdio", "command": bin, "args": [SERVE_ARG], "env": {} }),
            McpClientKind::Antigravity => json!({ "command": bin, "args": [SERVE_ARG] }),
            McpClientKind::Codex => unreachable!(),
        };
        servers.insert(SERVER_KEY.into(), entry);
    } else if root.as_object_mut().and_then(|o| o.get_mut("mcpServers")).and_then(Value::as_object_mut).and_then(|s| s.remove(SERVER_KEY)).is_none() {
        return Ok(());
    }

    let mut out = serde_json::to_string_pretty(&root)
        .map_err(|e| CommandError::msg(format!("Не удалось сериализовать конфиг {}: {e}", kind.name())))?;
    out.push('\n');
    write_atomic_preserving_mode(path, out.as_bytes(), kind.new_file_mode())
}

// --- Section-preserving TOML editor for ~/.codex/config.toml ---

struct TomlSection {
    segments: Vec<String>,
    start: usize,
    end: usize,
    body_end: usize,
}

fn edit_codex_toml(path: &Path, install_bin: Option<&str>) -> Result<(), CommandError> {
    if install_bin.is_none() && !path.is_file() { return Ok(()); }
    let existing = if path.is_file() { read_cfg("Codex", path)? } else { String::new() };
    let updated = match install_bin {
        Some(bin) => upsert_codex_section(&existing, bin),
        None => match remove_codex_section(&existing) { Some(s) => s, None => return Ok(()) },
    };
    write_atomic_preserving_mode(path, updated.as_bytes(), McpClientKind::Codex.new_file_mode())
}

fn inspect_codex_toml(raw: &str) -> (bool, Option<String>) {
    let lines: Vec<&str> = raw.split_inclusive('\n').collect();
    for sec in find_toml_sections(&lines) {
        if sec.segments == ["mcp_servers", SERVER_KEY] {
            let cmd = lines[sec.start + 1..sec.end].iter().find_map(|line| {
                let (lhs, rhs) = strip_toml_comment(line).trim().split_once('=')?;
                (parse_dotted_key(lhs.trim())? == ["command"]).then(|| parse_toml_str(rhs.trim()))?
            });
            return (true, cmd);
        }
    }
    (false, None)
}

fn upsert_codex_section(content: &str, bin: &str) -> String {
    let escaped = serde_json::to_string(bin).unwrap_or_else(|_| format!("\"{bin}\""));
    let block = format!("[mcp_servers.{SERVER_KEY}]\ncommand = {escaped}\nargs = [\"{SERVE_ARG}\"]\n");
    if content.trim().is_empty() { return block; }

    let lines: Vec<&str> = content.split_inclusive('\n').collect();
    let sections = find_toml_sections(&lines);
    let targets: Vec<&TomlSection> = sections.iter().filter(|s| s.segments == ["mcp_servers", SERVER_KEY]).collect();
    if targets.is_empty() {
        let sep = if content.ends_with("\n\n") { "" } else if content.ends_with('\n') { "\n" } else { "\n\n" };
        return format!("{content}{sep}{block}");
    }

    let (mut out, mut cursor) = (String::with_capacity(content.len() + block.len()), 0);
    for (idx, sec) in targets.iter().enumerate() {
        out.extend(lines[cursor..sec.start].iter().copied());
        if idx == 0 {
            out.push_str(&block);
            cursor = sec.body_end;
        } else {
            cursor = sec.body_end + usize::from(lines.get(sec.body_end).is_some_and(|l| l.trim().is_empty()));
        }
    }
    out.extend(lines[cursor..].iter().copied());
    out
}

fn remove_codex_section(content: &str) -> Option<String> {
    let lines: Vec<&str> = content.split_inclusive('\n').collect();
    let ranges: Vec<(usize, usize)> = find_toml_sections(&lines)
        .into_iter()
        .filter(|s| s.segments.len() >= 2 && s.segments[0] == "mcp_servers" && s.segments[1] == SERVER_KEY)
        .map(|s| (s.start, s.body_end))
        .collect();
    if ranges.is_empty() { return None; }
    let mut keep = vec![true; lines.len()];
    for (start, body_end) in ranges {
        keep[start..body_end].fill(false);
        if body_end < lines.len() && lines[body_end].trim().is_empty() {
            keep[body_end] = false;
        } else if body_end == lines.len() && start > 0 && lines[start - 1].trim().is_empty() {
            keep[start - 1] = false;
        }
    }
    Some(lines.into_iter().enumerate().filter_map(|(i, l)| keep[i].then_some(l)).collect())
}

fn find_toml_sections(lines: &[&str]) -> Vec<TomlSection> {
    let mut headers: Vec<(usize, Option<Vec<String>>)> = Vec::new();
    let (mut ml_basic, mut ml_lit, mut brackets) = (false, false, 0usize);

    for (idx, raw) in lines.iter().enumerate() {
        let line = raw.trim_end_matches(['\r', '\n']);
        if !ml_basic && !ml_lit && brackets == 0 && line.trim_start().starts_with('[') {
            let code = strip_toml_comment(line.trim_start()).trim();
            if code.starts_with("[[") && code.ends_with("]]") {
                headers.push((idx, None));
                continue;
            }
            if code.starts_with('[') && code.ends_with(']') {
                headers.push((idx, parse_dotted_key(code[1..code.len() - 1].trim())));
                continue;
            }
        }
        let _ = scan_toml_line(line, &mut ml_basic, &mut ml_lit, &mut brackets);
    }

    headers.iter().enumerate().filter_map(|(pos, (start, segs))| {
        let segments = segs.clone()?;
        let end = headers.get(pos + 1).map_or(lines.len(), |(next, _)| *next);
        let mut body_end = end;
        while body_end > start + 1 {
            let t = lines[body_end - 1].trim();
            if t.is_empty() || t.starts_with('#') { body_end -= 1; } else { break; }
        }
        Some(TomlSection { segments, start: *start, end, body_end })
    }).collect()
}

/// Scans one TOML line, updating multiline string / bracket state and returning the slice before any `#` comment.
fn scan_toml_line<'a>(line: &'a str, ml_basic: &mut bool, ml_lit: &mut bool, brackets: &mut usize) -> &'a str {
    let (b, mut i, mut basic, mut lit) = (line.as_bytes(), 0, false, false);
    while i < b.len() {
        if *ml_basic {
            if b[i] == b'\\' { i += 2; continue; }
            if b[i..].starts_with(b"\"\"\"") { *ml_basic = false; i += 3; continue; }
        } else if *ml_lit {
            if b[i..].starts_with(b"'''") { *ml_lit = false; i += 3; continue; }
        } else if basic {
            if b[i] == b'\\' { i += 2; continue; }
            if b[i] == b'"' { basic = false; }
        } else if lit {
            if b[i] == b'\'' { lit = false; }
        } else {
            match b[i] {
                b'#' => return &line[..i],
                b'"' if b[i..].starts_with(b"\"\"\"") => { *ml_basic = true; i += 3; continue; }
                b'\'' if b[i..].starts_with(b"'''") => { *ml_lit = true; i += 3; continue; }
                b'"' => basic = true,
                b'\'' => lit = true,
                b'[' => *brackets += 1,
                b']' => *brackets = brackets.saturating_sub(1),
                _ => {}
            }
        }
        i += 1;
    }
    line
}

fn strip_toml_comment(line: &str) -> &str {
    let (mut ml_b, mut ml_l, mut br) = (false, false, 0);
    scan_toml_line(line, &mut ml_b, &mut ml_l, &mut br)
}

fn parse_dotted_key(input: &str) -> Option<Vec<String>> {
    let (mut segs, mut rest) = (Vec::new(), input.trim());
    if rest.is_empty() { return None; }
    loop {
        rest = rest.trim_start();
        let (seg, after) = if rest.starts_with('"') {
            let end = find_closing_quote(&rest[1..], true)? + 2;
            (serde_json::from_str::<String>(&rest[..end]).ok()?, &rest[end..])
        } else if let Some(s) = rest.strip_prefix('\'') {
            let end = s.find('\'')?;
            (s[..end].to_owned(), &s[end + 1..])
        } else {
            let end = rest.find('.').unwrap_or(rest.len());
            let raw = rest[..end].trim();
            if raw.is_empty() { return None; }
            (raw.to_owned(), &rest[end..])
        };
        segs.push(seg);
        let after = after.trim_start();
        if after.is_empty() { break; }
        rest = after.strip_prefix('.')?;
    }
    Some(segs)
}

fn find_closing_quote(s: &str, escapes: bool) -> Option<usize> {
    let (b, mut i) = (s.as_bytes(), 0);
    while i < b.len() {
        if escapes && b[i] == b'\\' { i += 2; continue; }
        if b[i] == b'"' { return Some(i); }
        i += 1;
    }
    None
}

fn parse_toml_str(raw: &str) -> Option<String> {
    if raw.starts_with('"') {
        return serde_json::from_str::<String>(raw).ok();
    }
    raw.strip_prefix('\'')?.strip_suffix('\'').map(str::to_owned)
}

fn write_atomic_preserving_mode(path: &Path, bytes: &[u8], default_mode: Option<u32>) -> Result<(), CommandError> {
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path).ok().map(|m| m.permissions().mode() & 0o777).or(default_mode)
    };
    #[cfg(not(unix))]
    let _ = default_mode;

    write_file_atomic(path, bytes)
        .map_err(|e| CommandError::msg(format!("Не удалось безопасно сохранить конфиг {}: {e}", path.display())))?;

    #[cfg(unix)]
    if let Some(m) = mode {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(m))
            .map_err(|e| CommandError::msg(format!("Не удалось восстановить права доступа для {}: {e}", path.display())))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    const TEST_BIN: &str = "/Applications/AntiDebrowser.app/Contents/MacOS/antidebrowser-mcp";

    struct TempHome(PathBuf);
    impl TempHome {
        fn new(label: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("antidebrowser-mcp-installer-{label}-{}", Uuid::new_v4().simple()));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for TempHome { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }

    #[test]
    fn json_clients_preserve_aliasmode_fields_and_0600_mode() {
        let cases = [
            ("claude", ".claude.json", json!({
                "numStartups": 42, "oauthAccount": { "emailAddress": "yuri@example.com" },
                "mcpServers": { "aliasmode": { "type": "stdio", "command": "/usr/local/bin/aliasmode-mcp", "args": ["--profile", "agents"] } }
            }), json!({ "type": "stdio", "command": TEST_BIN, "args": ["serve"], "env": {} })),
            ("antigravity", ".gemini/config/mcp_config.json", json!({
                "mcpServers": { "aliasmode": { "command": "/usr/local/bin/aliasmode", "args": ["serve"] }, "paseo": { "command": "/usr/local/bin/paseo-mcp", "args": [] } }
            }), json!({ "command": TEST_BIN, "args": ["serve"] })),
        ];
        for (id, rel, initial, expected) in cases {
            let home = TempHome::new(id);
            let cfg = home.0.join(rel);
            fs::create_dir_all(cfg.parent().unwrap()).unwrap();
            fs::write(&cfg, serde_json::to_string_pretty(&initial).unwrap()).unwrap();
            #[cfg(unix)]
            { use std::os::unix::fs::PermissionsExt; fs::set_permissions(&cfg, fs::Permissions::from_mode(0o600)).unwrap(); }

            let before = get_clients_status(&home.0, TEST_BIN).into_iter().find(|c| c.id == id).unwrap();
            assert!(before.config_exists && !before.installed && !before.command_matches);

            let inst = install_for_client(id, &home.0, TEST_BIN).unwrap();
            assert!(inst.config_exists && inst.installed && inst.command_matches && inst.current_command.as_deref() == Some(TEST_BIN));
            #[cfg(unix)]
            { use std::os::unix::fs::PermissionsExt; assert_eq!(fs::metadata(&cfg).unwrap().permissions().mode() & 0o777, 0o600); }
            let parsed: Value = serde_json::from_str(&fs::read_to_string(&cfg).unwrap()).unwrap();
            assert_eq!((&parsed["mcpServers"]["aliasmode"], &parsed["mcpServers"]["antidebrowser"]), (&initial["mcpServers"]["aliasmode"], &expected));

            let uninst = uninstall_for_client(id, &home.0, TEST_BIN).unwrap();
            assert!(uninst.config_exists && !uninst.installed && uninst.current_command.is_none());
            #[cfg(unix)]
            { use std::os::unix::fs::PermissionsExt; assert_eq!(fs::metadata(&cfg).unwrap().permissions().mode() & 0o777, 0o600); }
            assert_eq!(serde_json::from_str::<Value>(&fs::read_to_string(&cfg).unwrap()).unwrap(), initial);
        }
    }

    #[test]
    fn codex_toml_preserves_aliasmode_comments_and_restores_1_to_1() {
        let home = TempHome::new("codex");
        let cfg = home.0.join(".codex/config.toml");
        fs::create_dir_all(cfg.parent().unwrap()).unwrap();
        let original = "# Top\nmodel = \"gpt-5.4\"\n\n# AliasMode\n[mcp_servers.aliasmode]\ncommand = \"/usr/local/bin/aliasmode\"\nargs = [\n  \"serve\",\n  \"--quiet\"\n]\n\n[projects.\"/Volumes/YurySSD/Test\"]\ntrust_level = \"trusted\"\n";
        fs::write(&cfg, original).unwrap();
        assert!(install_for_client("codex", &home.0, TEST_BIN).unwrap().command_matches);
        assert!(fs::read_to_string(&cfg).unwrap().starts_with(original));
        assert!(!uninstall_for_client("codex", &home.0, TEST_BIN).unwrap().installed);
        assert_eq!(fs::read_to_string(&cfg).unwrap(), original);

        let mid = "# Global\nmodel = \"gpt-5.4\"\n\n[mcp_servers.antidebrowser]\ncommand = \"/old/antidebrowser-mcp\"\nargs = []\n\n# For aliasmode\n[mcp_servers.aliasmode]\ncommand = \"/usr/local/bin/aliasmode\"\nargs = [\"serve\"]\n";
        fs::write(&cfg, mid).unwrap();
        let st = get_clients_status(&home.0, TEST_BIN).into_iter().find(|c| c.id == "codex").unwrap();
        assert!(st.installed && !st.command_matches && st.current_command.as_deref() == Some("/old/antidebrowser-mcp"));
        assert!(install_for_client("codex", &home.0, TEST_BIN).unwrap().command_matches);
        assert_eq!(fs::read_to_string(&cfg).unwrap(), format!("# Global\nmodel = \"gpt-5.4\"\n\n[mcp_servers.antidebrowser]\ncommand = \"{TEST_BIN}\"\nargs = [\"serve\"]\n\n# For aliasmode\n[mcp_servers.aliasmode]\ncommand = \"/usr/local/bin/aliasmode\"\nargs = [\"serve\"]\n"));
        uninstall_for_client("codex", &home.0, TEST_BIN).unwrap();
        assert_eq!(fs::read_to_string(&cfg).unwrap(), "# Global\nmodel = \"gpt-5.4\"\n\n# For aliasmode\n[mcp_servers.aliasmode]\ncommand = \"/usr/local/bin/aliasmode\"\nargs = [\"serve\"]\n");
    }

    #[test]
    fn missing_configs_and_unknown_client_handled_safely() {
        let home = TempHome::new("fresh");
        for id in ["claude", "codex", "antigravity"] {
            let st = uninstall_for_client(id, &home.0, TEST_BIN).unwrap();
            assert!(!st.config_exists && !st.installed);
            let st = install_for_client(id, &home.0, TEST_BIN).unwrap();
            assert!(st.config_exists && st.installed && st.command_matches);
        }
        assert!(get_clients_status(&home.0, TEST_BIN).iter().all(|s| s.installed && s.command_matches));
        assert!(install_for_client("vscode", &home.0, TEST_BIN).unwrap_err().into_string().contains("Неизвестный MCP-клиент"));
    }
}
