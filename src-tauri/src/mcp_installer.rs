//! Safe one-click installer/uninstaller for `antidebrowser-mcp` across Claude Code, Codex,
//! and Antigravity (preserves `aliasmode`, unrelated keys/comments, `0600` mode, atomic writes).

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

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
            Self::Codex => ("codex", "Codex", ".codex/config.toml", Some(0o600)),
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
        let default_entry = || match kind {
            McpClientKind::Claude => json!({ "type": "stdio", "env": {} }),
            McpClientKind::Antigravity => json!({}),
            McpClientKind::Codex => unreachable!(),
        };
        let entry = servers.entry(SERVER_KEY.to_owned()).or_insert_with(default_entry);
        if !entry.is_object() {
            *entry = default_entry();
        }
        let map = entry.as_object_mut().expect("JSON entry normalized to object");
        if kind == McpClientKind::Claude && map.get("type").is_none_or(Value::is_null) {
            map.insert("type".into(), json!("stdio"));
        }
        map.insert("command".into(), json!(bin));
        map.insert("args".into(), json!([SERVE_ARG]));
    } else if root.as_object_mut().and_then(|o| o.get_mut("mcpServers")).and_then(Value::as_object_mut).and_then(|s| s.remove(SERVER_KEY)).is_none() {
        return Ok(());
    }

    let mut out = serde_json::to_string_pretty(&root)
        .map_err(|e| CommandError::msg(format!("Не удалось сериализовать конфиг {}: {e}", kind.name())))?;
    out.push('\n');
    write_atomic_preserving_mode(path, out.as_bytes(), kind.new_file_mode())
}

// --- Section-, dotted-key-, and inline-table-aware TOML editor for ~/.codex/config.toml ---

struct TomlSection {
    segments: Vec<String>,
    is_array: bool,
    start: usize,
    end: usize,
    body_end: usize,
}

struct TomlStmt {
    section: Vec<String>,
    is_array_section: bool,
    lhs_raw: String,
    lhs_segs: Vec<String>,
    rhs_raw: String,
    start: usize,
    end: usize,
}

impl TomlStmt {
    fn full_key(&self) -> Vec<String> {
        let mut key = Vec::with_capacity(self.section.len() + self.lhs_segs.len());
        key.extend(self.section.iter().cloned());
        key.extend(self.lhs_segs.iter().cloned());
        key
    }
}

fn edit_codex_toml(path: &Path, install_bin: Option<&str>) -> Result<(), CommandError> {
    if install_bin.is_none() && !path.is_file() { return Ok(()); }
    let existing = if path.is_file() { read_cfg("Codex", path)? } else { String::new() };
    let updated = match install_bin {
        Some(bin) => upsert_codex_section(&existing, bin)?,
        None => match remove_codex_section(&existing)? { Some(s) => s, None => return Ok(()) },
    };
    validate_toml_document(&updated).map_err(|e| {
        CommandError::msg(format!("Итоговый конфиг Codex ({}) не прошёл проверку TOML: {e}", path.display()))
    })?;
    write_atomic_preserving_mode(path, updated.as_bytes(), McpClientKind::Codex.new_file_mode())
}

fn inspect_codex_toml(raw: &str) -> (bool, Option<String>) {
    let lines: Vec<&str> = raw.split_inclusive('\n').collect();
    let Ok((sections, stmts)) = parse_toml_document(&lines) else {
        return (false, None);
    };

    if let Some(sec) = sections.iter().find(|s| !s.is_array && s.segments == ["mcp_servers", SERVER_KEY]) {
        let cmd = stmts.iter().find_map(|st| {
            (st.start > sec.start && st.start < sec.end && st.lhs_segs == ["command"])
                .then(|| parse_toml_str(st.rhs_raw.trim()))?
        });
        return (true, cmd);
    }

    for st in stmts.iter().filter(|s| !s.is_array_section) {
        let fk = st.full_key();
        if fk == ["mcp_servers", SERVER_KEY] {
            let cmd = parse_inline_table(&st.rhs_raw).ok().and_then(|entries| {
                entries.into_iter().find_map(|(k, _, v)| (k == ["command"]).then(|| parse_toml_str(v.trim()))?)
            });
            return (true, cmd);
        }
        if fk == ["mcp_servers"] && st.rhs_raw.trim_start().starts_with('{') {
            if let Ok(entries) = parse_inline_table(&st.rhs_raw) {
                if let Some((_, _, v)) = entries.iter().find(|(k, _, _)| k.as_slice() == [SERVER_KEY]) {
                    let cmd = parse_inline_table(v).ok().and_then(|inner| {
                        inner.into_iter().find_map(|(k, _, iv)| (k == ["command"]).then(|| parse_toml_str(iv.trim()))?)
                    });
                    return (true, cmd);
                }
                let dotted_inner: Vec<_> = entries
                    .iter()
                    .filter(|(k, _, _)| k.len() >= 2 && k[0] == SERVER_KEY)
                    .collect();
                if !dotted_inner.is_empty() {
                    let cmd = dotted_inner.iter().find_map(|(k, _, v)| {
                        (k.as_slice() == [SERVER_KEY, "command"]).then(|| parse_toml_str(v.trim()))?
                    });
                    return (true, cmd);
                }
            }
        }
    }

    let dotted: Vec<&TomlStmt> = stmts
        .iter()
        .filter(|s| !s.is_array_section && (s.section.is_empty() || s.section == ["mcp_servers"]))
        .filter(|s| {
            let fk = s.full_key();
            fk.len() >= 3 && fk[0] == "mcp_servers" && fk[1] == SERVER_KEY
        })
        .collect();
    if !dotted.is_empty() {
        let cmd = dotted.iter().find_map(|st| {
            (st.full_key() == ["mcp_servers", SERVER_KEY, "command"]).then(|| parse_toml_str(st.rhs_raw.trim()))?
        });
        return (true, cmd);
    }

    (false, None)
}

fn toml_basic_string(value: &str) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| {
        let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    })
}

fn upsert_codex_section(content: &str, bin: &str) -> Result<String, CommandError> {
    let escaped = toml_basic_string(bin);
    let args_val = format!("[\"{SERVE_ARG}\"]");
    let block = format!("[mcp_servers.{SERVER_KEY}]\ncommand = {escaped}\nargs = {args_val}\n");
    if content.trim().is_empty() { return Ok(block); }

    let lines: Vec<&str> = content.split_inclusive('\n').collect();
    let (sections, stmts) = parse_toml_document(&lines).map_err(|e| {
        CommandError::msg(format!("Конфиг Codex содержит некорректный TOML: {e}"))
    })?;

    // 1. Existing [mcp_servers.antidebrowser] table section(s): preserve unrelated keys/comments.
    let target_secs: Vec<&TomlSection> = sections
        .iter()
        .filter(|s| !s.is_array && s.segments == ["mcp_servers", SERVER_KEY])
        .collect();
    if !target_secs.is_empty() {
        let first = target_secs[0];
        let sec_stmts: Vec<&TomlStmt> = stmts
            .iter()
            .filter(|st| st.start > first.start && st.start < first.end)
            .collect();
        let cmd_stmt = sec_stmts.iter().find(|st| st.lhs_segs == ["command"]).copied();
        let args_stmt = sec_stmts.iter().find(|st| st.lhs_segs == ["args"]).copied();

        let mut updated_sec = String::new();
        updated_sec.push_str(lines[first.start]);
        if !updated_sec.ends_with('\n') { updated_sec.push('\n'); }
        let mut i = first.start + 1;
        while i < first.body_end {
            if let Some(cs) = cmd_stmt.filter(|s| s.start == i) {
                updated_sec.push_str(&format!("command = {escaped}\n"));
                i = cs.end;
            } else if let Some(as_) = args_stmt.filter(|s| s.start == i) {
                updated_sec.push_str(&format!("args = {args_val}\n"));
                i = as_.end;
            } else {
                updated_sec.push_str(lines[i]);
                i += 1;
            }
        }
        if !updated_sec.ends_with('\n') { updated_sec.push('\n'); }
        if cmd_stmt.is_none() { updated_sec.push_str(&format!("command = {escaped}\n")); }
        if args_stmt.is_none() { updated_sec.push_str(&format!("args = {args_val}\n")); }

        let (mut out, mut cursor) = (String::with_capacity(content.len() + block.len()), 0);
        for (idx, sec) in target_secs.iter().enumerate() {
            out.extend(lines[cursor..sec.start].iter().copied());
            if idx == 0 {
                out.push_str(&updated_sec);
                cursor = sec.body_end;
            } else {
                cursor = sec.body_end + usize::from(lines.get(sec.body_end).is_some_and(|l| l.trim().is_empty()));
            }
        }
        out.extend(lines[cursor..].iter().copied());
        return Ok(out);
    }

    // 2. Existing inline table `mcp_servers.antidebrowser = { ... }` or `[mcp_servers]\nantidebrowser = { ... }`.
    if let Some(st) = stmts.iter().find(|s| !s.is_array_section && s.full_key() == ["mcp_servers", SERVER_KEY]) {
        let updated_inline = update_inline_server_table(&st.rhs_raw, &escaped, &args_val)
            .map_err(|e| CommandError::msg(format!("Некорректная inline-таблица mcp_servers.{SERVER_KEY}: {e}")))?;
        return Ok(replace_line_span(&lines, st.start, st.end, &format!("{} = {updated_inline}\n", st.lhs_raw)));
    }

    // 3. Existing outer inline table `mcp_servers = { antidebrowser = { ... }, ... }`
    //    or dotted entries inside it `mcp_servers = { antidebrowser.command = "...", antidebrowser.args = [] }`.
    if let Some(st) = stmts.iter().find(|s| !s.is_array_section && s.full_key() == ["mcp_servers"] && s.rhs_raw.trim_start().starts_with('{')) {
        let entries = parse_inline_table(&st.rhs_raw)
            .map_err(|e| CommandError::msg(format!("Некорректная inline-таблица mcp_servers: {e}")))?;
        let mut dotted_extras = Vec::new();
        for (k, _, v) in &entries {
            if k.len() >= 2 && k[0] == SERVER_KEY && k.as_slice() != [SERVER_KEY, "command"] && k.as_slice() != [SERVER_KEY, "args"] {
                dotted_extras.push(format!("{} = {v}", format_toml_key_segs(&k[1..])));
            }
        }
        let mut found = false;
        let mut rebuilt = Vec::with_capacity(entries.len() + 1);
        for (k, raw_k, v) in entries {
            if k == [SERVER_KEY] {
                let inner = update_inline_server_table(&v, &escaped, &args_val)
                    .map_err(|e| CommandError::msg(format!("Некорректная inline-таблица mcp_servers.{SERVER_KEY}: {e}")))?;
                rebuilt.push(format!("{raw_k} = {inner}"));
                found = true;
            } else if k.len() >= 2 && k[0] == SERVER_KEY {
                if !found {
                    let mut inner_parts = Vec::with_capacity(2 + dotted_extras.len());
                    inner_parts.push(format!("command = {escaped}"));
                    inner_parts.push(format!("args = {args_val}"));
                    inner_parts.extend(dotted_extras.iter().cloned());
                    rebuilt.push(format!("{SERVER_KEY} = {{ {} }}", inner_parts.join(", ")));
                    found = true;
                }
            } else {
                rebuilt.push(format!("{raw_k} = {v}"));
            }
        }
        if !found {
            rebuilt.push(format!("{SERVER_KEY} = {{ command = {escaped}, args = {args_val} }}"));
        }
        let replacement = format!("{} = {{ {} }}\n", st.lhs_raw, rebuilt.join(", "));
        return Ok(replace_line_span(&lines, st.start, st.end, &replacement));
    }

    // 4. Existing dotted keys at root (`mcp_servers.antidebrowser.*`) or under `[mcp_servers]` (`antidebrowser.*`).
    let dotted: Vec<&TomlStmt> = stmts
        .iter()
        .filter(|s| !s.is_array_section && (s.section.is_empty() || s.section == ["mcp_servers"]))
        .filter(|s| {
            let fk = s.full_key();
            fk.len() >= 3 && fk[0] == "mcp_servers" && fk[1] == SERVER_KEY
        })
        .collect();
    if !dotted.is_empty() {
        let prefix = if dotted[0].section.is_empty() {
            format!("mcp_servers.{SERVER_KEY}.")
        } else if dotted[0].section == ["mcp_servers"] {
            format!("{SERVER_KEY}.")
        } else {
            return Err(CommandError::msg("Неподдерживаемое расположение ключей mcp_servers.antidebrowser в TOML"));
        };
        let cmd_stmt = dotted.iter().find(|s| s.full_key() == ["mcp_servers", SERVER_KEY, "command"]).copied();
        let args_stmt = dotted.iter().find(|s| s.full_key() == ["mcp_servers", SERVER_KEY, "args"]).copied();
        let last_end = dotted.iter().map(|s| s.end).max().unwrap_or(0);

        let mut out = String::with_capacity(content.len() + block.len());
        let mut i = 0;
        let mut inserted_missing = false;
        while i < lines.len() {
            if let Some(cs) = cmd_stmt.filter(|s| s.start == i) {
                out.push_str(&format!("{prefix}command = {escaped}\n"));
                i = cs.end;
            } else if let Some(as_) = args_stmt.filter(|s| s.start == i) {
                out.push_str(&format!("{prefix}args = {args_val}\n"));
                i = as_.end;
            } else {
                out.push_str(lines[i]);
                i += 1;
            }
            if !inserted_missing && i == last_end {
                if !out.ends_with('\n') { out.push('\n'); }
                if cmd_stmt.is_none() { out.push_str(&format!("{prefix}command = {escaped}\n")); }
                if args_stmt.is_none() { out.push_str(&format!("{prefix}args = {args_val}\n")); }
                inserted_missing = true;
            }
        }
        return Ok(out);
    }

    // 5. Not present anywhere: append a clean [mcp_servers.antidebrowser] section.
    let sep = if content.ends_with("\n\n") { "" } else if content.ends_with('\n') { "\n" } else { "\n\n" };
    Ok(format!("{content}{sep}{block}"))
}

fn remove_codex_section(content: &str) -> Result<Option<String>, CommandError> {
    let lines: Vec<&str> = content.split_inclusive('\n').collect();
    let (sections, stmts) = parse_toml_document(&lines).map_err(|e| {
        CommandError::msg(format!("Конфиг Codex содержит некорректный TOML: {e}"))
    })?;

    let sec_ranges: Vec<(usize, usize)> = sections
        .iter()
        .filter(|s| !s.is_array && s.segments.len() >= 2 && s.segments[0] == "mcp_servers" && s.segments[1] == SERVER_KEY)
        .map(|s| (s.start, s.body_end))
        .collect();

    let stmt_ranges: Vec<(usize, usize)> = stmts
        .iter()
        .filter(|s| !s.is_array_section)
        .filter(|s| {
            let fk = s.full_key();
            fk.len() >= 2 && fk[0] == "mcp_servers" && fk[1] == SERVER_KEY
        })
        .map(|s| (s.start, s.end))
        .collect();

    let mut outer_inline_replace: Option<(usize, usize, String)> = None;
    for st in stmts.iter().filter(|s| !s.is_array_section && s.full_key() == ["mcp_servers"] && s.rhs_raw.trim_start().starts_with('{')) {
        if let Ok(entries) = parse_inline_table(&st.rhs_raw) {
            let filtered: Vec<String> = entries
                .iter()
                .filter(|(k, _, _)| k.first().map(String::as_str) != Some(SERVER_KEY))
                .map(|(_, raw_k, v)| format!("{raw_k} = {v}"))
                .collect();
            if filtered.len() != entries.len() {
                let repl = if filtered.is_empty() {
                    format!("{} = {{}}\n", st.lhs_raw)
                } else {
                    format!("{} = {{ {} }}\n", st.lhs_raw, filtered.join(", "))
                };
                outer_inline_replace = Some((st.start, st.end, repl));
                break;
            }
        }
    }

    if sec_ranges.is_empty() && stmt_ranges.is_empty() && outer_inline_replace.is_none() {
        return Ok(None);
    }

    let mut keep = vec![true; lines.len()];
    for (start, body_end) in sec_ranges {
        keep[start..body_end].fill(false);
        if body_end < lines.len() && lines[body_end].trim().is_empty() {
            keep[body_end] = false;
        } else if body_end == lines.len() && start > 0 && lines[start - 1].trim().is_empty() {
            keep[start - 1] = false;
        }
    }
    for (start, end) in stmt_ranges {
        keep[start..end].fill(false);
    }

    let mut out = String::with_capacity(content.len());
    let mut i = 0;
    while i < lines.len() {
        if let Some((rs, re, ref repl)) = outer_inline_replace {
            if i == rs {
                out.push_str(repl);
                i = re;
                continue;
            }
        }
        if keep[i] {
            out.push_str(lines[i]);
        }
        i += 1;
    }
    Ok(Some(out))
}

fn replace_line_span(lines: &[&str], start: usize, end: usize, replacement: &str) -> String {
    let mut out = String::new();
    out.extend(lines[..start].iter().copied());
    out.push_str(replacement);
    out.extend(lines[end..].iter().copied());
    out
}

fn parse_toml_document(lines: &[&str]) -> Result<(Vec<TomlSection>, Vec<TomlStmt>), String> {
    let mut headers: Vec<(usize, bool, Vec<String>)> = Vec::new();
    let mut stmts: Vec<TomlStmt> = Vec::new();
    let mut cur_section: Vec<String> = Vec::new();
    let mut cur_is_array = false;
    let (mut ml_basic, mut ml_lit, mut brackets, mut braces) = (false, false, 0isize, 0isize);

    let mut idx = 0;
    while idx < lines.len() {
        let line = lines[idx].trim_end_matches(['\r', '\n']);
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            idx += 1;
            continue;
        }
        if trimmed.starts_with('[') {
            let code = strip_toml_comment_strict(trimmed)?.trim();
            if code.starts_with("[[") && code.ends_with("]]") {
                let segs = parse_dotted_key(code[2..code.len() - 2].trim())
                    .ok_or_else(|| format!("строка {}: некорректный заголовок массива TOML", idx + 1))?;
                cur_section = segs.clone();
                cur_is_array = true;
                headers.push((idx, true, segs));
                idx += 1;
                continue;
            }
            if code.starts_with('[') && code.ends_with(']') {
                let segs = parse_dotted_key(code[1..code.len() - 1].trim())
                    .ok_or_else(|| format!("строка {}: некорректный заголовок секции TOML", idx + 1))?;
                cur_section = segs.clone();
                cur_is_array = false;
                headers.push((idx, false, segs));
                idx += 1;
                continue;
            }
            return Err(format!("строка {}: незакрытый заголовок секции TOML", idx + 1));
        }

        let stmt_start = idx;
        let first_code = scan_toml_line(line, &mut ml_basic, &mut ml_lit, &mut brackets, &mut braces)
            .map_err(|e| format!("строка {}: {e}", idx + 1))?;
        let (lhs_raw, first_rhs) = split_toml_kv(first_code)
            .ok_or_else(|| format!("строка {}: ожидается присваивание `ключ = значение`", idx + 1))?;
        let lhs_segs = parse_dotted_key(lhs_raw.trim())
            .ok_or_else(|| format!("строка {}: некорректный ключ `{}`", idx + 1, lhs_raw.trim()))?;

        let mut rhs_buf = String::from(first_rhs.trim());
        while ml_basic || ml_lit || brackets > 0 || braces > 0 {
            idx += 1;
            if idx >= lines.len() {
                return Err(format!("строка {}: незакрытая строка, массив или таблица", stmt_start + 1));
            }
            let cont = lines[idx].trim_end_matches(['\r', '\n']);
            let cont_code = scan_toml_line(cont, &mut ml_basic, &mut ml_lit, &mut brackets, &mut braces)
                .map_err(|e| format!("строка {}: {e}", idx + 1))?;
            if !rhs_buf.is_empty() { rhs_buf.push('\n'); }
            rhs_buf.push_str(cont_code.trim());
        }
        if rhs_buf.trim().is_empty() {
            return Err(format!("строка {}: пустое значение у ключа `{}`", stmt_start + 1, lhs_raw.trim()));
        }
        stmts.push(TomlStmt {
            section: cur_section.clone(),
            is_array_section: cur_is_array,
            lhs_raw: lhs_raw.trim().to_owned(),
            lhs_segs,
            rhs_raw: rhs_buf.trim().to_owned(),
            start: stmt_start,
            end: idx + 1,
        });
        idx += 1;
    }

    let sections = headers
        .iter()
        .enumerate()
        .map(|(pos, (start, is_array, segs))| {
            let end = headers.get(pos + 1).map_or(lines.len(), |(next, _, _)| *next);
            let mut body_end = end;
            while body_end > start + 1 {
                let t = lines[body_end - 1].trim();
                if t.is_empty() || t.starts_with('#') { body_end -= 1; } else { break; }
            }
            TomlSection { segments: segs.clone(), is_array: *is_array, start: *start, end, body_end }
        })
        .collect();

    Ok((sections, stmts))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TomlNodeKind {
    ExplicitTable,
    HeaderImplicitTable,
    DottedTable,
    InlineTable,
    ArrayTable,
    Value,
}

fn validate_toml_document(content: &str) -> Result<(), String> {
    let lines: Vec<&str> = content.split_inclusive('\n').collect();
    let (sections, stmts) = parse_toml_document(&lines)?;

    let mut nodes: HashMap<Vec<String>, TomlNodeKind> = HashMap::new();
    let mut array_counts: HashMap<Vec<String>, usize> = HashMap::new();
    let mut active_scope: Vec<String> = Vec::new();
    let mut sec_iter = sections.iter().peekable();
    let mut stmt_iter = stmts.iter().peekable();

    let scope_for_header = |segs: &[String], nodes: &HashMap<Vec<String>, TomlNodeKind>, counts: &HashMap<Vec<String>, usize>| -> Vec<String> {
        let mut out = Vec::with_capacity(segs.len() + 2);
        let mut prefix = Vec::with_capacity(segs.len());
        for (idx, seg) in segs.iter().enumerate() {
            prefix.push(seg.clone());
            out.push(seg.clone());
            if idx + 1 < segs.len() && nodes.get(&prefix) == Some(&TomlNodeKind::ArrayTable) {
                let elem = counts.get(&prefix).copied().unwrap_or(0);
                out.push(format!("\0#{elem}"));
            }
        }
        out
    };

    loop {
        let take_sec = match (sec_iter.peek().map(|s| s.start), stmt_iter.peek().map(|s| s.start)) {
            (None, None) => break,
            (Some(ss), Some(st)) => ss < st,
            (Some(_), None) => true,
            (None, Some(_)) => false,
        };
        if take_sec {
            let sec = sec_iter.next().unwrap();
            if sec.is_array {
                for depth in 1..sec.segments.len() {
                    let p = scope_for_header(&sec.segments[..depth], &nodes, &array_counts);
                    match nodes.get(&p) {
                        Some(TomlNodeKind::Value | TomlNodeKind::InlineTable) => {
                            return Err(format!("конфликт типа таблицы в `[[{}]]`", sec.segments.join(".")));
                        }
                        None => { nodes.insert(p, TomlNodeKind::HeaderImplicitTable); }
                        _ => {}
                    }
                }
                let scoped = scope_for_header(&sec.segments, &nodes, &array_counts);
                match nodes.get(&scoped) {
                    None | Some(TomlNodeKind::ArrayTable) => {
                        nodes.insert(scoped.clone(), TomlNodeKind::ArrayTable);
                    }
                    _ => return Err(format!("конфликт заголовка `[[{}]]` с уже определённым ключом", sec.segments.join("."))),
                }
                let elem_idx = array_counts.entry(sec.segments.clone()).and_modify(|c| *c += 1).or_insert(0);
                let mut scope = scoped;
                scope.push(format!("\0#{}", *elem_idx));
                active_scope = scope;
            } else {
                let scoped = scope_for_header(&sec.segments, &nodes, &array_counts);
                for depth in 1..scoped.len() {
                    let p = scoped[..depth].to_vec();
                    if p.last().is_some_and(|s| s.starts_with("\0#")) { continue; }
                    match nodes.get(&p) {
                        Some(TomlNodeKind::Value | TomlNodeKind::InlineTable) => {
                            return Err(format!("конфликт типа таблицы в `[{}]`", sec.segments.join(".")));
                        }
                        None => { nodes.insert(p, TomlNodeKind::HeaderImplicitTable); }
                        _ => {}
                    }
                }
                match nodes.get(&scoped) {
                    None | Some(TomlNodeKind::HeaderImplicitTable) => {
                        nodes.insert(scoped.clone(), TomlNodeKind::ExplicitTable);
                    }
                    Some(_) => {
                        return Err(format!("дублирующаяся или конфликтующая таблица `[{}]`", sec.segments.join(".")));
                    }
                }
                active_scope = scoped;
            }
        } else {
            let st = stmt_iter.next().unwrap();
            let mut key = active_scope.clone();
            for seg in &st.lhs_segs[..st.lhs_segs.len().saturating_sub(1)] {
                key.push(seg.clone());
                match nodes.get(&key) {
                    Some(TomlNodeKind::Value | TomlNodeKind::InlineTable | TomlNodeKind::ArrayTable) => {
                        return Err(format!("строка {}: конфликт пути ключа `{}`", st.start + 1, st.lhs_raw));
                    }
                    None | Some(TomlNodeKind::HeaderImplicitTable) => {
                        nodes.insert(key.clone(), TomlNodeKind::DottedTable);
                    }
                    _ => {}
                }
            }
            key.push(st.lhs_segs.last().cloned().unwrap_or_default());
            if nodes.contains_key(&key) {
                return Err(format!("строка {}: дублирующийся ключ `{}`", st.start + 1, st.lhs_raw));
            }
            if st.rhs_raw.trim_start().starts_with('{') {
                validate_inline_table(&st.rhs_raw)
                    .map_err(|e| format!("строка {}: {e}", st.start + 1))?;
                nodes.insert(key, TomlNodeKind::InlineTable);
            } else {
                nodes.insert(key, TomlNodeKind::Value);
            }
        }
    }
    Ok(())
}

fn format_toml_key_segs(segs: &[String]) -> String {
    segs.iter()
        .map(|seg| {
            if !seg.is_empty() && seg.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-') {
                seg.clone()
            } else {
                toml_basic_string(seg)
            }
        })
        .collect::<Vec<_>>()
        .join(".")
}

fn validate_inline_table(raw: &str) -> Result<(), String> {
    let entries = parse_inline_table(raw)?;
    for (_, _, val) in entries {
        if val.trim_start().starts_with('{') {
            validate_inline_table(&val)?;
        }
    }
    Ok(())
}

fn parse_inline_table(raw: &str) -> Result<Vec<(Vec<String>, String, String)>, String> {
    let trimmed = raw.trim();
    let inner = trimmed
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .ok_or_else(|| "inline-таблица должна начинаться с `{` и заканчиваться `}`".to_owned())?;
    let parts = split_inline_entries(inner)?;
    let mut out = Vec::with_capacity(parts.len());
    // Maps key path -> true if defined as a leaf value/inline table, false if implicit dotted table.
    let mut seen: HashMap<Vec<String>, bool> = HashMap::new();
    for part in parts {
        let (lhs, rhs) = split_toml_kv(part).ok_or_else(|| format!("некорректная запись inline-таблицы: `{part}`"))?;
        let segs = parse_dotted_key(lhs.trim()).ok_or_else(|| format!("некорректный ключ inline-таблицы: `{}`", lhs.trim()))?;
        let val = rhs.trim();
        if val.is_empty() {
            return Err(format!("пустое значение для `{}` в inline-таблице", lhs.trim()));
        }
        for depth in 1..segs.len() {
            let prefix = segs[..depth].to_vec();
            if seen.get(&prefix) == Some(&true) {
                return Err(format!("конфликт префикса ключа `{}` в inline-таблице", lhs.trim()));
            }
            seen.entry(prefix).or_insert(false);
        }
        if seen.insert(segs.clone(), true).is_some() {
            return Err(format!("дублирующийся или конфликтующий ключ `{}` в inline-таблице", lhs.trim()));
        }
        out.push((segs, lhs.trim().to_owned(), val.to_owned()));
    }
    Ok(out)
}

fn update_inline_server_table(raw: &str, bin_escaped: &str, args_val: &str) -> Result<String, String> {
    let entries = parse_inline_table(raw)?;
    let (mut has_cmd, mut has_args) = (false, false);
    let mut rebuilt = Vec::with_capacity(entries.len() + 2);
    for (segs, raw_k, v) in entries {
        if segs == ["command"] {
            rebuilt.push(format!("command = {bin_escaped}"));
            has_cmd = true;
        } else if segs == ["args"] {
            rebuilt.push(format!("args = {args_val}"));
            has_args = true;
        } else {
            rebuilt.push(format!("{raw_k} = {v}"));
        }
    }
    if !has_cmd { rebuilt.push(format!("command = {bin_escaped}")); }
    if !has_args { rebuilt.push(format!("args = {args_val}")); }
    Ok(format!("{{ {} }}", rebuilt.join(", ")))
}

fn split_inline_entries(inner: &str) -> Result<Vec<&str>, String> {
    let (b, mut i, mut start) = (inner.as_bytes(), 0, 0);
    let (mut basic, mut lit, mut brackets, mut braces) = (false, false, 0isize, 0isize);
    let mut out = Vec::new();
    while i < b.len() {
        if basic {
            if b[i] == b'\\' { i += 2; continue; }
            if b[i] == b'"' { basic = false; }
        } else if lit {
            if b[i] == b'\'' { lit = false; }
        } else {
            match b[i] {
                b'"' => basic = true,
                b'\'' => lit = true,
                b'[' => brackets += 1,
                b']' => { brackets -= 1; if brackets < 0 { return Err("лишняя закрывающая `]` в inline-таблице".into()); } }
                b'{' => braces += 1,
                b'}' => { braces -= 1; if braces < 0 { return Err("лишняя закрывающая `}` в inline-таблице".into()); } }
                b',' if brackets == 0 && braces == 0 => {
                    let seg = inner[start..i].trim();
                    if !seg.is_empty() { out.push(seg); }
                    start = i + 1;
                }
                _ => {}
            }
        }
        i += 1;
    }
    if basic || lit || brackets != 0 || braces != 0 {
        return Err("незакрытая строка, массив или вложенная таблица внутри `{ ... }`".into());
    }
    let tail = inner[start..].trim();
    if !tail.is_empty() { out.push(tail); }
    Ok(out)
}

fn split_toml_kv(code: &str) -> Option<(&str, &str)> {
    let (b, mut i, mut basic, mut lit) = (code.as_bytes(), 0, false, false);
    while i < b.len() {
        if basic {
            if b[i] == b'\\' { i += 2; continue; }
            if b[i] == b'"' { basic = false; }
        } else if lit {
            if b[i] == b'\'' { lit = false; }
        } else {
            match b[i] {
                b'"' => basic = true,
                b'\'' => lit = true,
                b'=' => return Some((&code[..i], &code[i + 1..])),
                _ => {}
            }
        }
        i += 1;
    }
    None
}

/// Scans one TOML line, updating multiline string / bracket / brace state and returning the slice before any `#` comment.
fn scan_toml_line<'a>(
    line: &'a str,
    ml_basic: &mut bool,
    ml_lit: &mut bool,
    brackets: &mut isize,
    braces: &mut isize,
) -> Result<&'a str, String> {
    let (b, mut i, mut basic, mut lit) = (line.as_bytes(), 0, false, false);
    while i < b.len() {
        if *ml_basic {
            if b[i] == b'\\' { i += 2; continue; }
            if b[i..].starts_with(b"\"\"\"") { *ml_basic = false; i += 3; continue; }
        } else if *ml_lit {
            if b[i..].starts_with(b"'''") { *ml_lit = false; i += 3; continue; }
        } else if basic {
            if b[i] == b'\\' {
                if i + 1 >= b.len() { return Err("незавершённая escape-последовательность".into()); }
                i += 2;
                continue;
            }
            if b[i] == b'"' { basic = false; }
        } else if lit {
            if b[i] == b'\'' { lit = false; }
        } else {
            match b[i] {
                b'#' => return Ok(&line[..i]),
                b'"' if b[i..].starts_with(b"\"\"\"") => { *ml_basic = true; i += 3; continue; }
                b'\'' if b[i..].starts_with(b"'''") => { *ml_lit = true; i += 3; continue; }
                b'"' => basic = true,
                b'\'' => lit = true,
                b'[' => *brackets += 1,
                b']' => { *brackets -= 1; if *brackets < 0 { return Err("лишняя закрывающая `]`".into()); } }
                b'{' => *braces += 1,
                b'}' => { *braces -= 1; if *braces < 0 { return Err("лишняя закрывающая `}`".into()); } }
                _ => {}
            }
        }
        i += 1;
    }
    if basic || lit {
        return Err("незакрытая строковая константа".into());
    }
    Ok(line)
}

fn strip_toml_comment_strict(line: &str) -> Result<&str, String> {
    let (mut ml_b, mut ml_l, mut br, mut bc) = (false, false, 0, 0);
    scan_toml_line(line, &mut ml_b, &mut ml_l, &mut br, &mut bc)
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
            if raw.is_empty() || !raw.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-') {
                return None;
            }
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

/// Resolves `path` through symlinks so atomic replacement updates the target file and preserves dotfiles symlinks.
fn resolve_write_target(path: &Path) -> Result<PathBuf, CommandError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(path.to_path_buf()),
        Err(e) => {
            return Err(CommandError::msg(format!(
                "Не удалось проверить файл конфига {}: {e}",
                path.display()
            )));
        }
    };
    if !meta.file_type().is_symlink() {
        return Ok(path.to_path_buf());
    }
    match fs::canonicalize(path) {
        Ok(resolved) => Ok(resolved),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut current = path.to_path_buf();
            for _ in 0..40 {
                match fs::symlink_metadata(&current) {
                    Ok(m) if m.file_type().is_symlink() => {
                        let link_target = fs::read_link(&current).map_err(|err| {
                            CommandError::msg(format!(
                                "Не удалось прочитать симлинк {}: {err}",
                                current.display()
                            ))
                        })?;
                        current = if link_target.is_absolute() {
                            link_target
                        } else {
                            current.parent().unwrap_or_else(|| Path::new(".")).join(link_target)
                        };
                    }
                    Ok(_) => return Ok(current),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(current),
                    Err(err) => {
                        return Err(CommandError::msg(format!(
                            "Не удалось разрешить симлинк {}: {err}",
                            current.display()
                        )));
                    }
                }
            }
            Err(CommandError::msg(format!(
                "Обнаружен цикл симлинков для {}",
                path.display()
            )))
        }
        Err(e) => Err(CommandError::msg(format!(
            "Не удалось разрешить симлинк {}: {e}",
            path.display()
        ))),
    }
}

#[cfg(any(windows, test))]
fn replace_file_via_backup(tmp_path: &Path, target: &Path) -> std::io::Result<()> {
    let file_name = target.file_name().and_then(|n| n.to_str()).unwrap_or("config");
    let pid = std::process::id();
    let suffix: u64 = rand::random();
    let backup_path = target.with_file_name(format!(".{file_name}.bak.{pid}.{suffix:016x}"));
    fs::rename(target, &backup_path)?;
    match fs::rename(tmp_path, target) {
        Ok(()) => {
            let _ = fs::remove_file(&backup_path);
            Ok(())
        }
        Err(err) => {
            let _ = fs::rename(&backup_path, target);
            Err(err)
        }
    }
}

fn replace_file_atomic(tmp_path: &Path, target: &Path) -> std::io::Result<()> {
    match fs::rename(tmp_path, target) {
        Ok(()) => Ok(()),
        #[cfg(windows)]
        Err(_) if target.exists() => replace_file_via_backup(tmp_path, target),
        Err(err) => Err(err),
    }
}

/// Atomically writes `bytes` to `path` (following symlinks to preserve dotfiles links)
/// with the target Unix mode applied BEFORE `rename` (no `0644` window).
fn write_atomic_preserving_mode(path: &Path, bytes: &[u8], default_mode: Option<u32>) -> Result<(), CommandError> {
    let target = resolve_write_target(path)?;
    let target = target.as_path();
    let parent = target.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|e| CommandError::msg(format!("Не удалось создать папку {}: {e}", parent.display())))?;

    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(target).ok().map(|m| m.permissions().mode() & 0o777).or(default_mode)
    };
    #[cfg(not(unix))]
    let _ = default_mode;

    let file_name = target.file_name().and_then(|n| n.to_str()).unwrap_or("config");
    let pid = std::process::id();
    let mut attempt = 0u32;
    let (tmp_path, mut file) = loop {
        let suffix: u64 = rand::random();
        let candidate = parent.join(format!(".{file_name}.tmp.{pid}.{suffix:016x}"));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode.unwrap_or(0o600));
        }
        match opts.open(&candidate) {
            Ok(f) => break (candidate, f),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempt < 8 => {
                attempt += 1;
                continue;
            }
            Err(e) => {
                return Err(CommandError::msg(format!("Не удалось создать временный файл для {}: {e}", target.display())));
            }
        }
    };

    let write_res = (|| -> std::io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        #[cfg(unix)]
        if let Some(m) = mode {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(m))?;
        }
        Ok(())
    })();

    drop(file);

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(CommandError::msg(format!("Не удалось безопасно сохранить конфиг {}: {e}", target.display())));
    }

    if let Err(e) = replace_file_atomic(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CommandError::msg(format!("Не удалось обновить конфиг {}: {e}", target.display())));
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
        let original = "# Top\nmodel = \"gpt-5.4\"\n\n# AliasMode\n[mcp_servers.aliasmode]\ncommand = \"/usr/local/bin/aliasmode\"\nargs = [\n  \"serve\",\n  \"--quiet\"\n]\n\n[projects.\"/Volumes/Work/Test\"]\ntrust_level = \"trusted\"\n";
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
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(&st.config_path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "new config for {id} must have 0600 mode");
            }
        }
        assert!(get_clients_status(&home.0, TEST_BIN).iter().all(|s| s.installed && s.command_matches));
        assert!(install_for_client("vscode", &home.0, TEST_BIN).unwrap_err().into_string().contains("Неизвестный MCP-клиент"));
    }

    #[test]
    fn json_clients_preserve_existing_custom_fields_on_update() {
        let home = TempHome::new("json-preserve");

        let claude_cfg = home.0.join(".claude.json");
        fs::write(&claude_cfg, serde_json::to_string_pretty(&json!({
            "mcpServers": {
                "antidebrowser": {
                    "command": "/old/bin",
                    "args": ["--legacy"],
                    "env": { "CUSTOM_TOKEN": "keep-me" },
                    "timeout": 45000,
                    "disabled": true
                }
            }
        })).unwrap()).unwrap();
        let st = install_for_client("claude", &home.0, TEST_BIN).unwrap();
        assert!(st.installed && st.command_matches);
        let parsed: Value = serde_json::from_str(&fs::read_to_string(&claude_cfg).unwrap()).unwrap();
        let entry = &parsed["mcpServers"]["antidebrowser"];
        assert_eq!(entry["command"], json!(TEST_BIN));
        assert_eq!(entry["args"], json!(["serve"]));
        assert_eq!(entry["type"], json!("stdio"));
        assert_eq!(entry["env"], json!({ "CUSTOM_TOKEN": "keep-me" }));
        assert_eq!(entry["timeout"], json!(45000));
        assert_eq!(entry["disabled"], json!(true));

        let ag_cfg = home.0.join(".gemini/config/mcp_config.json");
        fs::create_dir_all(ag_cfg.parent().unwrap()).unwrap();
        fs::write(&ag_cfg, serde_json::to_string_pretty(&json!({
            "mcpServers": {
                "antidebrowser": {
                    "command": "/old/ag",
                    "args": [],
                    "env": { "FOO": "bar" },
                    "timeout": 15,
                    "disabled": false
                }
            }
        })).unwrap()).unwrap();
        let st = install_for_client("antigravity", &home.0, TEST_BIN).unwrap();
        assert!(st.installed && st.command_matches);
        let parsed: Value = serde_json::from_str(&fs::read_to_string(&ag_cfg).unwrap()).unwrap();
        let entry = &parsed["mcpServers"]["antidebrowser"];
        assert_eq!(entry["command"], json!(TEST_BIN));
        assert_eq!(entry["args"], json!(["serve"]));
        assert!(entry.get("type").is_none());
        assert_eq!(entry["env"], json!({ "FOO": "bar" }));
        assert_eq!(entry["timeout"], json!(15));
        assert_eq!(entry["disabled"], json!(false));
    }

    #[test]
    fn codex_toml_preserves_custom_keys_in_section() {
        let home = TempHome::new("codex-preserve");
        let cfg = home.0.join(".codex/config.toml");
        fs::create_dir_all(cfg.parent().unwrap()).unwrap();
        let original = "\
model = \"gpt-5.4\"

[mcp_servers.antidebrowser]
# User comment
command = \"/old/antidebrowser-mcp\"
args = [
  \"old\",
  \"--flag\"
]
startup_timeout_sec = 45
tool_timeout_sec = 90
enabled = false

[mcp_servers.antidebrowser.env]
FOO = \"bar\"

[mcp_servers.aliasmode]
command = \"/usr/local/bin/aliasmode\"
args = [\"serve\"]
";
        fs::write(&cfg, original).unwrap();
        let st = install_for_client("codex", &home.0, TEST_BIN).unwrap();
        assert!(st.installed && st.command_matches);
        let raw = fs::read_to_string(&cfg).unwrap();
        assert_eq!(raw.matches("[mcp_servers.antidebrowser]").count(), 1);
        assert!(raw.contains(&format!("command = \"{TEST_BIN}\"")));
        assert!(raw.contains("args = [\"serve\"]"));
        assert!(raw.contains("startup_timeout_sec = 45"));
        assert!(raw.contains("tool_timeout_sec = 90"));
        assert!(raw.contains("enabled = false"));
        assert!(raw.contains("[mcp_servers.antidebrowser.env]\nFOO = \"bar\""));
        assert!(!raw.contains("--flag"));
    }

    #[test]
    fn codex_toml_handles_dotted_keys_and_inline_tables_without_duplicates() {
        let home = TempHome::new("codex-dotted-inline");
        let cfg = home.0.join(".codex/config.toml");
        fs::create_dir_all(cfg.parent().unwrap()).unwrap();

        // Case 1: dotted keys at root
        fs::write(&cfg, "model = \"gpt-5.4\"\nmcp_servers.antidebrowser.command = \"/old/bin\"\nmcp_servers.antidebrowser.startup_timeout_sec = 30\n").unwrap();
        let before = get_clients_status(&home.0, TEST_BIN).into_iter().find(|c| c.id == "codex").unwrap();
        assert!(before.installed && !before.command_matches && before.current_command.as_deref() == Some("/old/bin"));
        let st = install_for_client("codex", &home.0, TEST_BIN).unwrap();
        assert!(st.installed && st.command_matches);
        let raw = fs::read_to_string(&cfg).unwrap();
        assert!(!raw.contains("[mcp_servers.antidebrowser]"), "must not create duplicate section:\n{raw}");
        assert!(raw.contains(&format!("mcp_servers.antidebrowser.command = \"{TEST_BIN}\"")));
        assert!(raw.contains("mcp_servers.antidebrowser.args = [\"serve\"]"));
        assert!(raw.contains("mcp_servers.antidebrowser.startup_timeout_sec = 30"));
        assert!(!uninstall_for_client("codex", &home.0, TEST_BIN).unwrap().installed);
        assert_eq!(fs::read_to_string(&cfg).unwrap(), "model = \"gpt-5.4\"\n");

        // Case 2: dotted keys under [mcp_servers]
        fs::write(&cfg, "[mcp_servers]\naliasmode.command = \"/a\"\nantidebrowser.command = \"/old/bin\"\nantidebrowser.args = [\"x\"]\nantidebrowser.startup_timeout_sec = 25\n").unwrap();
        let before = get_clients_status(&home.0, TEST_BIN).into_iter().find(|c| c.id == "codex").unwrap();
        assert!(before.installed && before.current_command.as_deref() == Some("/old/bin"));
        let st = install_for_client("codex", &home.0, TEST_BIN).unwrap();
        assert!(st.installed && st.command_matches);
        let raw = fs::read_to_string(&cfg).unwrap();
        assert!(!raw.contains("[mcp_servers.antidebrowser]"), "must not create duplicate section:\n{raw}");
        assert!(raw.contains(&format!("antidebrowser.command = \"{TEST_BIN}\"")));
        assert!(raw.contains("antidebrowser.args = [\"serve\"]"));
        assert!(raw.contains("antidebrowser.startup_timeout_sec = 25"));
        assert!(raw.contains("aliasmode.command = \"/a\""));
        assert!(!uninstall_for_client("codex", &home.0, TEST_BIN).unwrap().installed);
        assert_eq!(fs::read_to_string(&cfg).unwrap(), "[mcp_servers]\naliasmode.command = \"/a\"\n");

        // Case 3: inline table at root
        fs::write(&cfg, "mcp_servers.antidebrowser = { command = \"/old/bin\", args = [], startup_timeout_sec = 20, env = { K = \"V\" } }\n").unwrap();
        let before = get_clients_status(&home.0, TEST_BIN).into_iter().find(|c| c.id == "codex").unwrap();
        assert!(before.installed && before.current_command.as_deref() == Some("/old/bin"));
        let st = install_for_client("codex", &home.0, TEST_BIN).unwrap();
        assert!(st.installed && st.command_matches);
        let raw = fs::read_to_string(&cfg).unwrap();
        assert!(!raw.contains("[mcp_servers.antidebrowser]"), "must not create duplicate section:\n{raw}");
        assert!(raw.contains("startup_timeout_sec = 20"));
        assert!(raw.contains("env = { K = \"V\" }"));
        assert!(raw.contains(&format!("command = \"{TEST_BIN}\"")));
        assert!(raw.contains("args = [\"serve\"]"));
        assert!(!uninstall_for_client("codex", &home.0, TEST_BIN).unwrap().installed);
        assert!(fs::read_to_string(&cfg).unwrap().trim().is_empty());

        // Case 4: inline table under [mcp_servers]
        fs::write(&cfg, "[mcp_servers]\nantidebrowser = { command = \"/old/bin\", startup_timeout_sec = 15 }\naliasmode = { command = \"/a\", args = [\"serve\"] }\n").unwrap();
        let before = get_clients_status(&home.0, TEST_BIN).into_iter().find(|c| c.id == "codex").unwrap();
        assert!(before.installed && before.current_command.as_deref() == Some("/old/bin"));
        let st = install_for_client("codex", &home.0, TEST_BIN).unwrap();
        assert!(st.installed && st.command_matches);
        let raw = fs::read_to_string(&cfg).unwrap();
        assert!(!raw.contains("[mcp_servers.antidebrowser]"), "must not create duplicate section:\n{raw}");
        assert!(raw.contains("startup_timeout_sec = 15"));
        assert!(raw.contains("aliasmode = { command = \"/a\", args = [\"serve\"] }"));
        assert!(!uninstall_for_client("codex", &home.0, TEST_BIN).unwrap().installed);
        assert_eq!(fs::read_to_string(&cfg).unwrap(), "[mcp_servers]\naliasmode = { command = \"/a\", args = [\"serve\"] }\n");
    }

    #[test]
    fn fresh_json_configs_get_0600_mode_and_invalid_toml_is_rejected() {
        let home = TempHome::new("mode-and-toml-valid");
        for (id, rel) in [("claude", ".claude.json"), ("antigravity", ".gemini/config/mcp_config.json")] {
            install_for_client(id, &home.0, TEST_BIN).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(home.0.join(rel)).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "client={id} expected 0600, got {mode:o}");
            }
        }
        let codex_cfg = home.0.join(".codex/config.toml");
        fs::create_dir_all(codex_cfg.parent().unwrap()).unwrap();
        let broken = "[mcp_servers.other]\nargs = [\"unclosed\"\n";
        fs::write(&codex_cfg, broken).unwrap();
        assert!(install_for_client("codex", &home.0, TEST_BIN).is_err());
        assert_eq!(fs::read_to_string(&codex_cfg).unwrap(), broken);

        // Validator rejects duplicate tables and dotted-key + table header conflicts
        assert!(validate_toml_document("[mcp_servers.a]\ncommand = \"x\"\n[mcp_servers.a]\nargs = []\n").is_err());
        assert!(validate_toml_document("mcp_servers.a.command = \"x\"\n[mcp_servers.a]\nargs = []\n").is_err());
        assert!(validate_toml_document("mcp_servers.a = { command = \"x\" }\n[mcp_servers.a]\nargs = []\n").is_err());

        // Subtable-only [mcp_servers.antidebrowser.env] appends [mcp_servers.antidebrowser] cleanly
        fs::write(&codex_cfg, "[mcp_servers.antidebrowser.env]\nFOO = \"bar\"\n").unwrap();
        let st = install_for_client("codex", &home.0, TEST_BIN).unwrap();
        assert!(st.installed && st.command_matches);
        let raw = fs::read_to_string(&codex_cfg).unwrap();
        assert!(raw.contains("[mcp_servers.antidebrowser.env]\nFOO = \"bar\""));
        assert!(raw.contains(&format!("[mcp_servers.antidebrowser]\ncommand = \"{TEST_BIN}\"\nargs = [\"serve\"]\n")));

        // Outer inline table mcp_servers = { antidebrowser = { ... }, aliasmode = { ... } }
        fs::write(&codex_cfg, "mcp_servers = { antidebrowser = { command = \"/old\", timeout = 10 }, aliasmode = { command = \"/a\" } }\n").unwrap();
        let st = install_for_client("codex", &home.0, TEST_BIN).unwrap();
        assert!(st.installed && st.command_matches);
        let raw = fs::read_to_string(&codex_cfg).unwrap();
        assert!(!raw.contains("[mcp_servers.antidebrowser]"));
        assert!(raw.contains("timeout = 10") && raw.contains("aliasmode = { command = \"/a\" }"));
        assert!(!uninstall_for_client("codex", &home.0, TEST_BIN).unwrap().installed);
        assert_eq!(fs::read_to_string(&codex_cfg).unwrap(), "mcp_servers = { aliasmode = { command = \"/a\" } }\n");
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_preserved_across_json_and_toml_install_and_uninstall() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let home = TempHome::new("symlinks");
        let dotfiles = home.0.join("dotfiles");
        fs::create_dir_all(&dotfiles).unwrap();

        // 1. Existing target file for Claude JSON symlink
        let claude_target = dotfiles.join("claude.json");
        fs::write(&claude_target, serde_json::to_string_pretty(&json!({
            "mcpServers": { "aliasmode": { "command": "/usr/local/bin/aliasmode", "args": ["serve"] } }
        })).unwrap()).unwrap();
        fs::set_permissions(&claude_target, fs::Permissions::from_mode(0o600)).unwrap();
        let claude_link = home.0.join(".claude.json");
        symlink(&claude_target, &claude_link).unwrap();

        let st = install_for_client("claude", &home.0, TEST_BIN).unwrap();
        assert!(st.installed && st.command_matches);
        assert!(fs::symlink_metadata(&claude_link).unwrap().file_type().is_symlink(), ".claude.json symlink must be preserved");
        assert_eq!(fs::read_link(&claude_link).unwrap(), claude_target);
        assert_eq!(fs::metadata(&claude_target).unwrap().permissions().mode() & 0o777, 0o600);
        let target_json: Value = serde_json::from_str(&fs::read_to_string(&claude_target).unwrap()).unwrap();
        assert_eq!(target_json["mcpServers"]["antidebrowser"]["command"], json!(TEST_BIN));
        assert_eq!(target_json["mcpServers"]["antidebrowser"]["args"], json!(["serve"]));

        let st = uninstall_for_client("claude", &home.0, TEST_BIN).unwrap();
        assert!(!st.installed);
        assert!(fs::symlink_metadata(&claude_link).unwrap().file_type().is_symlink(), ".claude.json symlink must remain after uninstall");
        let target_json: Value = serde_json::from_str(&fs::read_to_string(&claude_target).unwrap()).unwrap();
        assert!(target_json["mcpServers"].get("antidebrowser").is_none());

        // 2. Dangling target for Codex TOML symlink (target file does not exist yet)
        let codex_dir = home.0.join(".codex");
        fs::create_dir_all(&codex_dir).unwrap();
        let codex_target = dotfiles.join("nested/codex-config.toml");
        let codex_link = codex_dir.join("config.toml");
        symlink(&codex_target, &codex_link).unwrap();

        let st = install_for_client("codex", &home.0, TEST_BIN).unwrap();
        assert!(st.installed && st.command_matches);
        assert!(fs::symlink_metadata(&codex_link).unwrap().file_type().is_symlink(), "codex config.toml symlink must be preserved");
        assert_eq!(fs::read_link(&codex_link).unwrap(), codex_target);
        assert!(codex_target.is_file());
        assert!(fs::read_to_string(&codex_target).unwrap().contains(&format!("command = \"{TEST_BIN}\"")));
    }

    #[test]
    fn codex_toml_outer_inline_table_dotted_keys_and_prefix_validation() {
        let home = TempHome::new("codex-outer-dotted");
        let cfg = home.0.join(".codex/config.toml");
        fs::create_dir_all(cfg.parent().unwrap()).unwrap();

        // Validator must reject prefix conflicts inside inline tables
        assert!(validate_inline_table("{ a = 1, a.b = 2 }").is_err());
        assert!(validate_inline_table("{ a.b = 2, a = 1 }").is_err());
        assert!(validate_inline_table("{ a = { x = 1 }, a.y = 2 }").is_err());
        assert!(validate_inline_table("{ a.x = 1, a = { y = 2 } }").is_err());
        assert!(validate_inline_table("{ a.b.c = 1, a.b = { d = 2 } }").is_err());
        assert!(validate_inline_table("{ a.b = 1, a.c = 2, d = { x = 1 } }").is_ok());

        // Dotted keys inside outer inline table mcp_servers = { antidebrowser.command = "/old", ... }
        fs::write(
            &cfg,
            "mcp_servers = { antidebrowser.command = \"/old\", antidebrowser.args = [], antidebrowser.timeout = 15, aliasmode = { command = \"/a\" } }\n",
        ).unwrap();
        let before = get_clients_status(&home.0, TEST_BIN).into_iter().find(|c| c.id == "codex").unwrap();
        assert!(before.installed && !before.command_matches && before.current_command.as_deref() == Some("/old"));

        let st = install_for_client("codex", &home.0, TEST_BIN).unwrap();
        assert!(st.installed && st.command_matches);
        let raw = fs::read_to_string(&cfg).unwrap();
        assert!(validate_toml_document(&raw).is_ok(), "updated TOML must be valid:\n{raw}");
        assert!(!raw.contains("antidebrowser.command"), "old dotted keys must be replaced:\n{raw}");
        assert!(raw.contains(&format!("antidebrowser = {{ command = \"{TEST_BIN}\", args = [\"serve\"], timeout = 15 }}")), "got:\n{raw}");
        assert!(raw.contains("aliasmode = { command = \"/a\" }"));

        // Uninstall directly from dotted-key outer inline table removes all antidebrowser.* entries
        fs::write(
            &cfg,
            "mcp_servers = { antidebrowser.command = \"/old\", antidebrowser.args = [], aliasmode.command = \"/a\" }\n",
        ).unwrap();
        let uninst = uninstall_for_client("codex", &home.0, TEST_BIN).unwrap();
        assert!(!uninst.installed);
        assert_eq!(fs::read_to_string(&cfg).unwrap(), "mcp_servers = { aliasmode.command = \"/a\" }\n");
    }

    #[test]
    fn windows_paths_are_escaped_in_toml_and_json_and_backup_replace_works() {
        const WIN_BIN: &str = r"C:\Users\Yuri\AppData\Local\AntiDebrowser\antidebrowser-mcp.exe";
        const WIN_BIN_ESCAPED: &str = r#""C:\\Users\\Yuri\\AppData\\Local\\AntiDebrowser\\antidebrowser-mcp.exe""#;

        assert_eq!(toml_basic_string(WIN_BIN), WIN_BIN_ESCAPED);

        let home = TempHome::new("windows-paths");

        // 1. JSON clients (Claude Code & Antigravity) escape backslashes and round-trip cleanly
        for (id, rel) in [("claude", ".claude.json"), ("antigravity", ".gemini/config/mcp_config.json")] {
            let st = install_for_client(id, &home.0, WIN_BIN).unwrap();
            assert!(st.config_exists && st.installed && st.command_matches);
            assert_eq!(st.current_command.as_deref(), Some(WIN_BIN));
            let raw = fs::read_to_string(home.0.join(rel)).unwrap();
            assert!(raw.contains(WIN_BIN_ESCAPED), "raw JSON for {id} must escape backslashes:\n{raw}");
            let parsed: Value = serde_json::from_str(&raw).unwrap();
            assert_eq!(parsed["mcpServers"]["antidebrowser"]["command"], json!(WIN_BIN));
        }

        // 2. Codex TOML escapes backslashes in fresh section, update, dotted keys and inline table
        let codex_cfg = home.0.join(".codex/config.toml");
        let st = install_for_client("codex", &home.0, WIN_BIN).unwrap();
        assert!(st.config_exists && st.installed && st.command_matches);
        assert_eq!(st.current_command.as_deref(), Some(WIN_BIN));
        let raw = fs::read_to_string(&codex_cfg).unwrap();
        assert!(validate_toml_document(&raw).is_ok(), "TOML must validate:\n{raw}");
        assert!(raw.contains(&format!("command = {WIN_BIN_ESCAPED}")), "got:\n{raw}");

        // Re-running install updates existing section cleanly (overwriting existing file)
        let st2 = install_for_client("codex", &home.0, WIN_BIN).unwrap();
        assert!(st2.installed && st2.command_matches && st2.current_command.as_deref() == Some(WIN_BIN));

        // Inline table round-trip with Windows backslashes
        fs::write(&codex_cfg, "mcp_servers.antidebrowser = { command = \"C:\\\\Old\\\\bin.exe\", timeout = 20 }\n").unwrap();
        let st_inline = install_for_client("codex", &home.0, WIN_BIN).unwrap();
        assert!(st_inline.installed && st_inline.command_matches && st_inline.current_command.as_deref() == Some(WIN_BIN));
        let raw_inline = fs::read_to_string(&codex_cfg).unwrap();
        assert!(raw_inline.contains(&format!("command = {WIN_BIN_ESCAPED}")), "got:\n{raw_inline}");
        assert!(raw_inline.contains("timeout = 20"));

        // 3. Explicit backup-based replacement path works and rolls back on failure
        let target = home.0.join("replace-target.json");
        let tmp_ok = home.0.join("replace-tmp-ok.json");
        fs::write(&target, b"old-content").unwrap();
        fs::write(&tmp_ok, b"new-content").unwrap();
        replace_file_via_backup(&tmp_ok, &target).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "new-content");
        assert!(!tmp_ok.exists());

        let missing_tmp = home.0.join("does-not-exist.tmp");
        assert!(replace_file_via_backup(&missing_tmp, &target).is_err());
        assert_eq!(fs::read_to_string(&target).unwrap(), "new-content");
    }
}
