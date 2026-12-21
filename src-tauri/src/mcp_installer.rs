//! One-click safe installer/uninstaller for the `antidebrowser-mcp` stdio server
//! across Claude Code, Codex, and Antigravity client configurations on macOS.
//!
//! Safety guarantees:
//! - Never modifies or removes other MCP servers (such as `aliasmode`) or unrelated settings.
//! - Uses `antidebrowser_core::prefs::write_file_atomic` and preserves Unix file permissions
//!   (including `0600` on sensitive config files such as `~/.claude.json` and
//!   `~/.gemini/config/mcp_config.json`).
//! - Updates `~/.codex/config.toml` via a section-aware textual editor so all other TOML tables,
//!   formatting, and comments remain byte-for-byte intact.

use std::fs;
use std::path::{Path, PathBuf};

use antidebrowser_core::prefs::write_file_atomic;
use serde::Serialize;

use crate::commands::CommandError;

const SERVER_KEY: &str = "antidebrowser";
const SERVE_ARG: &str = "serve";

/// Supported external AI client identifiers for one-click MCP installation.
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

    pub fn id(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Antigravity => "antigravity",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Claude => "Claude Code",
            Self::Codex => "Codex",
            Self::Antigravity => "Antigravity",
        }
    }

    pub fn config_path(self, home_dir: &Path) -> PathBuf {
        match self {
            Self::Claude => home_dir.join(".claude.json"),
            Self::Codex => home_dir.join(".codex").join("config.toml"),
            Self::Antigravity => home_dir
                .join(".gemini")
                .join("config")
                .join("mcp_config.json"),
        }
    }

    /// Default file mode on Unix when creating a brand-new config file from scratch.
    fn default_new_file_mode(self) -> Option<u32> {
        match self {
            Self::Claude | Self::Antigravity => Some(0o600),
            Self::Codex => None,
        }
    }
}

/// Installation status of `antidebrowser-mcp` in an external AI client config.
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

/// Inspects Claude Code, Codex, and Antigravity configs under `home_dir`.
pub fn get_clients_status(
    home_dir: &Path,
    expected_binary_path: &str,
) -> Vec<McpClientInstallStatus> {
    McpClientKind::ALL
        .iter()
        .map(|&kind| inspect_client(kind, home_dir, expected_binary_path))
        .collect()
}

/// Installs or updates the `antidebrowser` MCP server entry for `client_id`.
pub fn install_for_client(
    client_id: &str,
    home_dir: &Path,
    mcp_binary_path: &str,
) -> Result<McpClientInstallStatus, CommandError> {
    let kind = McpClientKind::from_id(client_id)?;
    let path = kind.config_path(home_dir);

    match kind {
        McpClientKind::Claude | McpClientKind::Antigravity => {
            install_json_client(kind, &path, mcp_binary_path)?;
        }
        McpClientKind::Codex => {
            install_codex_toml(&path, mcp_binary_path)?;
        }
    }

    Ok(inspect_client(kind, home_dir, mcp_binary_path))
}

/// Removes ONLY the `antidebrowser` MCP server entry for `client_id`.
pub fn uninstall_for_client(
    client_id: &str,
    home_dir: &Path,
    mcp_binary_path: &str,
) -> Result<McpClientInstallStatus, CommandError> {
    let kind = McpClientKind::from_id(client_id)?;
    let path = kind.config_path(home_dir);

    match kind {
        McpClientKind::Claude | McpClientKind::Antigravity => {
            uninstall_json_client(kind, &path)?;
        }
        McpClientKind::Codex => {
            uninstall_codex_toml(&path)?;
        }
    }

    Ok(inspect_client(kind, home_dir, mcp_binary_path))
}

// ============================================================================
// Inspection
// ============================================================================

fn inspect_client(
    kind: McpClientKind,
    home_dir: &Path,
    expected_binary_path: &str,
) -> McpClientInstallStatus {
    let path = kind.config_path(home_dir);
    let config_path = path.to_string_lossy().into_owned();
    let config_exists = path.is_file();

    if !config_exists {
        return McpClientInstallStatus {
            id: kind.id().to_owned(),
            name: kind.name().to_owned(),
            config_path,
            config_exists: false,
            installed: false,
            command_matches: false,
            current_command: None,
        };
    }

    let Ok(raw) = fs::read_to_string(&path) else {
        tracing::warn!(client = kind.id(), path = %path.display(), "Failed to read MCP client config");
        return McpClientInstallStatus {
            id: kind.id().to_owned(),
            name: kind.name().to_owned(),
            config_path,
            config_exists: true,
            installed: false,
            command_matches: false,
            current_command: None,
        };
    };

    let (installed, current_command) = match kind {
        McpClientKind::Claude | McpClientKind::Antigravity => inspect_json_content(&raw),
        McpClientKind::Codex => inspect_codex_toml_content(&raw),
    };

    let command_matches = installed && current_command.as_deref() == Some(expected_binary_path);

    McpClientInstallStatus {
        id: kind.id().to_owned(),
        name: kind.name().to_owned(),
        config_path,
        config_exists: true,
        installed,
        command_matches,
        current_command,
    }
}

fn inspect_json_content(raw: &str) -> (bool, Option<String>) {
    if raw.trim().is_empty() {
        return (false, None);
    }
    let Ok(value) = serde_json::from_str::<serde_json::Value>(raw) else {
        return (false, None);
    };
    let Some(entry) = value
        .get("mcpServers")
        .and_then(|servers| servers.get(SERVER_KEY))
    else {
        return (false, None);
    };
    if entry.is_null() {
        return (false, None);
    }
    let cmd = entry
        .get("command")
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned);
    (true, cmd)
}

fn inspect_codex_toml_content(raw: &str) -> (bool, Option<String>) {
    let lines: Vec<&str> = raw.split_inclusive('\n').collect();
    let sections = find_toml_sections(&lines);

    for sec in sections {
        if sec.segments == ["mcp_servers", SERVER_KEY] {
            let cmd = extract_command_from_toml_section(&lines[sec.start + 1..sec.end]);
            return (true, cmd);
        }
    }

    (false, None)
}

// ============================================================================
// JSON Client Install / Uninstall (Claude Code & Antigravity)
// ============================================================================

fn install_json_client(
    kind: McpClientKind,
    path: &Path,
    mcp_binary_path: &str,
) -> Result<(), CommandError> {
    let mut root = if path.is_file() {
        let raw = fs::read_to_string(path).map_err(|err| {
            CommandError::msg(format!(
                "Не удалось прочитать конфиг {} ({}): {err}",
                kind.name(),
                path.display()
            ))
        })?;
        if raw.trim().is_empty() {
            serde_json::json!({})
        } else {
            serde_json::from_str::<serde_json::Value>(&raw).map_err(|err| {
                CommandError::msg(format!(
                    "Конфиг {} ({}) содержит некорректный JSON: {err}",
                    kind.name(),
                    path.display()
                ))
            })?
        }
    } else {
        serde_json::json!({})
    };

    let root_obj = root.as_object_mut().ok_or_else(|| {
        CommandError::msg(format!(
            "Конфиг {} ({}) должен содержать JSON-объект верхнего уровня",
            kind.name(),
            path.display()
        ))
    })?;

    if !root_obj.contains_key("mcpServers") || root_obj.get("mcpServers").is_some_and(|v| v.is_null())
    {
        root_obj.insert(
            "mcpServers".to_owned(),
            serde_json::Value::Object(serde_json::Map::new()),
        );
    }

    let servers_obj = root_obj
        .get_mut("mcpServers")
        .and_then(|v| v.as_object_mut())
        .ok_or_else(|| {
            CommandError::msg(format!(
                "Поле mcpServers в конфиге {} ({}) не является JSON-объектом",
                kind.name(),
                path.display()
            ))
        })?;

    let entry = match kind {
        McpClientKind::Claude => serde_json::json!({
            "type": "stdio",
            "command": mcp_binary_path,
            "args": [SERVE_ARG],
            "env": {}
        }),
        McpClientKind::Antigravity => serde_json::json!({
            "command": mcp_binary_path,
            "args": [SERVE_ARG]
        }),
        McpClientKind::Codex => unreachable!("Codex uses TOML"),
    };

    servers_obj.insert(SERVER_KEY.to_owned(), entry);

    let mut serialized = serde_json::to_string_pretty(&root).map_err(|err| {
        CommandError::msg(format!("Не удалось сериализовать конфиг {}: {err}", kind.name()))
    })?;
    serialized.push('\n');

    write_atomic_preserving_mode(path, serialized.as_bytes(), kind.default_new_file_mode())
}

fn uninstall_json_client(kind: McpClientKind, path: &Path) -> Result<(), CommandError> {
    if !path.is_file() {
        return Ok(());
    }

    let raw = fs::read_to_string(path).map_err(|err| {
        CommandError::msg(format!(
            "Не удалось прочитать конфиг {} ({}): {err}",
            kind.name(),
            path.display()
        ))
    })?;
    if raw.trim().is_empty() {
        return Ok(());
    }

    let mut root = serde_json::from_str::<serde_json::Value>(&raw).map_err(|err| {
        CommandError::msg(format!(
            "Конфиг {} ({}) содержит некорректный JSON: {err}",
            kind.name(),
            path.display()
        ))
    })?;

    let Some(servers_obj) = root
        .as_object_mut()
        .and_then(|obj| obj.get_mut("mcpServers"))
        .and_then(|v| v.as_object_mut())
    else {
        return Ok(());
    };

    if servers_obj.remove(SERVER_KEY).is_none() {
        return Ok(());
    }

    let mut serialized = serde_json::to_string_pretty(&root).map_err(|err| {
        CommandError::msg(format!("Не удалось сериализовать конфиг {}: {err}", kind.name()))
    })?;
    serialized.push('\n');

    write_atomic_preserving_mode(path, serialized.as_bytes(), kind.default_new_file_mode())
}

// ============================================================================
// Codex TOML Section-Preserving Editor (`~/.codex/config.toml`)
// ============================================================================

#[derive(Debug, Clone)]
struct TomlSection {
    segments: Vec<String>,
    /// Index of the `[header]` line.
    start: usize,
    /// Exclusive index of the next `[header]` line (or `lines.len()`).
    end: usize,
    /// Exclusive index right after the last non-blank, non-comment line belonging to this section.
    /// Trailing blank lines and comments right before the next section header stay outside
    /// `[start..body_end]` so comments attached to the following section are never touched.
    body_end: usize,
}

fn install_codex_toml(path: &Path, mcp_binary_path: &str) -> Result<(), CommandError> {
    let existing = if path.is_file() {
        fs::read_to_string(path).map_err(|err| {
            CommandError::msg(format!(
                "Не удалось прочитать конфиг Codex ({}): {err}",
                path.display()
            ))
        })?
    } else {
        String::new()
    };

    let updated = upsert_codex_toml_section(&existing, mcp_binary_path);
    write_atomic_preserving_mode(path, updated.as_bytes(), McpClientKind::Codex.default_new_file_mode())
}

fn uninstall_codex_toml(path: &Path) -> Result<(), CommandError> {
    if !path.is_file() {
        return Ok(());
    }

    let existing = fs::read_to_string(path).map_err(|err| {
        CommandError::msg(format!(
            "Не удалось прочитать конфиг Codex ({}): {err}",
            path.display()
        ))
    })?;

    let Some(updated) = remove_codex_toml_section(&existing) else {
        return Ok(());
    };

    write_atomic_preserving_mode(path, updated.as_bytes(), McpClientKind::Codex.default_new_file_mode())
}

fn format_codex_section(mcp_binary_path: &str) -> String {
    format!(
        "[mcp_servers.{SERVER_KEY}]\ncommand = \"{}\"\nargs = [\"{SERVE_ARG}\"]\n",
        escape_toml_basic_string(mcp_binary_path)
    )
}

fn upsert_codex_toml_section(content: &str, mcp_binary_path: &str) -> String {
    let block = format_codex_section(mcp_binary_path);
    if content.trim().is_empty() {
        return block;
    }

    let lines: Vec<&str> = content.split_inclusive('\n').collect();
    let sections = find_toml_sections(&lines);
    let target_indices: Vec<usize> = sections
        .iter()
        .enumerate()
        .filter(|(_, s)| s.segments == ["mcp_servers", SERVER_KEY])
        .map(|(i, _)| i)
        .collect();

    if target_indices.is_empty() {
        let mut out = String::with_capacity(content.len() + block.len() + 2);
        out.push_str(content);
        if !out.ends_with('\n') {
            out.push('\n');
        }
        if !out.ends_with("\n\n") {
            out.push('\n');
        }
        out.push_str(&block);
        return out;
    }

    // Replace the first `[mcp_servers.antidebrowser]` section in place and drop any duplicate.
    let mut out = String::with_capacity(content.len() + block.len());
    let mut cursor = 0;

    for (occurrence, sec_idx) in target_indices.iter().enumerate() {
        let sec = &sections[*sec_idx];
        for line in &lines[cursor..sec.start] {
            out.push_str(line);
        }
        if occurrence == 0 {
            out.push_str(&block);
            // If the original section had no trailing newline because it was at EOF without `\n`,
            // our block already ends with `\n`, which is valid TOML.
            cursor = sec.body_end;
        } else {
            cursor = sec.body_end;
            if cursor < lines.len() && lines[cursor].trim().is_empty() {
                cursor += 1;
            }
        }
    }

    for line in &lines[cursor..] {
        out.push_str(line);
    }

    out
}

fn remove_codex_toml_section(content: &str) -> Option<String> {
    if content.trim().is_empty() {
        return None;
    }

    let lines: Vec<&str> = content.split_inclusive('\n').collect();
    let sections = find_toml_sections(&lines);
    let target_ranges: Vec<(usize, usize)> = sections
        .iter()
        .filter(|s| {
            s.segments.len() >= 2
                && s.segments[0] == "mcp_servers"
                && s.segments[1] == SERVER_KEY
        })
        .map(|s| (s.start, s.body_end))
        .collect();

    if target_ranges.is_empty() {
        return None;
    }

    let mut keep = vec![true; lines.len()];
    for &(start, body_end) in &target_ranges {
        for flag in &mut keep[start..body_end] {
            *flag = false;
        }
        // Clean up a single adjacent blank separator line left by this removed section
        // without touching comments or blank lines inside other sections.
        if body_end < lines.len() && lines[body_end].trim().is_empty() {
            keep[body_end] = false;
        } else if body_end == lines.len() && start > 0 && lines[start - 1].trim().is_empty() {
            keep[start - 1] = false;
        }
    }

    let mut out = String::with_capacity(content.len());
    for (idx, line) in lines.iter().enumerate() {
        if keep[idx] {
            out.push_str(line);
        }
    }

    Some(out)
}

/// Scans TOML lines to find all single-table `[...]` sections while respecting
/// multiline strings (`"""`, `'''`) and multiline brackets (`[...]`).
fn find_toml_sections(lines: &[&str]) -> Vec<TomlSection> {
    let mut headers: Vec<(usize, Option<Vec<String>>)> = Vec::new();
    let mut in_ml_basic = false;
    let mut in_ml_literal = false;
    let mut bracket_depth: usize = 0;

    for (idx, raw_line) in lines.iter().enumerate() {
        let line = raw_line.trim_end_matches(['\r', '\n']);

        if !in_ml_basic && !in_ml_literal && bracket_depth == 0 {
            let trimmed = line.trim_start();
            if trimmed.starts_with('[') {
                let code = strip_toml_line_comment(trimmed).trim();
                if code.starts_with("[[") && code.ends_with("]]") {
                    // Array-of-tables header starts a new section boundary.
                    headers.push((idx, None));
                    continue;
                } else if code.starts_with('[') && code.ends_with(']') {
                    let inner = code[1..code.len() - 1].trim();
                    let segments = parse_toml_dotted_key(inner);
                    headers.push((idx, segments));
                    continue;
                }
            }
        }

        advance_toml_lexer_state(
            line,
            &mut in_ml_basic,
            &mut in_ml_literal,
            &mut bracket_depth,
        );
    }

    let mut sections = Vec::new();
    for (pos, &(start, ref maybe_segments)) in headers.iter().enumerate() {
        let Some(segments) = maybe_segments else {
            continue;
        };
        let end = headers
            .get(pos + 1)
            .map(|(next_start, _)| *next_start)
            .unwrap_or(lines.len());

        // Walk backwards from `end` to leave trailing blank lines and comments that belong
        // to the following section untouched.
        let mut body_end = end;
        while body_end > start + 1 {
            let candidate = lines[body_end - 1].trim();
            if candidate.is_empty() || candidate.starts_with('#') {
                body_end -= 1;
            } else {
                break;
            }
        }

        sections.push(TomlSection {
            segments: segments.clone(),
            start,
            end,
            body_end,
        });
    }

    sections
}

fn advance_toml_lexer_state(
    line: &str,
    in_ml_basic: &mut bool,
    in_ml_literal: &mut bool,
    bracket_depth: &mut usize,
) {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut in_basic = false;
    let mut in_literal = false;

    while i < bytes.len() {
        if *in_ml_basic {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i..].starts_with(b"\"\"\"") {
                *in_ml_basic = false;
                i += 3;
                continue;
            }
            i += 1;
            continue;
        }
        if *in_ml_literal {
            if bytes[i..].starts_with(b"'''") {
                *in_ml_literal = false;
                i += 3;
                continue;
            }
            i += 1;
            continue;
        }
        if in_basic {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                in_basic = false;
            }
            i += 1;
            continue;
        }
        if in_literal {
            if bytes[i] == b'\'' {
                in_literal = false;
            }
            i += 1;
            continue;
        }

        match bytes[i] {
            b'#' => break,
            b'"' => {
                if bytes[i..].starts_with(b"\"\"\"") {
                    *in_ml_basic = true;
                    i += 3;
                } else {
                    in_basic = true;
                    i += 1;
                }
            }
            b'\'' => {
                if bytes[i..].starts_with(b"'''") {
                    *in_ml_literal = true;
                    i += 3;
                } else {
                    in_literal = true;
                    i += 1;
                }
            }
            b'[' => {
                *bracket_depth += 1;
                i += 1;
            }
            b']' => {
                *bracket_depth = bracket_depth.saturating_sub(1);
                i += 1;
            }
            _ => i += 1,
        }
    }
}

fn strip_toml_line_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut in_basic = false;
    let mut in_literal = false;

    while i < bytes.len() {
        if in_basic {
            if bytes[i] == b'\\' {
                i += 2;
                continue;
            }
            if bytes[i] == b'"' {
                in_basic = false;
            }
            i += 1;
            continue;
        }
        if in_literal {
            if bytes[i] == b'\'' {
                in_literal = false;
            }
            i += 1;
            continue;
        }
        match bytes[i] {
            b'#' => return &line[..i],
            b'"' => in_basic = true,
            b'\'' => in_literal = true,
            _ => {}
        }
        i += 1;
    }

    line
}

fn parse_toml_dotted_key(input: &str) -> Option<Vec<String>> {
    let mut segments = Vec::new();
    let mut rest = input.trim();
    if rest.is_empty() {
        return None;
    }

    loop {
        rest = rest.trim_start();
        if rest.is_empty() {
            return None;
        }
        let (segment, after) = if let Some(after_quote) = rest.strip_prefix('"') {
            parse_toml_basic_string_prefix(after_quote)?
        } else if let Some(after_quote) = rest.strip_prefix('\'') {
            let end = after_quote.find('\'')?;
            (after_quote[..end].to_owned(), &after_quote[end + 1..])
        } else {
            let end = rest.find('.').unwrap_or(rest.len());
            let raw = rest[..end].trim();
            if raw.is_empty() {
                return None;
            }
            (raw.to_owned(), &rest[end..])
        };

        segments.push(segment);
        let after = after.trim_start();
        if after.is_empty() {
            break;
        }
        rest = after.strip_prefix('.')?;
    }

    Some(segments)
}

fn extract_command_from_toml_section(section_lines: &[&str]) -> Option<String> {
    for raw_line in section_lines {
        let code = strip_toml_line_comment(raw_line).trim();
        if code.is_empty() {
            continue;
        }
        let Some((lhs, rhs)) = code.split_once('=') else {
            continue;
        };
        let Some(key_segments) = parse_toml_dotted_key(lhs.trim()) else {
            continue;
        };
        if key_segments == ["command"] {
            return parse_toml_string_value(rhs.trim());
        }
    }
    None
}

fn parse_toml_string_value(raw: &str) -> Option<String> {
    if let Some(after_quote) = raw.strip_prefix('"') {
        let (val, rest) = parse_toml_basic_string_prefix(after_quote)?;
        if rest.trim().is_empty() {
            return Some(val);
        }
        return None;
    }
    if let Some(after_quote) = raw.strip_prefix('\'') {
        let end = after_quote.find('\'')?;
        if after_quote[end + 1..].trim().is_empty() {
            return Some(after_quote[..end].to_owned());
        }
    }
    None
}

fn parse_toml_basic_string_prefix(after_open_quote: &str) -> Option<(String, &str)> {
    let mut out = String::new();
    let mut chars = after_open_quote.char_indices();

    while let Some((idx, ch)) = chars.next() {
        match ch {
            '"' => return Some((out, &after_open_quote[idx + 1..])),
            '\\' => {
                let (_, esc) = chars.next()?;
                match esc {
                    '\\' => out.push('\\'),
                    '"' => out.push('"'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'b' => out.push('\u{0008}'),
                    'f' => out.push('\u{000C}'),
                    other => out.push(other),
                }
            }
            other => out.push(other),
        }
    }

    None
}

fn escape_toml_basic_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out
}

// ============================================================================
// Atomic Write + Unix Permissions Preservation
// ============================================================================

fn write_atomic_preserving_mode(
    path: &Path,
    bytes: &[u8],
    default_new_mode: Option<u32>,
) -> Result<(), CommandError> {
    #[cfg(unix)]
    let target_mode: Option<u32> = {
        use std::os::unix::fs::PermissionsExt;
        match fs::metadata(path) {
            Ok(meta) => Some(meta.permissions().mode() & 0o777),
            Err(_) => default_new_mode,
        }
    };

    #[cfg(not(unix))]
    let _ = default_new_mode;

    write_file_atomic(path, bytes).map_err(|err| {
        CommandError::msg(format!(
            "Не удалось безопасно сохранить конфиг {}: {err}",
            path.display()
        ))
    })?;

    #[cfg(unix)]
    if let Some(mode) = target_mode {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(|err| {
            CommandError::msg(format!(
                "Не удалось восстановить права доступа для {}: {err}",
                path.display()
            ))
        })?;
    }

    Ok(())
}

// ============================================================================
// Unit Tests (strictly inside temporary directories — NEVER touches real $HOME)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    struct TempHome(PathBuf);

    impl TempHome {
        fn new(label: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "antidebrowser-mcp-installer-{label}-{}",
                Uuid::new_v4().simple()
            ));
            fs::create_dir_all(&dir).expect("create temp home");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempHome {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const TEST_BIN: &str = "/Applications/AntiDebrowser.app/Contents/MacOS/antidebrowser-mcp";

    #[test]
    fn claude_install_and_uninstall_preserve_aliasmode_other_fields_and_0600_mode() {
        let home = TempHome::new("claude");
        let cfg_path = home.path().join(".claude.json");
        let initial = serde_json::json!({
            "numStartups": 42,
            "oauthAccount": { "emailAddress": "yuri@example.com" },
            "mcpServers": {
                "aliasmode": {
                    "type": "stdio",
                    "command": "/usr/local/bin/aliasmode-mcp",
                    "args": ["--profile", "agents"],
                    "env": { "ALIASMODE_DEBUG": "0" }
                }
            }
        });
        fs::write(&cfg_path, serde_json::to_string_pretty(&initial).unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let before = get_clients_status(home.path(), TEST_BIN);
        let claude_before = before.iter().find(|c| c.id == "claude").unwrap();
        assert!(claude_before.config_exists);
        assert!(!claude_before.installed);
        assert!(!claude_before.command_matches);
        assert_eq!(claude_before.current_command, None);

        let installed = install_for_client("claude", home.path(), TEST_BIN).unwrap();
        assert!(installed.config_exists);
        assert!(installed.installed);
        assert!(installed.command_matches);
        assert_eq!(installed.current_command.as_deref(), Some(TEST_BIN));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "~/.claude.json must preserve 0600 permissions");
        }

        let after_install: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
        assert_eq!(after_install["numStartups"], initial["numStartups"]);
        assert_eq!(after_install["oauthAccount"], initial["oauthAccount"]);
        assert_eq!(
            after_install["mcpServers"]["aliasmode"],
            initial["mcpServers"]["aliasmode"]
        );
        assert_eq!(
            after_install["mcpServers"]["antidebrowser"],
            serde_json::json!({
                "type": "stdio",
                "command": TEST_BIN,
                "args": ["serve"],
                "env": {}
            })
        );

        let uninstalled = uninstall_for_client("claude", home.path(), TEST_BIN).unwrap();
        assert!(uninstalled.config_exists);
        assert!(!uninstalled.installed);
        assert!(!uninstalled.command_matches);
        assert_eq!(uninstalled.current_command, None);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "~/.claude.json must keep 0600 after uninstall");
        }

        let after_uninstall: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
        assert_eq!(after_uninstall, initial);
    }

    #[test]
    fn antigravity_install_and_uninstall_preserve_aliasmode_and_0600_mode() {
        let home = TempHome::new("antigravity");
        let cfg_path = home.path().join(".gemini/config/mcp_config.json");
        fs::create_dir_all(cfg_path.parent().unwrap()).unwrap();
        let initial = serde_json::json!({
            "mcpServers": {
                "aliasmode": {
                    "command": "/usr/local/bin/aliasmode",
                    "args": ["serve"]
                },
                "paseo": {
                    "command": "/usr/local/bin/paseo-mcp",
                    "args": []
                }
            }
        });
        fs::write(&cfg_path, serde_json::to_string_pretty(&initial).unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        let installed = install_for_client("antigravity", home.path(), TEST_BIN).unwrap();
        assert!(installed.installed);
        assert!(installed.command_matches);
        assert_eq!(installed.current_command.as_deref(), Some(TEST_BIN));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let after_install: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
        assert_eq!(
            after_install["mcpServers"]["aliasmode"],
            initial["mcpServers"]["aliasmode"]
        );
        assert_eq!(
            after_install["mcpServers"]["paseo"],
            initial["mcpServers"]["paseo"]
        );
        assert_eq!(
            after_install["mcpServers"]["antidebrowser"],
            serde_json::json!({
                "command": TEST_BIN,
                "args": ["serve"]
            })
        );

        let uninstalled = uninstall_for_client("antigravity", home.path(), TEST_BIN).unwrap();
        assert!(!uninstalled.installed);
        let after_uninstall: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
        assert_eq!(after_uninstall, initial);
    }

    #[test]
    fn codex_install_and_uninstall_preserve_aliasmode_comments_and_other_tables_1_to_1() {
        let home = TempHome::new("codex");
        let cfg_path = home.path().join(".codex/config.toml");
        fs::create_dir_all(cfg_path.parent().unwrap()).unwrap();

        let original = concat!(
            "# Top-level Codex config\n",
            "model = \"gpt-5.4\"\n",
            "approval_policy = \"on-request\"\n",
            "\n",
            "# Existing AliasMode browser MCP (must stay untouched)\n",
            "[mcp_servers.aliasmode]\n",
            "command = \"/usr/local/bin/aliasmode\"\n",
            "args = [\n",
            "  \"serve\",\n",
            "  \"--quiet\"\n",
            "]\n",
            "\n",
            "[projects.\"/Volumes/YurySSD/Test\"]\n",
            "trust_level = \"trusted\"\n"
        );
        fs::write(&cfg_path, original).unwrap();

        let installed = install_for_client("codex", home.path(), TEST_BIN).unwrap();
        assert!(installed.config_exists);
        assert!(installed.installed);
        assert!(installed.command_matches);
        assert_eq!(installed.current_command.as_deref(), Some(TEST_BIN));

        let after_install = fs::read_to_string(&cfg_path).unwrap();
        assert!(after_install.starts_with(original));
        assert!(after_install.contains("[mcp_servers.antidebrowser]\ncommand = \"/Applications/AntiDebrowser.app/Contents/MacOS/antidebrowser-mcp\"\nargs = [\"serve\"]\n"));

        // Uninstall must restore the original file 1-to-1!
        let uninstalled = uninstall_for_client("codex", home.path(), TEST_BIN).unwrap();
        assert!(uninstalled.config_exists);
        assert!(!uninstalled.installed);
        assert!(!uninstalled.command_matches);
        assert_eq!(uninstalled.current_command, None);

        let after_uninstall = fs::read_to_string(&cfg_path).unwrap();
        assert_eq!(after_uninstall, original);
    }

    #[test]
    fn codex_reinstall_in_middle_preserves_following_section_comments_and_fixes_command_mismatch() {
        let home = TempHome::new("codex-mid");
        let cfg_path = home.path().join(".codex/config.toml");
        fs::create_dir_all(cfg_path.parent().unwrap()).unwrap();

        let initial = concat!(
            "# Global header\n",
            "model = \"gpt-5.4\"\n",
            "\n",
            "[mcp_servers.antidebrowser]\n",
            "command = \"/old/dev/target/debug/antidebrowser-mcp\"\n",
            "args = []\n",
            "\n",
            "# Comment belonging to aliasmode (must NOT be removed)\n",
            "[mcp_servers.aliasmode]\n",
            "command = \"/usr/local/bin/aliasmode\"\n",
            "args = [\"serve\"]\n"
        );
        fs::write(&cfg_path, initial).unwrap();

        let status_before = get_clients_status(home.path(), TEST_BIN);
        let codex_before = status_before.iter().find(|c| c.id == "codex").unwrap();
        assert!(codex_before.installed);
        assert!(!codex_before.command_matches);
        assert_eq!(
            codex_before.current_command.as_deref(),
            Some("/old/dev/target/debug/antidebrowser-mcp")
        );

        let updated = install_for_client("codex", home.path(), TEST_BIN).unwrap();
        assert!(updated.installed);
        assert!(updated.command_matches);
        assert_eq!(updated.current_command.as_deref(), Some(TEST_BIN));

        let after_update = fs::read_to_string(&cfg_path).unwrap();
        let expected_after_update = concat!(
            "# Global header\n",
            "model = \"gpt-5.4\"\n",
            "\n",
            "[mcp_servers.antidebrowser]\n",
            "command = \"/Applications/AntiDebrowser.app/Contents/MacOS/antidebrowser-mcp\"\n",
            "args = [\"serve\"]\n",
            "\n",
            "# Comment belonging to aliasmode (must NOT be removed)\n",
            "[mcp_servers.aliasmode]\n",
            "command = \"/usr/local/bin/aliasmode\"\n",
            "args = [\"serve\"]\n"
        );
        assert_eq!(after_update, expected_after_update);

        // Uninstalling must keep the comment for aliasmode intact
        uninstall_for_client("codex", home.path(), TEST_BIN).unwrap();
        let after_uninstall = fs::read_to_string(&cfg_path).unwrap();
        let expected_after_uninstall = concat!(
            "# Global header\n",
            "model = \"gpt-5.4\"\n",
            "\n",
            "# Comment belonging to aliasmode (must NOT be removed)\n",
            "[mcp_servers.aliasmode]\n",
            "command = \"/usr/local/bin/aliasmode\"\n",
            "args = [\"serve\"]\n"
        );
        assert_eq!(after_uninstall, expected_after_uninstall);
    }

    #[test]
    fn install_creates_missing_parent_dirs_and_uninstall_on_missing_does_not_create_files() {
        let home = TempHome::new("fresh");

        // Uninstall when configs do not exist must NOT create files
        for id in ["claude", "codex", "antigravity"] {
            let st = uninstall_for_client(id, home.path(), TEST_BIN).unwrap();
            assert!(!st.config_exists);
            assert!(!st.installed);
        }

        // Install creates parent dirs and valid minimal configs
        for id in ["claude", "codex", "antigravity"] {
            let st = install_for_client(id, home.path(), TEST_BIN).unwrap();
            assert!(st.config_exists);
            assert!(st.installed);
            assert!(st.command_matches);
            assert_eq!(st.current_command.as_deref(), Some(TEST_BIN));
        }

        let statuses = get_clients_status(home.path(), TEST_BIN);
        assert_eq!(statuses.len(), 3);
        assert!(statuses.iter().all(|s| s.installed && s.command_matches));
    }

    #[test]
    fn unknown_client_id_returns_clear_error() {
        let home = TempHome::new("unknown");
        let err = install_for_client("vscode", home.path(), TEST_BIN)
            .expect_err("unknown client id must fail");
        assert!(err.into_string().contains("Неизвестный MCP-клиент"));
    }
}
