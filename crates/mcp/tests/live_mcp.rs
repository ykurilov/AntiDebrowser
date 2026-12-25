//! Live end-to-end test for `antidebrowser-mcp` over stdio against real Chromium,
//! authenticated `LocalApiHandle`, and a local HTTP test fixture site.

use std::fs;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use antidebrowser_core::cdp::fetch_cdp_version;
use antidebrowser_core::launcher::Launcher;
use antidebrowser_core::local_api::LocalApiHandle;
use antidebrowser_core::runtime::discover_runtimes;
use antidebrowser_core::store::Store;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use futures_util::FutureExt;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const TEST_PAGE_HTML: &str = r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>AntiDebrowser MCP Lab</title></head><body>
  <h1>AntiDebrowser MCP Lab</h1>
  <form id="greet-form" onsubmit="event.preventDefault();">
    <label for="name-input">Your name</label>
    <input id="name-input" type="text" placeholder="Your name" value="OldValue" />
    <label for="agree-box"><input id="agree-box" type="checkbox" /> Agree terms</label>
    <label for="bio-input">Bio</label>
    <input id="bio-input" type="text" placeholder="Short bio" value="" />
    <label for="notes-area">Notes</label>
    <textarea id="notes-area" placeholder="Multiline notes"></textarea>
    <label for="file-input">Upload file</label>
    <input id="file-input" type="file" />
    <button id="submit-btn" type="button">Greet</button>
  </form>
  <div id="result">Waiting...</div>
  <script>
    window.__attrMutations = [];
    window.__trustedLog = { click: [], input: [], keydown: [], checkboxClick: [] };
    new MutationObserver(function (records) {
      for (var i = 0; i < records.length; i++) {
        if (records[i].type === 'attributes') {
          window.__attrMutations.push(records[i].attributeName);
        }
      }
    }).observe(document.documentElement, { attributes: true, subtree: true });

    document.getElementById('submit-btn').addEventListener('click', function (e) {
      window.__trustedLog.click.push(Boolean(e.isTrusted));
      var v = document.getElementById('name-input').value;
      document.getElementById('result').textContent = 'Hello, ' + v + '!';
      console.log('GREETED:' + v);
    });
    document.getElementById('name-input').addEventListener('input', function (e) {
      window.__trustedLog.input.push(Boolean(e.isTrusted));
    });
    document.getElementById('name-input').addEventListener('keydown', function (e) {
      window.__trustedLog.keydown.push(Boolean(e.isTrusted));
    });
    document.getElementById('bio-input').addEventListener('input', function (e) {
      window.__trustedLog.input.push(Boolean(e.isTrusted));
    });
    document.getElementById('agree-box').addEventListener('click', function (e) {
      window.__trustedLog.checkboxClick.push(Boolean(e.isTrusted));
    });
  </script>
</body></html>"#;

const MODAL_SHADOW_PAGE_HTML: &str = r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Modal and Shadow DOM Lab</title></head><body>
  <h1>Modal and Shadow DOM Lab</h1>
  <div style="height:0;width:0;overflow:visible">
    <div style="position:fixed;top:20px;left:20px;width:240px;height:60px;background:#eee">
      <button id="google-btn" type="button">Continue with Google</button>
    </div>
  </div>
  <div style="display:contents"><button id="contents-btn" type="button" style="margin-top:100px">Contents Button</button></div>
  <div style="visibility:hidden">
    <button id="vis-visible-btn" type="button" style="visibility:visible">Visible Inside Hidden</button>
    <button id="still-hidden-btn" type="button">Still Hidden</button>
  </div>
  <div id="shadow-host"></div>
  <h2><a id="heading-link" href="/heading-target">Heading Link</a></h2>
  <a id="blank-link" href="/blank-target" target="_blank">Open Blank Tab</a>
  <a id="blank-onclick" href="/blank-target" target="_blank" onclick="window.__clicks.push('blank-onclick'); return false;">Blank Onclick</a>
  <div id="role-container">
    <div id="tab-item" role="tab">Role Tab Item</div>
    <div id="ce-box" contenteditable="true">Editable Note</div>
  </div>
  <input id="revealed-secret" type="text" data-adb-secret-filled="1" value="SuperSecretPass123" placeholder="Revealed Secret" />
  <div aria-hidden="true"><button type="button">Aria Hidden Secret</button></div>
  <div style="display:none"><button type="button">Display None Secret</button></div>
  <div inert><button type="button">Inert Secret</button></div>
  <div style="opacity:0"><button type="button">Opacity Zero Secret</button></div>
  <div id="click-log"></div>
  <script>
    window.__clicks = [];
    const rec = (n) => { window.__clicks.push(n); document.getElementById('click-log').textContent = window.__clicks.join(','); };
    document.getElementById('google-btn').addEventListener('click', () => rec('google'));
    document.getElementById('contents-btn').addEventListener('click', () => rec('contents'));
    document.getElementById('vis-visible-btn').addEventListener('click', () => rec('vis-visible'));
    const sr = document.getElementById('shadow-host').attachShadow({ mode: 'open' });
    sr.innerHTML = '<button id="shadow-btn" type="button">Shadow DOM Button</button><input id="shadow-input" type="text" placeholder="Shadow Field" />';
    sr.getElementById('shadow-btn').addEventListener('click', () => rec('shadow'));
  </script>
</body></html>"#;

const BLANK_TARGET_PAGE_HTML: &str = r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Blank Target Page</title></head><body>
  <h1>Blank Target Reached</h1>
</body></html>"#;

const IFRAME_HOST_PAGE_HTML: &str = r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Iframe Host Lab</title></head><body>
  <h1>Iframe Host Lab</h1>
  <iframe id="sandboxed-frame" sandbox="" srcdoc="<button>Blocked Sandbox</button>" style="width:120px;height:40px"></iframe>
  <div style="margin-top:90px;margin-left:70px">
    <iframe id="same-origin-frame" src="/iframe-child" style="width:420px;height:360px;border:6px solid #333;padding:10px"></iframe>
  </div>
  <div style="margin-top:30px;margin-left:40px;height:140px">
    <iframe id="scaled-frame" src="/iframe-scaled" style="width:420px;height:220px;border:8px solid #555;padding:12px;transform:scale(0.5);transform-origin:0 0"></iframe>
  </div>
  <div id="hidden-carousel" style="width:160px;height:80px;overflow:hidden"><div style="width:500px;height:400px">Hidden Carousel Content</div></div>
  <div id="clip-box" style="width:160px;height:80px;overflow:clip"><div style="height:400px">Clipped Content</div></div>
  <div id="outer-scroller" style="width:200px;height:100px;overflow-y:auto">
    <div id="hidden-wrapper" style="overflow:hidden;height:60px"><div style="height:300px"><button id="nested-in-hidden-btn" type="button">Nested Hidden Btn</button></div></div>
    <div style="height:400px">Outer Spacer</div>
  </div>
</body></html>"#;

const IFRAME_SCALED_PAGE_HTML: &str = r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Scaled Iframe</title></head><body style="margin:0;padding:0">
  <button id="scaled-btn" type="button" style="position:absolute;left:220px;top:110px;width:160px;height:50px">Scaled Frame Button</button>
  <script>
    window.__scaledClicked = false;
    window.__scaledTrusted = false;
    document.getElementById('scaled-btn').addEventListener('click', function (e) {
      window.__scaledClicked = true;
      window.__scaledTrusted = Boolean(e.isTrusted);
    });
  </script>
</body></html>"#;

const IFRAME_CHILD_PAGE_HTML: &str = r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Iframe Child</title></head><body>
  <button id="frame-btn" type="button" style="width:160px;height:40px">Frame Button</button>
  <input id="frame-input" type="text" placeholder="Frame Input" style="display:block;margin-top:12px;width:220px;height:28px" />
  <input id="frame-num" type="number" placeholder="Frame Number" style="display:block;margin-top:12px;width:220px;height:28px" />
  <label for="frame-select">Frame Choice</label>
  <select id="frame-select" style="display:block;margin-top:12px"><option value="one">One</option><option value="two">Two</option></select>
  <label><input id="frame-radio-a" type="radio" name="plan" value="alpha" /> Plan Alpha</label>
  <label><input id="frame-radio-b" type="radio" name="plan" value="beta" /> Plan Beta</label>
  <label for="frame-file">Frame Upload</label>
  <input id="frame-file" type="file" style="display:block;margin-top:12px" />
  <div id="frame-unique-text" style="margin-top:12px">Unique Iframe WaitFor Text</div>
  <div style="height:1200px;margin-top:16px">Long scrollable iframe content</div>
  <script>
    window.__frameState = { hovered: false, clicked: false, clickTrusted: false, keydowns: [] };
    var btn = document.getElementById('frame-btn');
    btn.addEventListener('mouseover', function () { window.__frameState.hovered = true; });
    btn.addEventListener('click', function (e) { window.__frameState.clicked = true; window.__frameState.clickTrusted = Boolean(e.isTrusted); });
    document.getElementById('frame-input').addEventListener('keydown', function (e) {
      window.__frameState.keydowns.push({ key: e.key, code: e.code, shiftKey: Boolean(e.shiftKey) });
    });
  </script>
</body></html>"#;

struct McpStdioClient {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl McpStdioClient {
    fn spawn(data_dir: &PathBuf) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_antidebrowser-mcp"))
            .env("ANTIDEBROWSER_DATA_DIR", data_dir)
            .env("ANTIDEBROWSER_NO_AUTOSTART", "1")
            .env("ANTIDEBROWSER_ALLOW_MOCK_KEYCHAIN", "1")
            .env("ANTIDEBROWSER_VAULT_TEST_KEY", "antidebrowser-live-mcp-test-vault-key")
            .env("RUST_LOG", "warn")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn antidebrowser-mcp");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self { child, stdin: Some(stdin), stdout, next_id: 1 }
    }

    async fn write_json(&mut self, payload: &Value) {
        let stdin = self.stdin.as_mut().expect("stdin open");
        stdin.write_all(format!("{payload}\n").as_bytes()).await.unwrap();
        stdin.flush().await.unwrap();
    }

    async fn rpc(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        self.write_json(&json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })).await;
        let mut line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(90), self.stdout.read_line(&mut line))
            .await.expect("MCP stdout timed out").unwrap();
        assert!(n > 0, "MCP stdout closed while awaiting {method}");
        let resp: Value = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(resp["id"], id);
        resp
    }

    async fn call_raw(&mut self, name: &str, arguments: Value) -> Value {
        let resp = self.rpc("tools/call", json!({ "name": name, "arguments": arguments })).await;
        assert!(resp.get("error").is_none(), "JSON-RPC error for '{name}': {resp}");
        resp["result"].clone()
    }

    async fn call(&mut self, name: &str, arguments: Value) -> Value {
        let result = self.call_raw(name, arguments).await;
        assert_eq!(result["isError"], false, "tool '{name}' failed: {result}");
        result
    }

    async fn call_json(&mut self, name: &str, arguments: Value) -> Value {
        let res = self.call(name, arguments).await;
        serde_json::from_str(tool_text(&res)).expect("JSON tool text")
    }

    async fn close_stdin_and_wait(&mut self) {
        drop(self.stdin.take());
        let status = tokio::time::timeout(Duration::from_secs(20), self.child.wait())
            .await.expect("antidebrowser-mcp did not exit after EOF").unwrap();
        assert!(status.success(), "antidebrowser-mcp exited with {status}");
    }
}

fn tool_text(result: &Value) -> &str {
    result["content"][0]["text"].as_str().expect("tool text")
}

fn extract_ref(snapshot: &str, needle: &str) -> String {
    snapshot
        .lines()
        .find_map(|l| l.contains(needle).then(|| l.split("[ref=").nth(1)?.split(']').next()).flatten())
        .map(str::to_owned)
        .unwrap_or_else(|| panic!("snapshot missing ref for '{needle}':\n{snapshot}"))
}

fn extract_all_refs(snapshot: &str) -> std::collections::HashSet<String> {
    snapshot
        .lines()
        .filter_map(|l| l.split("[ref=").nth(1)?.split(']').next())
        .map(str::to_owned)
        .collect()
}

fn ref_num_bounds(refs: &std::collections::HashSet<String>) -> (u64, u64) {
    let mut nums = refs.iter().filter_map(|r| r.strip_prefix('e')?.parse::<u64>().ok());
    let first = nums.next().expect("non-empty numeric refs");
    nums.fold((first, first), |(mn, mx), v| (mn.min(v), mx.max(v)))
}

async fn start_fixture_http_server() -> (u16, CancellationToken, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let cancel = CancellationToken::new();
    let cancel_bg = cancel.clone();
    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel_bg.cancelled() => break,
                res = listener.accept() => {
                    let Ok((mut sock, _)) = res else { break };
                    tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        let n = tokio::time::timeout(Duration::from_secs(2), sock.read(&mut buf)).await.ok().and_then(Result::ok).unwrap_or(0);
                        let req_head = String::from_utf8_lossy(&buf[..n]);
                        let body = if req_head.starts_with("GET /modal-shadow") {
                            MODAL_SHADOW_PAGE_HTML
                        } else if req_head.starts_with("GET /blank-target") {
                            BLANK_TARGET_PAGE_HTML
                        } else if req_head.starts_with("GET /iframe-host") {
                            IFRAME_HOST_PAGE_HTML
                        } else if req_head.starts_with("GET /iframe-scaled") {
                            IFRAME_SCALED_PAGE_HTML
                        } else if req_head.starts_with("GET /iframe-child") {
                            IFRAME_CHILD_PAGE_HTML
                        } else {
                            TEST_PAGE_HTML
                        };
                        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                        let _ = sock.write_all(resp.as_bytes()).await;
                    });
                }
            }
        }
    });
    (port, cancel, handle)
}

#[tokio::test]
async fn live_mcp_end_to_end_against_real_chromium() {
    std::env::set_var("ANTIDEBROWSER_ALLOW_MOCK_KEYCHAIN", "1");
    std::env::set_var("ANTIDEBROWSER_VAULT_TEST_KEY", "antidebrowser-live-mcp-test-vault-key");
    let data_dir = std::env::temp_dir().join(format!("antidebrowser-live-mcp-{}", Uuid::new_v4()));
    fs::create_dir_all(&data_dir).unwrap();
    if discover_runtimes(&data_dir, None).is_empty() {
        eprintln!("SKIP live_mcp_end_to_end_against_real_chromium: no Chromium runtime found");
        let _ = fs::remove_dir_all(&data_dir);
        return;
    }

    let store = Arc::new(Store::open(&data_dir.join("antidebrowser.sqlite")).unwrap());
    let launcher = Arc::new(Launcher::new(store.clone(), data_dir.clone()));
    let api = LocalApiHandle::start(store, launcher.clone(), data_dir.clone(), "0.1.0-live-test".into()).await.unwrap();
    let (site_port, site_cancel, site_task) = start_fixture_http_server().await;

    let result = std::panic::AssertUnwindSafe(run_mcp_e2e_flow(&data_dir, site_port, launcher.clone()))
        .catch_unwind().await;

    launcher.stop_all_graceful().await;
    api.shutdown().await;
    site_cancel.cancel();
    site_task.abort();
    let _ = fs::remove_dir_all(&data_dir);
    if let Err(payload) = result {
        std::panic::resume_unwind(payload);
    }
}

fn assert_no_cdp_transport_keys(val: &Value, context: &str) {
    match val {
        Value::Object(map) => {
            assert!(!map.contains_key("ws_url"), "{context} must not expose 'ws_url': {val}");
            assert!(!map.contains_key("debug_port"), "{context} must not expose 'debug_port': {val}");
            for (k, v) in map {
                assert_no_cdp_transport_keys(v, &format!("{context}.{k}"));
            }
        }
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                assert_no_cdp_transport_keys(item, &format!("{context}[{idx}]"));
            }
        }
        _ => {}
    }
}

async fn run_mcp_e2e_flow(data_dir: &PathBuf, site_port: u16, launcher: Arc<Launcher>) {
    let mut mcp = McpStdioClient::spawn(data_dir);

    // 1. initialize + notification + tools/list (all 29 tools) + fast pacing
    let init = mcp.rpc("initialize", json!({ "protocolVersion": "2024-11-05", "clientInfo": { "name": "live-e2e", "version": "1.0" } })).await;
    assert_eq!((init["result"]["protocolVersion"].as_str(), init["result"]["serverInfo"]["name"].as_str()), (Some("2024-11-05"), Some("antidebrowser-mcp")));
    mcp.write_json(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized", "params": {} })).await;
    assert_eq!(mcp.rpc("tools/list", json!({})).await["result"]["tools"].as_array().unwrap().len(), 29);

    let pacing = mcp.call_json("antidebrowser_set_pacing", json!({ "mode": "fast" })).await;
    assert_eq!((pacing["session_mode"].as_str(), pacing["effective_mode"].as_str(), pacing["persisted"].as_bool()), (Some("fast"), Some("normal"), Some(false)));

    // 2. Create normal profile (verify proxy redaction, then clear) + keep_open profile
    let normal_id = mcp.call_json("antidebrowser_profile_create", json!({
        "name": "MCP Worker Normal", "platform_os": "macos",
        "proxy_raw": "http://u_hidden:p_hidden_secret@198.51.100.42:8080",
        "group_name": "E2E", "tags": ["live", "mcp"], "notes": "normal e2e", "keep_open": false
    })).await["profile"]["id"].as_str().unwrap().to_owned();

    let listed_res = mcp.call("antidebrowser_profiles_list", json!({ "group": "E2E" })).await;
    assert!(!tool_text(&listed_res).contains("p_hidden_secret") && !tool_text(&listed_res).contains("u_hidden"));
    let listed_json: Value = serde_json::from_str(tool_text(&listed_res)).unwrap();
    assert_no_cdp_transport_keys(&listed_json, "antidebrowser_profiles_list");
    mcp.call("antidebrowser_profile_update", json!({ "profile_id": normal_id, "clear_proxy": true })).await;

    let keep_id = mcp.call_json("antidebrowser_profile_create", json!({
        "name": "MCP KeepOpen Agent", "platform_os": "macos", "keep_open": true
    })).await["profile"]["id"].as_str().unwrap().to_owned();

    // 3. Open normal profile headless & drive main fixture page
    let opened = mcp.call_json("antidebrowser_browser_open", json!({ "profile_id": normal_id, "headless": true })).await;
    assert_no_cdp_transport_keys(&opened, "antidebrowser_browser_open");
    assert_eq!((opened["owned_by_connection"].as_bool(), opened["keep_open"].as_bool(), opened["headless"].as_bool()), (Some(true), Some(false), Some(true)));
    let normal_port = launcher.runtime_view(&normal_id).await.and_then(|v| v.debug_port).expect("normal profile debug_port");

    let selected = mcp.call_json("antidebrowser_browser_select", json!({ "profile_id": normal_id })).await;
    assert_no_cdp_transport_keys(&selected, "antidebrowser_browser_select");
    assert!(selected["open_tabs"].as_array().is_some_and(|t| !t.is_empty()), "browser_select must include open_tabs: {selected}");
    let reopened_already = mcp.call_json("antidebrowser_browser_open", json!({ "profile_id": normal_id, "headless": true })).await;
    assert_no_cdp_transport_keys(&reopened_already, "antidebrowser_browser_open(already_open)");
    assert_eq!(reopened_already["already_open"], true);
    assert!(reopened_already["open_tabs"].as_array().is_some_and(|t| !t.is_empty()), "already_open browser_open must include open_tabs: {reopened_already}");
    let status = mcp.call_json("antidebrowser_browser_status", json!({ "profile_id": normal_id })).await;
    assert_no_cdp_transport_keys(&status, "antidebrowser_browser_status");

    assert_eq!(mcp.call_json("browser_navigate", json!({ "url": format!("http://127.0.0.1:{site_port}/") })).await["title"], "AntiDebrowser MCP Lab");
    let snap = mcp.call("browser_snapshot", json!({})).await;
    let snap_text = tool_text(&snap);
    assert!(snap_text.contains("AntiDebrowser MCP Lab"));

    assert_eq!(mcp.call_json("browser_type", json!({ "ref": extract_ref(snap_text, "Your name"), "text": "RustMCP", "clear": true })).await["typed"], true);
    assert_eq!(mcp.call_json("browser_click", json!({ "ref": extract_ref(snap_text, "Greet") })).await["clicked"], true);
    assert_eq!(mcp.call_json("browser_wait_for", json!({ "selector": "#result", "text": "Hello, RustMCP!", "timeout_ms": 5000 })).await["matched"], true);

    // 3a. #13 Single Enter in <textarea> produces exactly one newline (no double Enter).
    assert_eq!(mcp.call_json("browser_type", json!({ "ref": extract_ref(snap_text, "Notes"), "text": "Line1", "clear": true })).await["typed"], true);
    assert_eq!(mcp.call_json("browser_press_key", json!({ "key": "Enter" })).await["pressed"], true);
    assert_eq!(mcp.call_json("browser_type", json!({ "text": "Line2" })).await["typed"], true);
    let notes_val = mcp.call_json("browser_evaluate", json!({ "expression": "document.getElementById('notes-area').value" })).await;
    assert_eq!(notes_val["value"], json!("Line1\nLine2"), "single Enter in <textarea> must insert exactly 1 newline: {notes_val}");

    // 3b. Stealth DOM & isTrusted checks: zero DOM ref attributes, zero attribute mutations, trusted click/type/fill_form, ref file upload
    let fill_res = mcp.call_json("browser_fill_form", json!({
        "fields": [
            { "ref": extract_ref(snap_text, "textbox \"Bio\""), "value": "Human bio" },
            { "ref": extract_ref(snap_text, "Agree terms"), "value": "true", "kind": "checkbox" }
        ]
    })).await;
    assert_eq!(fill_res["all_succeeded"], true, "browser_fill_form failed: {fill_res}");

    let upload_tmp = std::env::temp_dir().join(format!("antidebrowser-live-upload-{}.txt", Uuid::new_v4()));
    fs::write(&upload_tmp, b"stealth upload").unwrap();
    let upload_res = mcp.call_json("browser_file_upload", json!({
        "ref": extract_ref(snap_text, "Upload file"),
        "paths": [upload_tmp.to_string_lossy()]
    })).await;
    let _ = fs::remove_file(&upload_tmp);
    assert_eq!(upload_res["uploaded"], true, "browser_file_upload by ref failed: {upload_res}");

    let stealth_eval = mcp.call_json("browser_evaluate", json!({
        "expression": concat!("({ dataAdbRefCount: document.querySelectorAll('[data-adb", "-ref]').length, attrMutations: window.__attrMutations, trustedLog: window.__trustedLog, bio: document.getElementById('bio-input').value, agreed: document.getElementById('agree-box').checked, uploadedFile: document.getElementById('file-input').files[0] ? document.getElementById('file-input').files[0].name : null })")
    })).await;
    assert_eq!(stealth_eval["value"]["dataAdbRefCount"], 0, "DOM must contain 0 ref attributes: {stealth_eval}");
    assert_eq!(stealth_eval["value"]["attrMutations"], json!([]), "MutationObserver must see 0 attribute mutations: {stealth_eval}");
    assert_eq!(stealth_eval["value"]["bio"], "Human bio");
    assert_eq!(stealth_eval["value"]["agreed"], true);
    assert!(stealth_eval["value"]["uploadedFile"].as_str().unwrap_or("").starts_with("antidebrowser-live-upload-"));
    for key in ["click", "input", "keydown", "checkboxClick"] {
        let arr = stealth_eval["value"]["trustedLog"][key].as_array().expect("trustedLog array");
        assert!(!arr.is_empty(), "expected non-empty trustedLog.{key}: {stealth_eval}");
        assert!(arr.iter().all(|v| v.as_bool() == Some(true)), "all {key} events must have isTrusted === true: {stealth_eval}");
    }

    let eval = mcp.call_json("browser_evaluate", json!({ "expression": "({ result: document.getElementById('result').textContent, webdriver: navigator.webdriver })" })).await;
    assert_eq!((eval["value"]["result"].as_str(), eval["value"]["webdriver"].as_bool()), (Some("Hello, RustMCP!"), Some(false)));

    let console = mcp.call_json("browser_console_messages", json!({ "clear": false })).await;
    assert!(console["messages"].as_array().unwrap().iter().any(|m| m["text"].as_str().unwrap_or("").contains("GREETED:RustMCP")));

    let shot = mcp.call("browser_take_screenshot", json!({ "full_page": false })).await;
    assert_eq!((shot["content"][0]["type"].as_str(), shot["content"][0]["mimeType"].as_str()), (Some("image"), Some("image/png")));
    let png = BASE64_STANDARD.decode(shot["content"][0]["data"].as_str().unwrap()).unwrap();
    assert!(png.len() > 100 && png.starts_with(b"\x89PNG\r\n\x1a\n"));

    // 3c. #31 Monotonic refs across snapshots: second snapshot produces disjoint refs and old ref fails as stale.
    let snap2 = mcp.call("browser_snapshot", json!({})).await;
    let snap2_text = tool_text(&snap2);
    let refs1 = extract_all_refs(snap_text);
    let refs2 = extract_all_refs(snap2_text);
    assert!(!refs1.is_empty() && !refs2.is_empty());
    assert!(refs1.is_disjoint(&refs2), "monotonic refs must not overlap across snapshots: refs1={refs1:?}, refs2={refs2:?}");
    let stale_ref = extract_ref(snap_text, "Greet");
    let stale_click = mcp.call_raw("browser_click", json!({ "ref": stale_ref })).await;
    assert_eq!(stale_click["isError"], true, "clicking stale ref from previous snapshot must fail: {stale_click}");

    // 3d. #22 Monotonic refs across navigation, #23 scaled iframe click, #29 wait_for(text) in iframe,
    //     #33 scroll inside iframe, #35 fill_form select/radio/checkbox error redaction, #41/#42 checks.
    assert_eq!(mcp.call_json("browser_navigate", json!({ "url": format!("http://127.0.0.1:{site_port}/iframe-host") })).await["title"], "Iframe Host Lab");
    let fsnap = mcp.call("browser_snapshot", json!({})).await;
    let ftext = tool_text(&fsnap);
    assert!(ftext.contains("Frame Button"), "snapshot must include same-origin iframe elements:\n{ftext}");
    assert!(ftext.contains("Scaled Frame Button"), "snapshot must include scaled same-origin iframe elements:\n{ftext}");
    assert!(!ftext.contains("Blocked Sandbox"), "sandboxed cross-origin iframe must be skipped safely:\n{ftext}");
    let (_, max_ref_before_nav) = ref_num_bounds(&refs2);
    let (min_ref_after_nav, max_ref_after_nav) = ref_num_bounds(&extract_all_refs(ftext));
    assert!(min_ref_after_nav > max_ref_before_nav, "refs must stay monotonic across navigations: prev_max={max_ref_before_nav}, next_min={min_ref_after_nav}");

    // #29: wait_for(text) traverses same-origin iframe.
    assert_eq!(mcp.call_json("browser_wait_for", json!({ "text": "Unique Iframe WaitFor Text", "timeout_ms": 5000 })).await["matched"], true);

    // #23: click inside transform: scale(0.5) iframe hits the button accurately.
    assert_eq!(mcp.call_json("browser_click", json!({ "ref": extract_ref(ftext, "Scaled Frame Button") })).await["clicked"], true);
    let scaled_eval = mcp.call_json("browser_evaluate", json!({
        "expression": "(() => { const w = document.getElementById('scaled-frame').contentWindow; return { clicked: w.__scaledClicked, trusted: w.__scaledTrusted }; })()"
    })).await;
    assert_eq!(scaled_eval["value"]["clicked"], json!(true), "click inside transform:scale(0.5) iframe missed button: {scaled_eval}");
    assert_eq!(scaled_eval["value"]["trusted"], json!(true), "click inside scaled iframe must be trusted: {scaled_eval}");

    // #33: browser_scroll on element inside same-origin iframe scrolls the iframe document.
    let fscroll = mcp.call_json("browser_scroll", json!({
        "ref": extract_ref(ftext, "Frame Button"),
        "direction": "down",
        "amount": 320
    })).await;
    assert_eq!(fscroll["scrolled"], json!(true), "iframe scroll failed: {fscroll}");
    let frame_scroll_y = mcp.call_json("browser_evaluate", json!({
        "expression": "document.getElementById('same-origin-frame').contentWindow.scrollY"
    })).await;
    assert!(frame_scroll_y["value"].as_f64().unwrap_or(0.0) > 0.0, "iframe window did not scroll: {frame_scroll_y} / {fscroll}");
    // Reset iframe scroll back to top before clicking Frame Button.
    let _ = mcp.call_json("browser_scroll", json!({ "ref": extract_ref(ftext, "Frame Button"), "direction": "up", "amount": 500 })).await;

    // #25: explicit target with overflow: hidden scrolls programmatically (Y & X),
    // overflow: clip is NOT scrolled, and ancestor walk still skips overflow: hidden wrappers.
    let hidden_y = mcp.call_json("browser_scroll", json!({
        "selector": "#hidden-carousel",
        "direction": "down",
        "amount": 120
    })).await;
    assert_eq!(hidden_y["mode"], json!("container"), "explicit overflow:hidden target must scroll as container: {hidden_y}");
    assert!(hidden_y["scroll_y"].as_f64().unwrap_or(0.0) > 0.0, "overflow:hidden container did not scroll Y: {hidden_y}");

    let hidden_x = mcp.call_json("browser_scroll", json!({
        "selector": "#hidden-carousel",
        "direction": "right",
        "amount": 100
    })).await;
    assert_eq!(hidden_x["mode"], json!("container"), "explicit overflow:hidden target must scroll X as container: {hidden_x}");
    assert!(hidden_x["scroll_x"].as_f64().unwrap_or(0.0) > 0.0, "overflow:hidden container did not scroll X: {hidden_x}");

    let clip_scroll = mcp.call_json("browser_scroll", json!({
        "selector": "#clip-box",
        "direction": "down",
        "amount": 120
    })).await;
    assert_ne!(clip_scroll["mode"], json!("container"), "overflow:clip target must not be treated as scroll container: {clip_scroll}");
    let clip_top = mcp.call_json("browser_evaluate", json!({
        "expression": "document.getElementById('clip-box').scrollTop"
    })).await;
    assert_eq!(clip_top["value"].as_f64().unwrap_or(-1.0), 0.0, "overflow:clip container must stay at scrollTop=0: {clip_top}");

    let ancestor_scroll = mcp.call_json("browser_scroll", json!({
        "selector": "#nested-in-hidden-btn",
        "direction": "down",
        "amount": 120
    })).await;
    assert_eq!(ancestor_scroll["mode"], json!("container"), "ancestor walk must find outer auto scroller: {ancestor_scroll}");
    let ancestor_tops = mcp.call_json("browser_evaluate", json!({
        "expression": "({ wrapper: document.getElementById('hidden-wrapper').scrollTop, outer: document.getElementById('outer-scroller').scrollTop })"
    })).await;
    assert_eq!(ancestor_tops["value"]["wrapper"].as_f64().unwrap_or(-1.0), 0.0, "ancestor walk must NOT scroll overflow:hidden wrapper: {ancestor_tops}");
    assert!(ancestor_tops["value"]["outer"].as_f64().unwrap_or(0.0) > 0.0, "ancestor walk must scroll outer overflow-y:auto container: {ancestor_tops}");

    assert_eq!(mcp.call_json("browser_hover", json!({ "ref": extract_ref(ftext, "Frame Button") })).await["hovered"], true);
    assert_eq!(mcp.call_json("browser_click", json!({ "ref": extract_ref(ftext, "Frame Button") })).await["clicked"], true);
    assert_eq!(mcp.call_json("browser_type", json!({ "ref": extract_ref(ftext, "Frame Input"), "text": "Hi!Привет", "clear": true })).await["typed"], true);
    assert_eq!(mcp.call_json("browser_select_option", json!({ "ref": extract_ref(ftext, "Frame Choice"), "values": ["two"] })).await["selected"], true);

    // #35: fill_form errors for select and radio must NOT echo plaintext secret values.
    let secret_select = "SecretSelectOpt!987";
    let secret_radio = "SecretRadioOpt!654";
    let redacted_fill = mcp.call_json("browser_fill_form", json!({
        "fields": [
            { "ref": extract_ref(ftext, "Frame Choice"), "value": secret_select, "kind": "select" },
            { "ref": extract_ref(ftext, "Plan Alpha"), "value": secret_radio, "kind": "radio" }
        ]
    })).await;
    assert_eq!(redacted_fill["all_succeeded"], json!(false), "invalid select/radio must fail: {redacted_fill}");
    assert_eq!(redacted_fill["failed_count"], json!(2));
    let redacted_str = redacted_fill.to_string();
    assert!(!redacted_str.contains(secret_select), "select error leaked secret value: {redacted_str}");
    assert!(!redacted_str.contains(secret_radio), "radio error leaked secret value: {redacted_str}");
    assert_eq!(redacted_fill["results"][0]["value_len"], json!(secret_select.chars().count()));
    assert_eq!(redacted_fill["results"][1]["value_len"], json!(secret_radio.chars().count()));

    let iframe_upload = std::env::temp_dir().join(format!("antidebrowser-iframe-upload-{}.txt", Uuid::new_v4()));
    fs::write(&iframe_upload, b"iframe upload").unwrap();
    let iframe_up_res = mcp.call_json("browser_file_upload", json!({
        "ref": extract_ref(ftext, "Frame Upload"),
        "paths": [iframe_upload.to_string_lossy()]
    })).await;
    let _ = fs::remove_file(&iframe_upload);
    assert_eq!(iframe_up_res["uploaded"], true, "iframe file_upload by ref failed: {iframe_up_res}");

    let secret_bad_num = "S3cr3t!Pass";
    let mismatch_res = mcp.call_json("browser_fill_form", json!({
        "fields": [{ "ref": extract_ref(ftext, "Frame Number"), "value": secret_bad_num, "kind": "text" }]
    })).await;
    assert_eq!(mismatch_res["all_succeeded"], false, "number input mismatch must fail: {mismatch_res}");
    assert_eq!(mismatch_res["results"][0]["mismatch"], true, "mismatch flag required: {mismatch_res}");
    assert_eq!(mismatch_res["results"][0]["expected_len"], secret_bad_num.chars().count());
    assert_eq!(mismatch_res["results"][0]["actual_len"], 2, "number input keeps only digits '33': {mismatch_res}");
    assert!(mismatch_res["results"][0].get("expected").is_none(), "must not expose expected: {mismatch_res}");
    assert!(mismatch_res["results"][0].get("actual").is_none(), "must not expose actual: {mismatch_res}");
    assert!(!mismatch_res.to_string().contains(secret_bad_num), "secret value leaked in fill_form error: {mismatch_res}");

    let feval = mcp.call_json("browser_evaluate", json!({
        "expression": concat!(
            "(() => {",
            " const fr = document.getElementById('same-origin-frame');",
            " const fdoc = fr.contentDocument;",
            " return {",
            "  state: fr.contentWindow.__frameState,",
            "  inputVal: fdoc.getElementById('frame-input').value,",
            "  selectVal: fdoc.getElementById('frame-select').value,",
            "  uploadedFile: fdoc.getElementById('frame-file').files[0] ? fdoc.getElementById('frame-file').files[0].name : null,",
            "  mainRefs: document.querySelectorAll('[data-adb", "-ref]').length,",
            "  frameRefs: fdoc.querySelectorAll('[data-adb", "-ref]').length",
            " };",
            "})()"
        )
    })).await;
    let fv = &feval["value"];
    assert_eq!(fv["state"]["hovered"], true, "iframe hover failed: {fv}");
    assert_eq!(fv["state"]["clicked"], true, "iframe click failed: {fv}");
    assert_eq!(fv["state"]["clickTrusted"], true, "iframe click must be trusted: {fv}");
    assert_eq!(fv["inputVal"], "Hi!Привет", "iframe type_text with Shift + Cyrillic failed: {fv}");
    assert_eq!(fv["selectVal"], "two", "iframe select_option failed: {fv}");
    assert!(fv["uploadedFile"].as_str().unwrap_or("").starts_with("antidebrowser-iframe-upload-"), "iframe file_upload failed: {fv}");
    assert_eq!(fv["mainRefs"], 0);
    assert_eq!(fv["frameRefs"], 0);
    let keydowns = fv["state"]["keydowns"].as_array().expect("keydowns array");
    assert!(keydowns.iter().any(|k| k["key"] == "H" && k["code"] == "KeyH" && k["shiftKey"] == true), "expected Shift+H keydown: {keydowns:?}");
    assert!(keydowns.iter().any(|k| k["key"] == "!" && k["code"] == "Digit1" && k["shiftKey"] == true), "expected Shift+! keydown: {keydowns:?}");
    assert!(keydowns.iter().any(|k| k["key"] == "i" && k["code"] == "KeyI" && k["shiftKey"] == false), "expected unshifted i keydown: {keydowns:?}");

    // 4. Modal (0x0 wrapper), display:contents, visibility override, and open Shadow DOM
    assert_eq!(mcp.call_json("browser_navigate", json!({ "url": format!("http://127.0.0.1:{site_port}/modal-shadow") })).await["title"], "Modal and Shadow DOM Lab");
    let msnap = mcp.call("browser_snapshot", json!({})).await;
    let mtext = tool_text(&msnap);
    for forbidden in ["Aria Hidden Secret", "Display None Secret", "Inert Secret", "Opacity Zero Secret", "Still Hidden", "SuperSecretPass123"] {
        assert!(!mtext.contains(forbidden), "snapshot leaked hidden '{forbidden}':\n{mtext}");
    }
    assert!(mtext.contains("••••"), "snapshot must mask data-adb-secret-filled value:\n{mtext}");
    let _ = extract_ref(mtext, "Heading Link");
    let _ = extract_ref(mtext, "Role Tab Item");
    let _ = extract_ref(mtext, "Editable Note");
    for label in ["Continue with Google", "Contents Button", "Visible Inside Hidden", "Shadow DOM Button"] {
        assert_eq!(mcp.call_json("browser_click", json!({ "ref": extract_ref(mtext, label) })).await["clicked"], true);
    }
    assert_eq!(mcp.call_json("browser_type", json!({ "ref": extract_ref(mtext, "Shadow Field"), "text": "ShadowValue", "clear": true })).await["typed"], true);
    let meval = mcp.call_json("browser_evaluate", json!({
        "expression": "({ clicks: window.__clicks, shadowVal: document.getElementById('shadow-host').shadowRoot.getElementById('shadow-input').value })"
    })).await;
    assert_eq!(meval["value"]["clicks"], json!(["google", "contents", "vis-visible", "shadow"]));
    assert_eq!(meval["value"]["shadowVal"], "ShadowValue");

    // 4b. <a target="_blank"> click opens a background tab silently without native mouse dispatch;
    //     <a target="_blank" onclick="..."> still clicks natively.
    let onclick_res = mcp.call_json("browser_click", json!({ "ref": extract_ref(mtext, "Blank Onclick") })).await;
    assert_eq!(onclick_res["clicked"], true);
    assert!(onclick_res.get("opened_background_tab").is_none());
    let clicks_after_onclick = mcp.call_json("browser_evaluate", json!({ "expression": "window.__clicks" })).await;
    assert_eq!(clicks_after_onclick["value"], json!(["google", "contents", "vis-visible", "shadow", "blank-onclick"]));

    let blank_res = mcp.call_json("browser_click", json!({ "ref": extract_ref(mtext, "Open Blank Tab") })).await;
    assert_eq!(blank_res["clicked"], true);
    assert_eq!(blank_res["opened_background_tab"], true);
    let blank_tid = blank_res["tab_id"].as_str().expect("blank tab_id").to_owned();
    assert_eq!(blank_res["url"].as_str().unwrap(), format!("http://127.0.0.1:{site_port}/blank-target"));
    let blank_snap = mcp.call("browser_snapshot", json!({})).await;
    let blank_text = tool_text(&blank_snap);
    assert!(blank_text.contains("Blank Target Reached"));
    let (_, max_modal_ref) = ref_num_bounds(&extract_all_refs(mtext));
    assert!(max_modal_ref > max_ref_after_nav, "modal refs must continue growing after iframe page");
    mcp.call("browser_tabs", json!({ "action": "close", "target_id": blank_tid })).await;

    // 5. Background tab open/list/close + #22 monotonic refs across tabs
    let new_tid = mcp.call_json("browser_tabs", json!({ "action": "new", "url": format!("http://127.0.0.1:{site_port}/") })).await["tab"]["target_id"].as_str().unwrap().to_owned();
    assert!(mcp.call_json("browser_tabs", json!({ "action": "list" })).await["tabs"].as_array().unwrap().len() >= 2);
    let new_tab_snap = mcp.call("browser_snapshot", json!({})).await;
    let (min_new_tab_ref, _) = ref_num_bounds(&extract_all_refs(tool_text(&new_tab_snap)));
    assert!(min_new_tab_ref > max_modal_ref, "refs on newly opened tab must stay monotonic: prev_max={max_modal_ref}, new_tab_min={min_new_tab_ref}");
    mcp.call("browser_tabs", json!({ "action": "close", "target_id": new_tid })).await;

    // 6. keep_open stays windowed & alive on close and EOF; normal profile closes on close and EOF
    let opened_keep = mcp.call_json("antidebrowser_browser_open", json!({ "profile_id": keep_id, "headless": true })).await;
    assert_no_cdp_transport_keys(&opened_keep, "antidebrowser_browser_open(keep_open)");
    assert_eq!((opened_keep["keep_open"].as_bool(), opened_keep["headless"].as_bool(), opened_keep["owned_by_connection"].as_bool()), (Some(true), Some(false), Some(false)));
    let keep_port = launcher.runtime_view(&keep_id).await.and_then(|v| v.debug_port).expect("keep_open profile debug_port");

    let closed_keep = mcp.call_json("antidebrowser_browser_close", json!({ "profile_id": keep_id })).await;
    assert_eq!((closed_keep["closed"].as_bool(), closed_keep["kept_open"].as_bool()), (Some(false), Some(true)));
    assert!(fetch_cdp_version(keep_port, Duration::from_secs(2)).await.is_ok());

    let closed_normal = mcp.call_json("antidebrowser_browser_close", json!({ "profile_id": normal_id })).await;
    assert_eq!((closed_normal["closed"].as_bool(), closed_normal["kept_open"].as_bool()), (Some(true), Some(false)));
    assert!(fetch_cdp_version(normal_port, Duration::from_millis(600)).await.is_err());

    let reopened = mcp.call_json("antidebrowser_browser_open", json!({ "profile_id": normal_id, "headless": true })).await;
    assert_no_cdp_transport_keys(&reopened, "antidebrowser_browser_open(reopened)");
    assert_eq!(reopened["owned_by_connection"], true);
    let reopened_port = launcher.runtime_view(&normal_id).await.and_then(|v| v.debug_port).expect("reopened profile debug_port");

    mcp.close_stdin_and_wait().await;
    assert!(fetch_cdp_version(reopened_port, Duration::from_millis(600)).await.is_err());
    assert!(fetch_cdp_version(keep_port, Duration::from_secs(2)).await.is_ok());
    assert!(launcher.runtime_view(&keep_id).await.is_some());
}
