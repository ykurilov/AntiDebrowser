//! Live end-to-end test for `antidebrowser-mcp` binary over stdio against a real Chromium instance,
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
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>AntiDebrowser MCP Lab</title>
</head>
<body>
  <h1>AntiDebrowser MCP Lab</h1>
  <form id="greet-form" onsubmit="event.preventDefault();">
    <label for="name-input">Your name</label>
    <input id="name-input" type="text" placeholder="Your name" value="OldValue" />
    <button id="submit-btn" type="button">Greet</button>
  </form>
  <div id="result">Waiting...</div>
  <script>
    document.getElementById('submit-btn').addEventListener('click', function () {
      var v = document.getElementById('name-input').value;
      document.getElementById('result').textContent = 'Hello, ' + v + '!';
      console.log('GREETED:' + v);
    });
  </script>
</body>
</html>"#;

const MODAL_SHADOW_PAGE_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Modal and Shadow DOM Lab</title>
</head>
<body>
  <h1>Modal and Shadow DOM Lab</h1>

  <!-- 1. Suno/Radix pattern: 0x0 wrapper containing fixed modal -->
  <div style="height:0;width:0;overflow:visible">
    <div style="position:fixed;top:20px;left:20px;width:240px;height:60px;background:#eee">
      <button id="google-btn" type="button">Continue with Google</button>
    </div>
  </div>

  <!-- 2. display:contents wrapper -->
  <div style="display:contents">
    <button id="contents-btn" type="button" style="margin-top:100px">Contents Button</button>
  </div>

  <!-- 3. visibility:hidden ancestor with visibility:visible descendant -->
  <div style="visibility:hidden">
    <button id="vis-visible-btn" type="button" style="visibility:visible">Visible Inside Hidden</button>
    <button id="still-hidden-btn" type="button">Still Hidden</button>
  </div>

  <!-- 4. Open Shadow DOM host -->
  <div id="shadow-host"></div>

  <!-- 5. Truly hidden subtrees that MUST remain pruned -->
  <div aria-hidden="true"><button type="button">Aria Hidden Secret</button></div>
  <div style="display:none"><button type="button">Display None Secret</button></div>
  <div inert><button type="button">Inert Secret</button></div>
  <div style="opacity:0"><button type="button">Opacity Zero Secret</button></div>

  <div id="click-log"></div>
  <script>
    window.__clicks = [];
    function recordClick(name) {
      window.__clicks.push(name);
      document.getElementById('click-log').textContent = window.__clicks.join(',');
    }
    document.getElementById('google-btn').addEventListener('click', () => recordClick('google'));
    document.getElementById('contents-btn').addEventListener('click', () => recordClick('contents'));
    document.getElementById('vis-visible-btn').addEventListener('click', () => recordClick('vis-visible'));

    const host = document.getElementById('shadow-host');
    const sr = host.attachShadow({ mode: 'open' });
    sr.innerHTML = '<button id="shadow-btn" type="button">Shadow DOM Button</button><input id="shadow-input" type="text" placeholder="Shadow Field" />';
    sr.getElementById('shadow-btn').addEventListener('click', () => recordClick('shadow'));
  </script>
</body>
</html>"#;

struct McpStdioClient {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl McpStdioClient {
    fn spawn(data_dir: &PathBuf) -> Self {
        let bin = env!("CARGO_BIN_EXE_antidebrowser-mcp");
        let mut child = Command::new(bin)
            .env("ANTIDEBROWSER_DATA_DIR", data_dir)
            .env("ANTIDEBROWSER_NO_AUTOSTART", "1")
            .env("RUST_LOG", "warn")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn antidebrowser-mcp binary");

        let stdin = child.stdin.take().expect("mcp stdin");
        let stdout = BufReader::new(child.stdout.take().expect("mcp stdout"));
        Self {
            child,
            stdin: Some(stdin),
            stdout,
            next_id: 1,
        }
    }

    async fn send_notification(&mut self, method: &str, params: Value) {
        let payload = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        });
        let stdin = self.stdin.as_mut().expect("stdin still open");
        stdin
            .write_all(format!("{payload}\n").as_bytes())
            .await
            .expect("write notification");
        stdin.flush().await.expect("flush notification");
    }

    async fn rpc(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;

        let payload = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let stdin = self.stdin.as_mut().expect("stdin still open");
        stdin
            .write_all(format!("{payload}\n").as_bytes())
            .await
            .expect("write rpc request");
        stdin.flush().await.expect("flush rpc request");

        let mut line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(90), self.stdout.read_line(&mut line))
            .await
            .expect("MCP stdout response timed out")
            .expect("read MCP stdout line");
        assert!(n > 0, "MCP server closed stdout unexpectedly while awaiting {method}");

        let resp: Value = serde_json::from_str(line.trim())
            .unwrap_or_else(|e| panic!("MCP stdout emitted non-JSON ({e}): {line:?}"));
        assert_eq!(resp["id"], id, "mismatched JSON-RPC id for {method}");
        resp
    }

    async fn call_tool(&mut self, name: &str, arguments: Value) -> Value {
        let resp = self
            .rpc(
                "tools/call",
                json!({
                    "name": name,
                    "arguments": arguments,
                }),
            )
            .await;
        assert!(
            resp.get("error").is_none(),
            "tools/call '{name}' returned JSON-RPC error: {resp}"
        );
        let result = resp["result"].clone();
        assert_eq!(
            result["isError"], false,
            "tool '{name}' returned isError=true: {result}"
        );
        result
    }

    async fn close_stdin_and_wait(&mut self) {
        drop(self.stdin.take());
        let status = tokio::time::timeout(Duration::from_secs(20), self.child.wait())
            .await
            .expect("antidebrowser-mcp did not exit promptly after stdin EOF")
            .expect("wait on antidebrowser-mcp");
        assert!(status.success(), "antidebrowser-mcp exited with {status}");
    }
}

fn tool_text(result: &Value) -> &str {
    result["content"][0]["text"]
        .as_str()
        .expect("tool text content")
}

fn tool_json(result: &Value) -> Value {
    serde_json::from_str(tool_text(result))
        .unwrap_or_else(|e| panic!("expected JSON text in tool result ({e}): {result}"))
}

fn extract_ref_from_snapshot(snapshot: &str, needle: &str) -> Option<String> {
    for line in snapshot.lines() {
        if line.contains(needle) {
            if let Some(start) = line.find("[ref=") {
                let after = &line[start + 5..];
                if let Some(end) = after.find(']') {
                    return Some(after[..end].to_owned());
                }
            }
        }
    }
    None
}

async fn start_fixture_http_server() -> (u16, CancellationToken, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fixture HTTP server");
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
                        let n = tokio::time::timeout(Duration::from_secs(2), sock.read(&mut buf))
                            .await
                            .ok()
                            .and_then(Result::ok)
                            .unwrap_or(0);
                        let req_head = String::from_utf8_lossy(&buf[..n]);
                        let body = if req_head.starts_with("GET /modal-shadow") {
                            MODAL_SHADOW_PAGE_HTML
                        } else {
                            TEST_PAGE_HTML
                        };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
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
    let data_dir = std::env::temp_dir().join(format!("antidebrowser-live-mcp-{}", Uuid::new_v4()));
    fs::create_dir_all(&data_dir).expect("create temp data_dir");

    let runtimes = discover_runtimes(&data_dir, None);
    if runtimes.is_empty() {
        eprintln!("SKIP live_mcp_end_to_end_against_real_chromium: no Chromium runtime found on host");
        let _ = fs::remove_dir_all(&data_dir);
        return;
    }

    let store = Arc::new(Store::open(&data_dir.join("antidebrowser.sqlite")).expect("open store"));
    let launcher = Arc::new(Launcher::new(store.clone(), data_dir.clone()));
    let api = LocalApiHandle::start(
        store.clone(),
        launcher.clone(),
        data_dir.clone(),
        "0.1.0-live-test".to_owned(),
    )
    .await
    .expect("start LocalApiHandle");

    let (site_port, site_cancel, site_task) = start_fixture_http_server().await;

    // Catch any assertion panic so Chromium processes are ALWAYS stopped cleanly.
    let test_result = std::panic::AssertUnwindSafe(run_mcp_e2e_flow(
        &data_dir,
        site_port,
        launcher.clone(),
    ))
    .catch_unwind()
    .await;

    // Guaranteed cleanup even if an assertion failed.
    launcher.stop_all_graceful().await;
    api.shutdown().await;
    site_cancel.cancel();
    site_task.abort();
    let _ = fs::remove_dir_all(&data_dir);

    if let Err(panic_payload) = test_result {
        std::panic::resume_unwind(panic_payload);
    }
}

async fn run_mcp_e2e_flow(data_dir: &PathBuf, site_port: u16, launcher: Arc<Launcher>) {
    let mut mcp = McpStdioClient::spawn(data_dir);

    // 1. initialize + notifications/initialized + tools/list
    let init = mcp
        .rpc(
            "initialize",
            json!({
                "protocolVersion": "2024-11-05",
                "clientInfo": { "name": "live-e2e", "version": "1.0" }
            }),
        )
        .await;
    assert_eq!(init["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(init["result"]["serverInfo"]["name"], "antidebrowser-mcp");

    mcp.send_notification("notifications/initialized", json!({}))
        .await;

    let list = mcp.rpc("tools/list", json!({})).await;
    let tools = list["result"]["tools"].as_array().expect("tools array");
    assert_eq!(tools.len(), 29, "expected all 29 MCP tools");

    // Verify antidebrowser_set_pacing works live and speeds up localhost fixture test
    let pacing_fast = tool_json(
        &mcp.call_tool("antidebrowser_set_pacing", json!({ "mode": "fast" }))
            .await,
    );
    assert_eq!(pacing_fast["session_mode"], "fast");
    assert_eq!(pacing_fast["effective_mode"], "fast");
    assert_eq!(pacing_fast["persisted"], false);

    // 2. Create normal profile (with proxy first to verify redaction, then clear proxy) + keep_open profile
    let created_normal = tool_json(
        &mcp.call_tool(
            "antidebrowser_profile_create",
            json!({
                "name": "MCP Worker Normal",
                "platform_os": "macos",
                "proxy_raw": "http://u_hidden:p_hidden_secret@198.51.100.42:8080",
                "group_name": "E2E",
                "tags": ["live", "mcp"],
                "notes": "normal e2e profile",
                "keep_open": false
            }),
        )
        .await,
    );
    let normal_id = created_normal["profile"]["id"]
        .as_str()
        .expect("normal profile id")
        .to_owned();

    // Verify list redacts proxy password/username
    let listed_raw = mcp
        .call_tool("antidebrowser_profiles_list", json!({ "group": "E2E" }))
        .await;
    let listed_txt = tool_text(&listed_raw);
    assert!(!listed_txt.contains("p_hidden_secret"));
    assert!(!listed_txt.contains("u_hidden"));

    // Clear proxy so profile connects directly to our local 127.0.0.1 fixture site
    let _ = mcp
        .call_tool(
            "antidebrowser_profile_update",
            json!({
                "profile_id": normal_id,
                "clear_proxy": true
            }),
        )
        .await;

    let created_keep = tool_json(
        &mcp.call_tool(
            "antidebrowser_profile_create",
            json!({
                "name": "MCP KeepOpen Agent",
                "platform_os": "macos",
                "keep_open": true
            }),
        )
        .await,
    );
    let keep_id = created_keep["profile"]["id"]
        .as_str()
        .expect("keep_open profile id")
        .to_owned();

    // 3. Open normal profile in headless mode
    let opened_normal = tool_json(
        &mcp.call_tool(
            "antidebrowser_browser_open",
            json!({
                "profile_id": normal_id,
                "headless": true
            }),
        )
        .await,
    );
    assert_eq!(opened_normal["profile_id"], normal_id);
    assert_eq!(opened_normal["owned_by_connection"], true);
    assert_eq!(opened_normal["keep_open"], false);
    assert_eq!(opened_normal["headless"], true);
    let normal_port = opened_normal["debug_port"]
        .as_u64()
        .expect("normal debug_port") as u16;

    // 4. Navigate to local fixture site
    let site_url = format!("http://127.0.0.1:{site_port}/");
    let nav = tool_json(
        &mcp.call_tool("browser_navigate", json!({ "url": site_url }))
            .await,
    );
    assert_eq!(nav["title"], "AntiDebrowser MCP Lab");

    // 5. Snapshot -> find [ref=e...] for input and button
    let snap_res = mcp.call_tool("browser_snapshot", json!({})).await;
    let snap_text = tool_text(&snap_res);
    assert!(
        snap_text.contains("AntiDebrowser MCP Lab"),
        "snapshot missing heading: {snap_text}"
    );
    let input_ref = extract_ref_from_snapshot(snap_text, "Your name")
        .unwrap_or_else(|| panic!("snapshot missing input ref:\n{snap_text}"));
    let button_ref = extract_ref_from_snapshot(snap_text, "Greet")
        .unwrap_or_else(|| panic!("snapshot missing button ref:\n{snap_text}"));

    // 6. Type into input via ref (with clear=true)
    let typed = tool_json(
        &mcp.call_tool(
            "browser_type",
            json!({
                "ref": input_ref,
                "text": "RustMCP",
                "clear": true
            }),
        )
        .await,
    );
    assert_eq!(typed["typed"], true);

    // 7. Click submit button via ref
    let clicked = tool_json(
        &mcp.call_tool("browser_click", json!({ "ref": button_ref }))
            .await,
    );
    assert_eq!(clicked["clicked"], true);

    // 8. Wait for updated DOM result text
    let waited = tool_json(
        &mcp.call_tool(
            "browser_wait_for",
            json!({
                "selector": "#result",
                "text": "Hello, RustMCP!",
                "timeout_ms": 5000
            }),
        )
        .await,
    );
    assert_eq!(waited["matched"], true);

    // 9. Evaluate DOM result + navigator.webdriver === false
    let eval_dom = tool_json(
        &mcp.call_tool(
            "browser_evaluate",
            json!({
                "expression": "({ result: document.getElementById('result').textContent, webdriver: navigator.webdriver })"
            }),
        )
        .await,
    );
    assert_eq!(eval_dom["value"]["result"], "Hello, RustMCP!");
    assert_eq!(
        eval_dom["value"]["webdriver"], false,
        "navigator.webdriver MUST be false"
    );

    // 10. Console messages captured GREETED:RustMCP
    let console = tool_json(
        &mcp.call_tool("browser_console_messages", json!({ "clear": false }))
            .await,
    );
    let msgs = console["messages"].as_array().expect("console messages");
    assert!(
        msgs.iter()
            .any(|m| m["text"].as_str().unwrap_or("").contains("GREETED:RustMCP")),
        "expected GREETED:RustMCP in console messages, got: {console}"
    );

    // 11. Take screenshot -> verify valid PNG magic bytes (\x89PNG\r\n\x1a\n)
    let shot_res = mcp
        .call_tool("browser_take_screenshot", json!({ "full_page": false }))
        .await;
    assert_eq!(shot_res["content"][0]["type"], "image");
    assert_eq!(shot_res["content"][0]["mimeType"], "image/png");
    let b64 = shot_res["content"][0]["data"]
        .as_str()
        .expect("base64 png data");
    let png_bytes = BASE64_STANDARD.decode(b64).expect("decode screenshot base64");
    assert!(
        png_bytes.len() > 100 && png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
        "screenshot must be a valid PNG (len={})",
        png_bytes.len()
    );

    // 11b. Modal (0x0 wrapper), display:contents, visibility:visible-inside-hidden, and open Shadow DOM
    let modal_url = format!("http://127.0.0.1:{site_port}/modal-shadow");
    let modal_nav = tool_json(
        &mcp.call_tool("browser_navigate", json!({ "url": modal_url }))
            .await,
    );
    assert_eq!(modal_nav["title"], "Modal and Shadow DOM Lab");

    let modal_snap_res = mcp.call_tool("browser_snapshot", json!({})).await;
    let modal_snap = tool_text(&modal_snap_res);

    // Must find interactive elements inside 0x0 modal wrapper, display:contents, visibility override, and open Shadow DOM
    let google_ref = extract_ref_from_snapshot(modal_snap, "Continue with Google")
        .unwrap_or_else(|| panic!("snapshot missing 0x0 modal button:\n{modal_snap}"));
    let contents_ref = extract_ref_from_snapshot(modal_snap, "Contents Button")
        .unwrap_or_else(|| panic!("snapshot missing display:contents button:\n{modal_snap}"));
    let vis_ref = extract_ref_from_snapshot(modal_snap, "Visible Inside Hidden")
        .unwrap_or_else(|| panic!("snapshot missing visibility:visible descendant:\n{modal_snap}"));
    let shadow_btn_ref = extract_ref_from_snapshot(modal_snap, "Shadow DOM Button")
        .unwrap_or_else(|| panic!("snapshot missing open Shadow DOM button:\n{modal_snap}"));
    let shadow_input_ref = extract_ref_from_snapshot(modal_snap, "Shadow Field")
        .unwrap_or_else(|| panic!("snapshot missing open Shadow DOM input:\n{modal_snap}"));

    // Must NOT include truly hidden subtrees
    for forbidden in [
        "Aria Hidden Secret",
        "Display None Secret",
        "Inert Secret",
        "Opacity Zero Secret",
        "Still Hidden",
    ] {
        assert!(
            !modal_snap.contains(forbidden),
            "snapshot must not contain hidden element '{forbidden}':\n{modal_snap}"
        );
    }

    // Click all discovered buttons via their data-adb-ref handles (including Shadow DOM)
    for r in [&google_ref, &contents_ref, &vis_ref, &shadow_btn_ref] {
        let click_res = tool_json(
            &mcp.call_tool("browser_click", json!({ "ref": r }))
                .await,
        );
        assert_eq!(click_res["clicked"], true, "click failed for ref={r}");
    }

    // Type into input inside open Shadow DOM via ref
    let shadow_typed = tool_json(
        &mcp.call_tool(
            "browser_type",
            json!({
                "ref": shadow_input_ref,
                "text": "ShadowValue",
                "clear": true
            }),
        )
        .await,
    );
    assert_eq!(shadow_typed["typed"], true);

    let modal_eval = tool_json(
        &mcp.call_tool(
            "browser_evaluate",
            json!({
                "expression": "({ clicks: window.__clicks, shadowVal: document.getElementById('shadow-host').shadowRoot.getElementById('shadow-input').value })"
            }),
        )
        .await,
    );
    assert_eq!(
        modal_eval["value"]["clicks"],
        json!(["google", "contents", "vis-visible", "shadow"])
    );
    assert_eq!(modal_eval["value"]["shadowVal"], "ShadowValue");

    // 12. Background tab open/list/select/close
    let new_tab = tool_json(
        &mcp.call_tool(
            "browser_tabs",
            json!({ "action": "new", "url": "about:blank" }),
        )
        .await,
    );
    let new_tid = new_tab["tab"]["target_id"]
        .as_str()
        .expect("new tab target_id")
        .to_owned();
    let tabs_list = tool_json(&mcp.call_tool("browser_tabs", json!({ "action": "list" })).await);
    assert!(
        tabs_list["tabs"].as_array().unwrap().len() >= 2,
        "expected at least 2 open tabs"
    );
    let _ = mcp
        .call_tool(
            "browser_tabs",
            json!({ "action": "close", "target_id": new_tid }),
        )
        .await;

    // 13. Open keep_open profile requesting headless=true -> MUST NOT conflict, stays windowed, owned_by_connection=false
    let opened_keep = tool_json(
        &mcp.call_tool(
            "antidebrowser_browser_open",
            json!({
                "profile_id": keep_id,
                "headless": true
            }),
        )
        .await,
    );
    assert_eq!(opened_keep["profile_id"], keep_id);
    assert_eq!(opened_keep["keep_open"], true);
    assert_eq!(opened_keep["headless"], false);
    assert_eq!(opened_keep["owned_by_connection"], false);
    let keep_port = opened_keep["debug_port"]
        .as_u64()
        .expect("keep_open debug_port") as u16;

    // Closing keep_open via MCP MUST return kept_open=true and keep Chromium alive!
    let closed_keep = tool_json(
        &mcp.call_tool(
            "antidebrowser_browser_close",
            json!({ "profile_id": keep_id }),
        )
        .await,
    );
    assert_eq!(closed_keep["closed"], false);
    assert_eq!(closed_keep["kept_open"], true);
    assert_eq!(closed_keep["keep_open"], true);
    assert!(
        fetch_cdp_version(keep_port, Duration::from_secs(2))
            .await
            .is_ok(),
        "keep_open Chromium must remain alive after MCP close"
    );

    // 14. Closing normal profile via MCP MUST cleanly close Chromium
    let closed_normal = tool_json(
        &mcp.call_tool(
            "antidebrowser_browser_close",
            json!({ "profile_id": normal_id }),
        )
        .await,
    );
    assert_eq!(closed_normal["closed"], true);
    assert_eq!(closed_normal["kept_open"], false);
    assert!(
        fetch_cdp_version(normal_port, Duration::from_millis(600))
            .await
            .is_err(),
        "normal profile Chromium must be closed after MCP close"
    );

    // 15. Re-open normal profile (owned_by_connection=true), then close MCP stdin (EOF):
    //     EOF MUST close normal profile while leaving keep_open profile alive!
    let reopened_normal = tool_json(
        &mcp.call_tool(
            "antidebrowser_browser_open",
            json!({
                "profile_id": normal_id,
                "headless": true
            }),
        )
        .await,
    );
    assert_eq!(reopened_normal["owned_by_connection"], true);
    let reopened_port = reopened_normal["debug_port"]
        .as_u64()
        .expect("reopened debug_port") as u16;

    mcp.close_stdin_and_wait().await;

    assert!(
        fetch_cdp_version(reopened_port, Duration::from_millis(600))
            .await
            .is_err(),
        "owned normal profile must be closed automatically on MCP stdin EOF"
    );
    assert!(
        fetch_cdp_version(keep_port, Duration::from_secs(2))
            .await
            .is_ok(),
        "keep_open profile MUST stay alive after MCP stdin EOF"
    );

    // Sanity check runtime view still tracks keep_open until explicit app shutdown
    assert!(launcher.runtime_view(&keep_id).await.is_some());
}
