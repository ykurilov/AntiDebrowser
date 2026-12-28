#!/usr/bin/env python3
"""End-to-end verification of the Windows NSIS installer and automatic Patched Chromium 155 install.

Runs strictly on GitHub-hosted Windows Actions runners.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time
from pathlib import Path


def ensure_github_hosted_windows() -> None:
    if not (
        os.environ.get("GITHUB_ACTIONS") == "true"
        and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
        and os.name == "nt"
    ):
        raise SystemExit(
            "Refusing to run: scripts/windows-runtime-check.py is restricted to "
            "GitHub-hosted Windows Actions runners."
        )


def find_nsis_installer(repo_root: Path) -> Path:
    nsis_dir = repo_root / "target" / "release" / "bundle" / "nsis"
    candidates = sorted(
        nsis_dir.glob("*.exe"),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    if not candidates:
        raise RuntimeError(f"No NSIS installer (.exe) found in {nsis_dir}")
    return candidates[0]


def find_installed_binary(install_dir: Path, expected_lower: str) -> Path:
    if not install_dir.is_dir():
        raise RuntimeError(f"Install directory not found: {install_dir}")
    for entry in install_dir.iterdir():
        if entry.is_file() and entry.name.lower() == expected_lower:
            return entry
    raise RuntimeError(f"Expected binary {expected_lower} not found in {install_dir}")


def read_active_runtime_id(db_path: Path) -> str | None:
    if not db_path.is_file():
        return None
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=2.0)
        try:
            row = conn.execute(
                "SELECT value_json FROM settings WHERE key = 'app_settings'"
            ).fetchone()
        finally:
            conn.close()
    except sqlite3.Error:
        return None
    if not row or not row[0]:
        return None
    try:
        payload = json.loads(row[0])
    except json.JSONDecodeError:
        return None
    val = payload.get("active_runtime_id")
    return val if isinstance(val, str) and val.strip() else None


def stop_process_gracefully(proc: subprocess.Popen[bytes], label: str, timeout: float = 20.0) -> None:
    if proc.poll() is not None:
        return
    # Send WM_CLOSE via taskkill without /F first so the Tauri window closes cleanly.
    subprocess.run(
        ["taskkill", "/PID", str(proc.pid)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            print(f"[{label}] exited cleanly with code {proc.returncode}", flush=True)
            return
        time.sleep(0.5)
    print(f"[{label}] still running after {timeout}s, terminating process tree...", flush=True)
    subprocess.run(
        ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()


def wait_for_auto_install(
    proc: subprocess.Popen[bytes],
    db_path: Path,
    data_dir: Path,
    timeout_secs: float = 300.0,
) -> str:
    deadline = time.monotonic() + timeout_secs
    last_log = 0.0
    while time.monotonic() < deadline:
        rc = proc.poll()
        if rc is not None:
            raise RuntimeError(
                f"antidebrowser.exe exited unexpectedly with code {rc} before auto-install completed"
            )
        selected = read_active_runtime_id(db_path)
        if selected and selected.startswith("managed-patched-chromium-"):
            print(f"[auto-install] detected active_runtime_id={selected}", flush=True)
            return selected
        now = time.monotonic()
        if now - last_log >= 15.0:
            last_log = now
            runtimes_dir = data_dir / "runtimes"
            entries = (
                sorted(p.name for p in runtimes_dir.iterdir())
                if runtimes_dir.is_dir()
                else []
            )
            print(
                f"[auto-install] waiting... db_exists={db_path.is_file()} "
                f"active_runtime_id={selected!r} runtimes_entries={entries}",
                flush=True,
            )
        time.sleep(1.5)
    raise TimeoutError(
        f"Timed out after {timeout_secs}s waiting for automatic Patched Chromium 155 install "
        f"in {db_path}"
    )


def verify_chromium_headless(chrome_exe: Path) -> None:
    if not chrome_exe.is_file():
        raise RuntimeError(f"Expected Chromium binary not found at {chrome_exe}")
    print(f"[headless] running {chrome_exe} --headless --dump-dom ...", flush=True)
    res = subprocess.run(
        [
            str(chrome_exe),
            "--headless",
            "--disable-gpu",
            "--no-sandbox",
            "--dump-dom",
            "data:text/html,<p>windows-runtime-ok</p>",
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(
            f"chrome.exe --headless failed (exit {res.returncode}):\n"
            f"stdout:\n{res.stdout}\nstderr:\n{res.stderr}"
        )
    if "windows-runtime-ok" not in res.stdout:
        raise RuntimeError(
            f"Expected 'windows-runtime-ok' in headless DOM output, got:\n{res.stdout}"
        )
    print("[headless] rendered data:text/html,<p>windows-runtime-ok</p> OK", flush=True)


def main() -> int:
    ensure_github_hosted_windows()

    repo_root = Path(__file__).resolve().parent.parent
    installer = find_nsis_installer(repo_root)
    print(f"[install] found NSIS installer: {installer}", flush=True)

    local_appdata = Path(os.environ["LOCALAPPDATA"])
    appdata = Path(os.environ["APPDATA"])
    install_dir = local_appdata / "AntiDebrowser"
    data_dir = appdata / "com.antidebrowser.desktop"

    if data_dir.exists():
        print(f"[setup] cleaning previous data dir: {data_dir}", flush=True)
        shutil.rmtree(data_dir)

    print("[install] running silent NSIS install (/S)...", flush=True)
    subprocess.run([str(installer), "/S"], check=True, timeout=180)

    app_exe = find_installed_binary(install_dir, "antidebrowser.exe")
    mcp_exe = find_installed_binary(install_dir, "antidebrowser-mcp.exe")
    print(f"[install] verified binaries: {app_exe} and {mcp_exe}", flush=True)

    db_path = data_dir / "antidebrowser.sqlite"

    print("[run-1] launching AntiDebrowser for first-run automatic Patched Chromium 155 install...", flush=True)
    proc1 = subprocess.Popen([str(app_exe)])
    try:
        selected = wait_for_auto_install(proc1, db_path, data_dir, timeout_secs=300.0)
    finally:
        stop_process_gracefully(proc1, "run-1")

    folder_name = selected.removeprefix("managed-")
    chrome_exe = data_dir / "runtimes" / folder_name / "chrome.exe"
    verify_chromium_headless(chrome_exe)

    print("[run-2] relaunching AntiDebrowser to verify persisted runtime without re-install...", flush=True)
    proc2 = subprocess.Popen([str(app_exe)])
    try:
        # Wait for the app to stabilize and emit agent-runtime.json (or up to 15s).
        runtime_json = data_dir / "agent-runtime.json"
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            if proc2.poll() is not None:
                raise RuntimeError(
                    f"antidebrowser.exe exited unexpectedly on second launch with code {proc2.returncode}"
                )
            if runtime_json.is_file():
                break
            time.sleep(0.5)
        time.sleep(5.0)
        if proc2.poll() is not None:
            raise RuntimeError(
                f"antidebrowser.exe crashed during second launch with code {proc2.returncode}"
            )
        persisted = read_active_runtime_id(db_path)
        if persisted != selected:
            raise RuntimeError(
                f"active_runtime_id changed after relaunch: expected {selected!r}, got {persisted!r}"
            )
        runtimes_dir = data_dir / "runtimes"
        staging_leftovers = [
            p.name
            for p in runtimes_dir.iterdir()
            if p.name.startswith(".") or p.name.endswith(".part")
        ]
        if staging_leftovers:
            raise RuntimeError(
                f"Unexpected staging/download artifacts after relaunch: {staging_leftovers}"
            )
        print(
            f"[run-2] verified active_runtime_id={persisted!r} persisted and no re-install triggered",
            flush=True,
        )
    finally:
        stop_process_gracefully(proc2, "run-2")

    print("[PASS] Windows NSIS + automatic Patched Chromium 155 check succeeded!", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
