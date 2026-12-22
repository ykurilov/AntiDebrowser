#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: ./scripts/release.sh <version> [--push]

Synchronously bumps AntiDebrowser version in:
  - Cargo.toml ([workspace.package])
  - Cargo.lock
  - src-tauri/tauri.conf.json
  - ui/package.json
  - website/index.html (fallback strings)

Creates commit "chore(release): v<version>" and annotated tag "v<version>".
With --push, pushes main and the new tag to origin (triggering GitHub Actions release).

Examples:
  ./scripts/release.sh 0.1.1
  ./scripts/release.sh 0.1.1 --push
EOF
}

VERSION=""
DO_PUSH=false

for arg in "$@"; do
  case "$arg" in
    -h|--help)
      usage
      exit 0
      ;;
    --push)
      DO_PUSH=true
      ;;
    -*)
      echo "Error: unknown option '$arg'" >&2
      usage >&2
      exit 1
      ;;
    *)
      if [[ -n "$VERSION" ]]; then
        echo "Error: unexpected extra argument '$arg'" >&2
        usage >&2
        exit 1
      fi
      VERSION="$arg"
      ;;
  esac
done

if [[ -z "$VERSION" ]]; then
  echo "Error: version argument is required (expected X.Y.Z)." >&2
  usage >&2
  exit 1
fi

if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "Error: invalid version '${VERSION}'. Expected semantic version X.Y.Z without leading 'v' (e.g. 0.1.1)." >&2
  exit 1
fi

TAG="v${VERSION}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

if ! command -v python3 >/dev/null 2>&1; then
  echo "Error: python3 is required." >&2
  exit 1
fi

CURRENT_BRANCH="$(git symbolic-ref --short HEAD 2>/dev/null || true)"
if [[ "$CURRENT_BRANCH" != "main" ]]; then
  echo "Error: releases must be cut from 'main' (current branch: '${CURRENT_BRANCH:-detached HEAD}')." >&2
  exit 1
fi

if [[ -n "$(git status --porcelain)" ]]; then
  echo "Error: working tree is not clean. Commit or stash your changes first." >&2
  git status --short >&2
  exit 1
fi

if git rev-parse -q --verify "refs/tags/${TAG}" >/dev/null; then
  echo "Error: tag '${TAG}' already exists." >&2
  exit 1
fi

OLD_VERSION="$(python3 -c 'import json; print(json.load(open("src-tauri/tauri.conf.json"))["version"])')"
if [[ "$OLD_VERSION" == "$VERSION" ]]; then
  echo "Error: version is already ${VERSION}." >&2
  exit 1
fi

echo "Bumping AntiDebrowser version: ${OLD_VERSION} -> ${VERSION}"

python3 - "$OLD_VERSION" "$VERSION" <<'PY'
import json
import pathlib
import re
import sys

old_ver, new_ver = sys.argv[1], sys.argv[2]

# 1. Cargo.toml ([workspace.package] version)
cargo_path = pathlib.Path("Cargo.toml")
cargo_text = cargo_path.read_text(encoding="utf-8")
lines = cargo_text.splitlines(keepends=True)
in_workspace_pkg = False
updated_cargo = False
for i, line in enumerate(lines):
    stripped = line.strip()
    if stripped.startswith("["):
        in_workspace_pkg = stripped == "[workspace.package]"
        continue
    if in_workspace_pkg and re.match(r'^version\s*=\s*"[^"]+"', stripped):
        lines[i] = re.sub(r'^(\s*version\s*=\s*")[^"]+(")', rf'\g<1>{new_ver}\g<2>', line, count=1)
        updated_cargo = True
        break
if not updated_cargo:
    raise SystemExit("Error: could not find version in [workspace.package] of Cargo.toml")
cargo_path.write_text("".join(lines), encoding="utf-8")

# 2. src-tauri/tauri.conf.json
tauri_path = pathlib.Path("src-tauri/tauri.conf.json")
tauri_text = tauri_path.read_text(encoding="utf-8")
tauri_new, count = re.subn(
    r'^(\s*"version"\s*:\s*")[^"]+(")',
    rf'\g<1>{new_ver}\g<2>',
    tauri_text,
    count=1,
    flags=re.MULTILINE,
)
if count != 1:
    raise SystemExit("Error: could not update version in src-tauri/tauri.conf.json")
json.loads(tauri_new)  # verify valid JSON
tauri_path.write_text(tauri_new, encoding="utf-8")

# 3. ui/package.json
pkg_path = pathlib.Path("ui/package.json")
pkg_text = pkg_path.read_text(encoding="utf-8")
pkg_new, count = re.subn(
    r'^(\s*"version"\s*:\s*")[^"]+(")',
    rf'\g<1>{new_ver}\g<2>',
    pkg_text,
    count=1,
    flags=re.MULTILINE,
)
if count != 1:
    raise SystemExit("Error: could not update version in ui/package.json")
json.loads(pkg_new)  # verify valid JSON
pkg_path.write_text(pkg_new, encoding="utf-8")

# 4. website/index.html (fallback version & filenames)
html_path = pathlib.Path("website/index.html")
html_text = html_path.read_text(encoding="utf-8")
old_escaped = re.escape(old_ver)
html_new, count_v = re.subn(
    rf'(data-release-version="prefixed">)v{old_escaped}(<)',
    rf'\g<1>v{new_ver}\g<2>',
    html_text,
)
html_new, count_files = re.subn(
    rf'AntiDebrowser_{old_escaped}_',
    f'AntiDebrowser_{new_ver}_',
    html_new,
)
if count_v == 0 or count_files == 0:
    raise SystemExit(
        f"Error: expected fallback version {old_ver} in website/index.html "
        f"(matched prefixed={count_v}, filenames={count_files})"
    )
html_path.write_text(html_new, encoding="utf-8")
print(
    f"Updated Cargo.toml, src-tauri/tauri.conf.json, ui/package.json, "
    f"website/index.html ({count_v} version badges, {count_files} installer refs)"
)
PY

# Synchronize Cargo.lock
export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:$PATH"
LOCK_SYNCED=false
if command -v cargo >/dev/null 2>&1; then
  echo "Synchronizing Cargo.lock..."
  if cargo update --workspace --offline; then
    LOCK_SYNCED=true
  else
    echo "Offline cargo update failed; trying cargo update --workspace with network..."
    if cargo update --workspace; then
      LOCK_SYNCED=true
    else
      echo "cargo update --workspace failed; falling back to targeted Cargo.lock version update..."
    fi
  fi
else
  echo "Warning: cargo not found in PATH; updating workspace package versions in Cargo.lock directly..." >&2
fi

if [[ "$LOCK_SYNCED" != true ]]; then
  python3 - "$VERSION" <<'PY'
import pathlib, re, sys

new_ver = sys.argv[1]
lock_path = pathlib.Path("Cargo.lock")
lock_text = lock_path.read_text(encoding="utf-8")

for pkg in ("antidebrowser", "antidebrowser-core", "antidebrowser-mcp"):
    pattern = rf'(\[\[package\]\]\nname = "{re.escape(pkg)}"\nversion = ")[^"]+(")'
    lock_text, count = re.subn(pattern, rf'\g<1>{new_ver}\g<2>', lock_text, count=1)
    if count != 1:
        raise SystemExit(f"Error: could not update version for '{pkg}' in Cargo.lock")

lock_path.write_text(lock_text, encoding="utf-8")
print(f"Updated workspace package versions in Cargo.lock to {new_ver} via python3 fallback")
PY
fi

# Verify Cargo.lock has the updated workspace package versions
python3 - "$VERSION" <<'PY'
import pathlib, re, sys
ver = sys.argv[1]
lock = pathlib.Path("Cargo.lock").read_text(encoding="utf-8")
for pkg in ("antidebrowser", "antidebrowser-core", "antidebrowser-mcp"):
    pattern = rf'name = "{re.escape(pkg)}"\nversion = "{re.escape(ver)}"'
    if not re.search(pattern, lock):
        raise SystemExit(
            f"Error: Cargo.lock is out of sync for package '{pkg}' (expected version {ver})."
        )
print(f"Verified Cargo.lock workspace versions == {ver}")
PY

echo
echo "=== Changes ==="
git diff -- Cargo.toml src-tauri/tauri.conf.json ui/package.json website/index.html
echo
git diff --stat -- Cargo.lock

git add Cargo.toml Cargo.lock src-tauri/tauri.conf.json ui/package.json website/index.html
git commit -m "chore(release): ${TAG}"
git tag -a "${TAG}" -m "AntiDebrowser ${TAG}"

echo
if [[ "$DO_PUSH" == true ]]; then
  echo "Pushing main and ${TAG} to origin..."
  git push origin main "${TAG}"
  echo "Release ${TAG} pushed! GitHub Actions will build, publish, and deploy automatically."
else
  echo "Release commit and tag ${TAG} created locally."
  echo "To publish and trigger automatic build + site deploy, run:"
  echo "  git push origin main ${TAG}"
fi
