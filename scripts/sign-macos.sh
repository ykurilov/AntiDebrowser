#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: ./scripts/sign-macos.sh [--require-developer-id] <path-to-app-bundle>

Signs a macOS .app bundle (AntiDebrowser.app or Chromium.app) strictly inside-out.

Identity selection order:
  1. $APPLE_SIGNING_IDENTITY (if set and non-empty)
  2. First valid "Developer ID Application:" certificate from Keychain
  3. Ad-hoc ("-") with a warning to stderr (fails if --require-developer-id is set)

Options:
  --require-developer-id  Exit with an error if no Developer ID Application identity is found.
  -h, --help              Show this help message.
EOF
}

REQUIRE_DEV_ID=false
APP_PATH=""

for arg in "$@"; do
  case "$arg" in
    -h|--help)
      usage
      exit 0
      ;;
    --require-developer-id)
      REQUIRE_DEV_ID=true
      ;;
    -*)
      echo "Error: unknown option '$arg'" >&2
      usage >&2
      exit 1
      ;;
    *)
      if [[ -n "$APP_PATH" ]]; then
        echo "Error: unexpected extra argument '$arg'" >&2
        usage >&2
        exit 1
      fi
      APP_PATH="$arg"
      ;;
  esac
done

if [[ -z "$APP_PATH" ]]; then
  echo "Error: path to .app bundle is required." >&2
  usage >&2
  exit 1
fi

# Strip trailing slash if present
APP_PATH="${APP_PATH%/}"

if [[ ! -d "$APP_PATH" || "$APP_PATH" != *.app ]]; then
  echo "Error: '$APP_PATH' is not a valid .app bundle directory." >&2
  exit 1
fi

resolve_identity() {
  local env_id="${APPLE_SIGNING_IDENTITY:-}"
  env_id="${env_id#"${env_id%%[![:space:]]*}"}"
  env_id="${env_id%"${env_id##*[![:space:]]}"}"
  if [[ -n "$env_id" ]]; then
    echo "$env_id"
    return 0
  fi

  local dev_id
  dev_id="$(
    security find-identity -v -p codesigning 2>/dev/null \
      | awk '/Developer ID Application:/ { print $2; exit }'
  )"

  if [[ -n "$dev_id" ]]; then
    echo "$dev_id"
    return 0
  fi

  if [[ "$REQUIRE_DEV_ID" == true ]]; then
    echo "Error: no valid 'Developer ID Application' certificate found in Keychain (and APPLE_SIGNING_IDENTITY is unset)." >&2
    exit 1
  fi

  echo "Warning: no 'Developer ID Application' certificate found; falling back to ad-hoc signing ('-')." >&2
  echo "-"
}

IDENTITY="$(resolve_identity)"

if [[ "$REQUIRE_DEV_ID" == true ]]; then
  if [[ -z "$IDENTITY" || "$IDENTITY" == "-" ]]; then
    echo "Error: --require-developer-id forbids ad-hoc signing ('-'); provide a valid 'Developer ID Application' identity." >&2
    exit 1
  fi
  if ! security find-identity -v -p codesigning 2>/dev/null | grep -F "Developer ID Application:" | grep -Fq -- "$IDENTITY"; then
    echo "Error: signing identity '$IDENTITY' is not a valid 'Developer ID Application' certificate in Keychain." >&2
    exit 1
  fi
fi

IS_ADHOC=false
if [[ "$IDENTITY" == "-" ]]; then
  IS_ADHOC=true
fi

SIGN_ARGS=(--force)
if [[ "$IS_ADHOC" == false ]]; then
  SIGN_ARGS+=(--options runtime --timestamp)
fi

is_macho() {
  local target="$1"
  file -b "$target" 2>/dev/null | grep -q "Mach-O"
}

sign_item() {
  local target="$1"
  local entitlements="${2:-}"
  local cmd=(codesign "${SIGN_ARGS[@]}" --sign "$IDENTITY")
  if [[ -n "$entitlements" && "$IS_ADHOC" == false ]]; then
    cmd+=(--entitlements "$entitlements")
  fi
  cmd+=("$target")
  "${cmd[@]}"
}

# Detect Chromium bundle
IS_CHROMIUM=false
if [[ -d "$APP_PATH/Contents/Frameworks/Chromium Framework.framework" ]] || [[ -f "$APP_PATH/Contents/MacOS/Chromium" ]]; then
  IS_CHROMIUM=true
fi

ENTITLEMENTS_PLIST=""
cleanup() {
  if [[ -n "$ENTITLEMENTS_PLIST" && -f "$ENTITLEMENTS_PLIST" ]]; then
    rm -f "$ENTITLEMENTS_PLIST"
  fi
}
trap cleanup EXIT

ENTITLEMENTS_PLIST="$(mktemp "${TMPDIR:-/tmp}/antidebrowser-entitlements.XXXXXX")"
if [[ "$IS_CHROMIUM" == true ]]; then
  cat >"$ENTITLEMENTS_PLIST" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>com.apple.security.cs.allow-jit</key>
  <true/>
  <key>com.apple.security.cs.allow-unsigned-executable-memory</key>
  <true/>
  <key>com.apple.security.cs.disable-library-validation</key>
  <true/>
  <key>com.apple.security.device.audio-input</key>
  <true/>
  <key>com.apple.security.device.camera</key>
  <true/>
  <key>com.apple.security.personal-information.location</key>
  <true/>
</dict>
</plist>
PLIST
else
  cat >"$ENTITLEMENTS_PLIST" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>com.apple.security.device.audio-input</key>
  <true/>
  <key>com.apple.security.device.camera</key>
  <true/>
  <key>com.apple.security.personal-information.location</key>
  <true/>
</dict>
</plist>
PLIST
fi

echo "Clearing extended attributes on: $APP_PATH"
find "$APP_PATH" ! -type l ! -perm -u+w -exec chmod u+w {} +
xattr -cr "$APP_PATH"

if [[ "$IS_CHROMIUM" == true ]]; then
  echo "Signing Chromium bundle inside-out..."

  # 1. Sign all nested .dylib and .so libraries
  while IFS= read -r -d '' lib; do
    sign_item "$lib"
  done < <(find "$APP_PATH" -type f \( -name "*.dylib" -o -name "*.so" \) -print0)

  # 2. Sign standalone Mach-O executables inside Frameworks (outside nested .app bundles and not the framework binary itself)
  if [[ -d "$APP_PATH/Contents/Frameworks" ]]; then
    while IFS= read -r -d '' bin; do
      if [[ "$bin" == *.app/Contents/MacOS/* ]]; then
        continue
      fi
      if [[ "$(basename "$bin")" == "Chromium Framework" ]]; then
        continue
      fi
      if is_macho "$bin"; then
        sign_item "$bin" "$ENTITLEMENTS_PLIST"
      fi
    done < <(find "$APP_PATH/Contents/Frameworks" -type f -perm +111 ! -name "*.dylib" ! -name "*.so" -print0)
  fi

  # 3. Sign nested .xpc, .appex, and .app bundles (deepest first)
  while IFS= read -r nested_bundle; do
    [[ -z "$nested_bundle" ]] && continue
    sign_item "$nested_bundle" "$ENTITLEMENTS_PLIST"
  done < <(
    find "$APP_PATH/Contents" -type d \( -name "*.app" -o -name "*.xpc" -o -name "*.appex" \) \
      | awk '{ print length($0) "\t" $0 }' | sort -rn | cut -f2-
  )

  # 4. Sign nested .framework bundles (deepest first)
  while IFS= read -r fw; do
    [[ -z "$fw" ]] && continue
    sign_item "$fw"
  done < <(
    find "$APP_PATH/Contents" -type d -name "*.framework" \
      | awk '{ print length($0) "\t" $0 }' | sort -rn | cut -f2-
  )

  # 5. Sign any extra Mach-O binaries in Contents/MacOS (besides main Chromium executable)
  if [[ -d "$APP_PATH/Contents/MacOS" ]]; then
    while IFS= read -r -d '' bin; do
      if [[ "$(basename "$bin")" == "Chromium" ]]; then
        continue
      fi
      if is_macho "$bin"; then
        sign_item "$bin" "$ENTITLEMENTS_PLIST"
      fi
    done < <(find "$APP_PATH/Contents/MacOS" -maxdepth 1 -type f -print0)
  fi

  # 6. Sign the top-level Chromium.app bundle
  sign_item "$APP_PATH" "$ENTITLEMENTS_PLIST"
else
  echo "Signing app bundle inside-out..."

  # 1. Sign all nested .dylib and .so libraries
  while IFS= read -r -d '' lib; do
    sign_item "$lib"
  done < <(find "$APP_PATH" -type f \( -name "*.dylib" -o -name "*.so" \) -print0)

  # 2. Sign nested .app / .xpc / .appex / .framework bundles if any (deepest first)
  while IFS= read -r nested_bundle; do
    [[ -z "$nested_bundle" ]] && continue
    sign_item "$nested_bundle"
  done < <(
    find "$APP_PATH/Contents" -type d \( -name "*.app" -o -name "*.xpc" -o -name "*.appex" -o -name "*.framework" \) \
      | awk '{ print length($0) "\t" $0 }' | sort -rn | cut -f2-
  )

  # 3. Sign helper binaries in Contents/MacOS (e.g. antidebrowser-mcp), then main executable
  MAIN_EXEC=""
  if [[ -f "$APP_PATH/Contents/Info.plist" ]]; then
    MAIN_EXEC="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$APP_PATH/Contents/Info.plist" 2>/dev/null || true)"
  fi

  if [[ -d "$APP_PATH/Contents/MacOS" ]]; then
    while IFS= read -r -d '' bin; do
      if [[ -n "$MAIN_EXEC" && "$(basename "$bin")" == "$MAIN_EXEC" ]]; then
        continue
      fi
      if is_macho "$bin"; then
        sign_item "$bin"
      fi
    done < <(find "$APP_PATH/Contents/MacOS" -maxdepth 1 -type f -print0)

    if [[ -n "$MAIN_EXEC" && -f "$APP_PATH/Contents/MacOS/$MAIN_EXEC" ]]; then
      sign_item "$APP_PATH/Contents/MacOS/$MAIN_EXEC" "$ENTITLEMENTS_PLIST"
    fi
  fi

  # 4. Sign the top-level .app bundle with device entitlements
  sign_item "$APP_PATH" "$ENTITLEMENTS_PLIST"
fi

echo "Verifying signature..."
codesign --verify --deep --strict --verbose=2 "$APP_PATH"

echo "Signature details:"
codesign -dv --verbose=2 "$APP_PATH" 2>&1

echo "Designated requirement:"
codesign -dr - "$APP_PATH" 2>&1
