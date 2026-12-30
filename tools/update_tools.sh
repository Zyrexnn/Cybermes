#!/usr/bin/env bash
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BASE_DIR="$(dirname "$SCRIPT_DIR")"
BIN_DIR="$SCRIPT_DIR/bin"

mkdir -p "$BIN_DIR"

# Detect OS (Linux / Darwin/macOS)
RAW_OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "$RAW_OS" in
    darwin*)
        PD_OS="macOS"
        ;;
    linux*)
        PD_OS="linux"
        ;;
    *)
        PD_OS="linux"
        ;;
esac

# Detect Architecture (amd64 / arm64)
ARCH="$(uname -m)"
case "$ARCH" in
    x86_64|amd64)
        PD_ARCH="amd64"
        ;;
    aarch64|arm64)
        PD_ARCH="arm64"
        ;;
    *)
        PD_ARCH="amd64"
        ;;
esac

compute_sha256() {
    local file_path="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$file_path" | awk '{print tolower($1)}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$file_path" | awk '{print tolower($1)}'
    elif command -v python3 >/dev/null 2>&1; then
        python3 -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest().lower())' "$file_path"
    else
        return 1
    fi
}

resolve_pd_assets() {
    local json_file="$1"
    local tool_name="$2"
    local target_os="$3"
    local target_arch="$4"

    if command -v python3 >/dev/null 2>&1; then
        python3 - "$json_file" "$tool_name" "$target_os" "$target_arch" <<'PYEOF'
import json, sys
from urllib.parse import urlparse

json_path, tool_name, target_os, target_arch = sys.argv[1:5]
allowed_hosts = {
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
}

def valid_url(url: str) -> bool:
    try:
        p = urlparse(url)
        return p.scheme == "https" and (p.hostname or "").lower() in allowed_hosts
    except Exception:
        return False

with open(json_path, "r", encoding="utf-8") as f:
    release = json.load(f)

assets = release.get("assets") or []
os_tokens = ["macos", "darwin"] if target_os.lower() == "macos" else ["linux"]

asset_name = ""
asset_url = ""
checksums_url = ""

for a in assets:
    name = str(a.get("name") or "")
    url = str(a.get("browser_download_url") or "")
    lower = name.lower()
    if not valid_url(url):
        continue
    if "checksums" in lower and lower.endswith(".txt") and not checksums_url:
        checksums_url = url
    if (
        lower.startswith(tool_name.lower())
        and any(tok in lower for tok in os_tokens)
        and target_arch.lower() in lower
        and (lower.endswith(".zip") or lower.endswith(".tar.gz"))
        and not asset_url
    ):
        asset_name = name
        asset_url = url

print(f"{asset_name}\t{asset_url}\t{checksums_url}")
PYEOF
    elif command -v jq >/dev/null 2>&1; then
        local os_regex
        if [ "${target_os,,}" = "macos" ]; then
            os_regex="(macos|darwin)"
        else
            os_regex="linux"
        fi
        jq -r --arg tool "${tool_name,,}" --arg osre "$os_regex" --arg arch "${target_arch,,}" '
            def allowed: test("^https://(github\\.com|objects\\.githubusercontent\\.com|release-assets\\.githubusercontent\\.com)/");
            (.assets // []) as $assets |
            ($assets | map(select((.name|ascii_downcase|startswith($tool)) and (.name|ascii_downcase|test($osre)) and (.name|ascii_downcase|contains($arch)) and (.name|ascii_downcase|test("\\.(zip|tar\\.gz)$")) and (.browser_download_url|allowed))) | .[0]) as $bin |
            ($assets | map(select((.name|ascii_downcase|contains("checksums")) and (.name|ascii_downcase|endswith(".txt")) and (.browser_download_url|allowed))) | .[0]) as $chk |
            "\($bin.name // "")\t\($bin.browser_download_url // "")\t\($chk.browser_download_url // "")"
        ' "$json_file"
    else
        echo "⚠️  Neither python3 nor jq is available to parse GitHub release metadata safely." >&2
        return 1
    fi
}

download_pd_tool() {
    local repo="$1"
    local tool_name="$2"
    local api_url="https://api.github.com/repos/projectdiscovery/${repo}/releases/latest"
    local tmp_dir
    tmp_dir=$(mktemp -d)

    local release_json="$tmp_dir/release.json"
    if ! curl -fsSL --connect-timeout 15 --max-time 30 -H "User-Agent: Cybermes-Installer" "$api_url" -o "$release_json"; then
        echo "ℹ️  Could not fetch release metadata for $tool_name. Skipped."
        rm -rf "$tmp_dir"
        return 0
    fi

    local resolved asset_name latest_url checksums_url
    resolved=$(resolve_pd_assets "$release_json" "$tool_name" "$PD_OS" "$PD_ARCH" || true)
    IFS=$'\t' read -r asset_name latest_url checksums_url <<< "$resolved"

    if [ -z "$latest_url" ] || [ -z "$asset_name" ]; then
        echo "ℹ️  Could not resolve release binary for $tool_name (${PD_OS}/${PD_ARCH}). Skipped."
        rm -rf "$tmp_dir"
        return 0
    fi

    if [ -z "$checksums_url" ]; then
        echo "⚠️  Refusing to install $tool_name: release checksums file not found (fail-closed)."
        rm -rf "$tmp_dir"
        return 0
    fi

    local archive_path="$tmp_dir/$asset_name"
    local checksums_path="$tmp_dir/checksums.txt"

    if ! curl -fsSL --connect-timeout 15 --max-time 30 -H "User-Agent: Cybermes-Installer" "$checksums_url" -o "$checksums_path"; then
        echo "⚠️  Refusing to install $tool_name: failed to download checksums.txt."
        rm -rf "$tmp_dir"
        return 0
    fi

    if ! curl -fsSL --connect-timeout 15 --max-time 120 -H "User-Agent: Cybermes-Installer" "$latest_url" -o "$archive_path"; then
        echo "⚠️  Failed to download archive for $tool_name."
        rm -rf "$tmp_dir"
        return 0
    fi

    local expected_sha actual_sha
    expected_sha=$(awk -v target="$asset_name" '{f=$2; sub(/^\*/, "", f); if (f == target) {print tolower($1); exit}}' "$checksums_path")
    if ! [[ "$expected_sha" =~ ^[a-f0-9]{64}$ ]]; then
        echo "⚠️  Refusing to install $tool_name: SHA-256 entry missing for $asset_name in checksums.txt."
        rm -rf "$tmp_dir"
        return 0
    fi

    actual_sha=$(compute_sha256 "$archive_path" || true)
    if [ -z "$actual_sha" ] || [ "$actual_sha" != "$expected_sha" ]; then
        echo "❌ SHA-256 checksum mismatch for $tool_name ($asset_name)! Aborting install of this binary."
        rm -rf "$tmp_dir"
        return 1
    fi

    if [[ "$asset_name" == *.zip ]]; then
        unzip -q -o "$archive_path" -d "$tmp_dir/extract"
    else
        mkdir -p "$tmp_dir/extract"
        tar -xzf "$archive_path" -C "$tmp_dir/extract"
    fi

    local extracted_bin
    extracted_bin=$(find "$tmp_dir/extract" -type f -name "$tool_name" | head -n 1 || true)
    if [ -n "$extracted_bin" ] && [ -f "$extracted_bin" ]; then
        mv "$extracted_bin" "$BIN_DIR/$tool_name"
        chmod 755 "$BIN_DIR/$tool_name"
        echo "✓ Verified (SHA-256) & installed $tool_name -> $BIN_DIR/$tool_name"
    else
        echo "⚠️  Archive for $tool_name did not contain expected binary."
    fi
    rm -rf "$tmp_dir"
}

WITH_NUCLEI=false
for arg in "$@"; do
    if [ "$arg" == "--with-nuclei" ] || [ "$arg" == "-nuclei" ]; then
        WITH_NUCLEI=true
    fi
done

echo "⬇️  Downloading ProjectDiscovery security toolchain (${PD_OS}/${PD_ARCH})..."
TOOLS=("subfinder:subfinder" "httpx:httpx" "katana:katana")

if [ "$WITH_NUCLEI" = true ]; then
    echo "📦 Nuclei included as requested (--with-nuclei)..."
    TOOLS+=("nuclei:nuclei")
else
    echo "ℹ️  Nuclei skipped by default (On-Demand / Optional). Pass --with-nuclei to install."
fi

for item in "${TOOLS[@]}"; do
    IFS=":" read -r repo binary <<< "$item"
    download_pd_tool "$repo" "$binary"
done

if [ "$WITH_NUCLEI" = true ] && [ -f "$BIN_DIR/nuclei" ]; then
    echo "📜 Updating Nuclei community templates..."
    "$BIN_DIR/nuclei" -update-templates -silent 2>/dev/null || true
fi
