#!/usr/bin/env bash
# Cybermes Harness Scope Guard Wrapper (R-07 / F-08 / C-5)
# Enforces fail-closed scope.yaml + DNS never-list + budget + audit logging before running
# network binaries from Hermes CLI harness mode.
#
# Usage: scripts/guard_exec.sh <tool_name_or_path> [args...]

set -euo pipefail
shopt -s nocasematch

if [ $# -lt 1 ]; then
    echo "Usage: $0 <tool> [args...]" >&2
    exit 64
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CYBERMES_ROOT="${CYBERMES_DIR:-$(cd "$SCRIPT_DIR/.." && pwd)}"

TOOL="$1"
shift
TOOL_BASE="$(basename "$TOOL")"

# Extract candidate target(s) from CLI arguments, rejecting unguarded target-list/config flags (C-5)
TARGETS=()
EXPECT_TARGET=0
SKIP_NEXT_VALUE=0

for arg in "$@"; do
    if [ "$EXPECT_TARGET" -eq 1 ]; then
        TARGETS+=("$arg")
        EXPECT_TARGET=0
        continue
    fi
    if [ "$SKIP_NEXT_VALUE" -eq 1 ]; then
        SKIP_NEXT_VALUE=0
        continue
    fi

    case "$arg" in
        # Reject file-based target lists & config files fail-closed (cannot bypass scope via -l/-iL/-K/-r)
        -l|-list|--list|-iL|-K|--config|-r|--targets-file|--url-file|-l=*|--list=*|-K=*|--config=*)
            echo "Scope Guard Violation (guard_exec): target-list/config flag '$arg' is blocked in guarded mode; pass explicit single targets." >&2
            exit 2
            ;;
        # Explicit target-taking flags
        -u|-url|--url|-target|--target|-domain|--domain|-host|--host)
            EXPECT_TARGET=1
            ;;
        -d)
            # For subfinder/amass/assetfinder, -d is domain; for curl/katana/ffuf, -d is data/depth
            case "$TOOL_BASE" in
                subfinder|amass|assetfinder)
                    EXPECT_TARGET=1
                    ;;
                *)
                    SKIP_NEXT_VALUE=1
                    ;;
            esac
            ;;
        -u=*|-url=*|--url=*|-target=*|--target=*|-domain=*|--domain=*|-host=*|--host=*)
            TARGETS+=("${arg#*=}")
            ;;
        # Common value-taking non-target flags (prevent false rejections on -X POST, -p 80, -rate 10, etc.)
        -X|--request|-H|--header|-p|--ports|-t|-rate|-rl|-rate-limit|--max-rate|-timeout|--max-time|-ct|-w|-mc|-fc|-fs|-o|-output|-c|-tags|-severity|-m|-A|-b|-e|-data|--data|--data-raw|-proxy|-http-proxy|-x)
            SKIP_NEXT_VALUE=1
            ;;
        -*)
            # Other standalone or --key=val flags
            ;;
        *)
            if [[ "$arg" =~ ^https?:// ]]; then
                TARGETS+=("$arg")
            elif [[ "$arg" =~ ^[a-zA-Z0-9._-]+(:[0-9]+)?(/.*)?$ ]]; then
                # Allow hostnames/IPs/URLs (never skip .json URLs like evil.com/secret.json)
                if [[ "$arg" == *.* ]] || [[ "$arg" == "localhost"* ]]; then
                    TARGETS+=("$arg")
                fi
            fi
            ;;
    esac
done

# Fail-closed: network tools MUST supply at least one identifiable target
if [ ${#TARGETS[@]} -eq 0 ]; then
    echo "Scope Guard Violation (guard_exec): unable to identify target in arguments for '$TOOL'; refusing fail-closed." >&2
    exit 2
fi

# Locate validator binary
VALIDATOR_BIN=""
if [ -x "$CYBERMES_ROOT/bin/cybermes-mcp" ]; then
    VALIDATOR_BIN="$CYBERMES_ROOT/bin/cybermes-mcp"
elif command -v cybermes-mcp >/dev/null 2>&1; then
    VALIDATOR_BIN="$(command -v cybermes-mcp)"
fi

for tgt in "${TARGETS[@]}"; do
    # Strip FUZZ placeholder if present (e.g. ffuf -u https://target/FUZZ)
    clean_tgt="${tgt//FUZZ/}"
    if [ -z "$clean_tgt" ]; then
        echo "Scope Guard Violation (guard_exec): target became empty after normalization; refusing fail-closed." >&2
        exit 2
    fi
    if [ -n "$VALIDATOR_BIN" ]; then
        "$VALIDATOR_BIN" -w "$CYBERMES_ROOT" --validate-scope "$clean_tgt" >/dev/null
    elif command -v go >/dev/null 2>&1 && [ -f "$CYBERMES_ROOT/go.mod" ]; then
        (cd "$CYBERMES_ROOT" && go run ./cmd/cybermes-mcp -w "$CYBERMES_ROOT" --validate-scope "$clean_tgt" >/dev/null)
    else
        echo "Scope Guard Error (guard_exec): cybermes-mcp validator binary not available; refusing fail-closed." >&2
        exit 2
    fi
done

# Resolve actual tool path (prefer tools/bin, then PATH)
RESOLVED_TOOL="$TOOL"
if [ ! -x "$RESOLVED_TOOL" ] && [ -x "$CYBERMES_ROOT/tools/bin/$TOOL" ]; then
    RESOLVED_TOOL="$CYBERMES_ROOT/tools/bin/$TOOL"
fi

# Close stdin from /dev/null so piped targets cannot bypass argument scope validation (C-5)
exec "$RESOLVED_TOOL" "$@" </dev/null
