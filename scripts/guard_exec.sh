#!/usr/bin/env bash
# Cybermes Harness Scope Guard Wrapper (R-07 / F-08 / C-5)
# Enforces fail-closed scope.yaml + DNS never-list + budget + audit logging before running
# network binaries from Hermes CLI harness mode.
#
# Usage: scripts/guard_exec.sh <tool_name_or_path> [args...]

set -euo pipefail

if [ $# -lt 1 ]; then
    echo "Usage: $0 <tool> [args...]" >&2
    exit 64
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CYBERMES_ROOT="${CYBERMES_DIR:-$(cd "$SCRIPT_DIR/.." && pwd)}"

TOOL="$1"
shift
TOOL_BASE="$(basename "$TOOL")"

# Argument policy (fail-closed): only known tools and known flags are accepted,
# because one misread flag lets an unvalidated target through to the tool.
#   BOOL   flags that take no value
#   VALUE  flags whose next argument is not a network target
#   TARGET flags whose next argument is a target
#   POSITIONAL=1 when bare arguments are targets (every one of them is validated)
# Redirect-following, target-list, config, proxy and resolver flags are left out on purpose.
POSITIONAL=0
TARGET="-u"
case "$TOOL_BASE" in
    nmap)
        POSITIONAL=1
        TARGET=""
        BOOL="-sS -sT -sU -sV -sC -sn -Pn -n -A -F -O -v -vv --open --reason -T0 -T1 -T2 -T3 -T4 -T5 -p-"
        VALUE="-p --top-ports --max-rate --min-rate --max-retries --host-timeout -oN -oX -oG -oA"
        ;;
    curl)
        POSITIONAL=1
        TARGET="--url"
        BOOL="-s -S -sS -k -i -I -v -f --silent --show-error --insecure --include --head --verbose --fail --compressed"
        VALUE="-X --request -H --header -d --data --data-raw --data-binary -A --user-agent -b --cookie -o --output -w --write-out -m --max-time --connect-timeout -u --user"
        ;;
    httpx)
        TARGET="-u -target"
        BOOL="-silent -status-code -sc -title -tech-detect -td -json -nc -no-color -content-length -cl -web-server -server"
        VALUE="-rate-limit -rl -t -threads -timeout -o -output -p -ports -path -H -header -x"
        ;;
    nuclei)
        TARGET="-u -target"
        BOOL="-silent -json -jsonl -nc -no-color"
        VALUE="-tags -severity -s -t -templates -id -rate-limit -rl -c -timeout -retries -o -output -H -header"
        ;;
    katana)
        TARGET="-u"
        BOOL="-silent -jc -js-crawl -json -jsonl -nc -no-color"
        VALUE="-d -depth -rate-limit -rl -c -concurrency -timeout -o -output -H -headers"
        ;;
    ffuf)
        TARGET="-u"
        BOOL="-s -json -ac -v"
        VALUE="-w -rate -t -mc -fc -fs -fw -fl -ms -o -of -H -X -d -b -timeout -maxtime"
        ;;
    subfinder)
        TARGET="-d -domain"
        BOOL="-silent -all -json -nc -no-color"
        VALUE="-o -output -t -timeout -rl -rate-limit -max-time"
        ;;
    sqlmap)
        TARGET="-u --url"
        BOOL="--batch --banner --dbs --current-db --current-user --random-agent"
        VALUE="--data --cookie -p --level --risk --threads --technique --delay --timeout --retries --dbms --output-dir --user-agent"
        ;;
    *)
        echo "Scope Guard Violation (guard_exec): no argument policy for tool '$TOOL_BASE'; refusing fail-closed." >&2
        exit 2
        ;;
esac

deny() {
    echo "Scope Guard Violation (guard_exec): $1; refusing fail-closed." >&2
    exit 2
}

in_list() {
    case " $2 " in
        *" $1 "*) return 0 ;;
        *) return 1 ;;
    esac
}

# Reject forms that expand to more hosts than the single one the validator would check.
add_target() {
    local t="$1"
    [[ "$t" == *[[:space:]]* || "$t" == *","* || "$t" == *"{"* || "$t" == *"}"* ]] && deny "target '$t' may expand to several hosts"
    if [[ ! "$t" =~ ^[a-zA-Z][a-zA-Z0-9+.-]*:// ]]; then
        [[ "$t" == *"["* || "$t" == *"*"* ]] && deny "target '$t' may expand to several hosts"
        [[ "$t" =~ ^[0-9.-]+$ && "$t" == *-* ]] && deny "IP range '$t' is not allowed"
        [[ "$TOOL_BASE" == "nmap" && "$t" == */* ]] && deny "CIDR target '$t' is not allowed"
    elif [ "$TOOL_BASE" = "curl" ]; then
        local authority="${t#*://}"
        authority="${authority%%[/?#]*}"
        [[ "$authority" == *"["* || "$t" == *"["*-*"]"* ]] && deny "URL globbing in '$t' is not allowed"
    fi
    TARGETS+=("$t")
}

TARGETS=()
PENDING=""
for arg in "$@"; do
    if [ "$PENDING" = "target" ]; then
        add_target "$arg"
        PENDING=""
    elif [ "$PENDING" = "value" ]; then
        PENDING=""
    elif [[ "$arg" == -* ]]; then
        flag="${arg%%=*}"
        if [ -n "$TARGET" ] && in_list "$flag" "$TARGET"; then
            if [[ "$arg" == *=* ]]; then add_target "${arg#*=}"; else PENDING="target"; fi
        elif in_list "$flag" "$VALUE"; then
            [[ "$arg" == *=* ]] || PENDING="value"
        elif [[ "$arg" != *=* ]] && in_list "$arg" "$BOOL"; then
            :
        elif [[ "$TOOL_BASE" == "nmap" && "$arg" =~ ^-p[0-9,-]+$ ]]; then
            :
        else
            deny "flag '$arg' is not allowed for $TOOL_BASE"
        fi
    elif [ "$POSITIONAL" -eq 1 ]; then
        add_target "$arg"
    else
        deny "unexpected argument '$arg' for $TOOL_BASE"
    fi
done
[ -z "$PENDING" ] || deny "missing value for the last flag"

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
