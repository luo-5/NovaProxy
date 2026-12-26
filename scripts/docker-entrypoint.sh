#!/usr/bin/env bash
set -euo pipefail
umask 077
export NOVAPROXY_DATA_DIR="${NOVAPROXY_DATA_DIR:-/var/lib/novaproxy}"
# An offline status call opens the DB and takes the same key lock as init.
# Check the Linux socket table first, including on restart with a stale inode.
if [[ "${1:-}" == --healthcheck ]]; then
    sock="${NOVAPROXY_CLI_SOCKET:-$NOVAPROXY_DATA_DIR/cli.sock}"
    [[ -S "$sock" ]] && grep -Fq -- " $sock" /proc/net/unix || exit 1
    state=$(novaproxy-cli status --json)
    [[ "$state" == *'"daemon":true'* && "$state" == *'"running":true'* ]] || exit 1
    exit 0
fi

if [[ -e /run/secrets/novaproxy_master_key || -L /run/secrets/novaproxy_master_key ]]; then
    # The CLI validates ownership, file type and private permissions before use.
    export NOVAPROXY_MASTER_KEY_FILE=/run/secrets/novaproxy_master_key
fi

# Read single-line secrets without a subprocess. A NUL or a size limit hit is
# an error rather than permission to silently use a truncated password.
read_setting() {
    local name="$1" path="${1}_FILE" value
    if [[ -n "${!path:-}" ]]; then
        [[ -f "${!path}" && ! -L "${!path}" && -r "${!path}" ]] || { echo "Unreadable $path" >&2; exit 1; }
        if LC_ALL=C IFS= read -r -d '' -n 65537 value < "${!path}"; then
            echo "Invalid or oversized $path" >&2
            exit 1
        fi
        value=${value%$'\n'}
        value=${value%$'\r'}
        if [[ -z "$value" || "$value" = *$'\n'* || "$value" = *$'\r'* ]]; then
            echo "Expected one nonempty line in $path" >&2
            exit 1
        fi
        printf -v "$name" '%s' "$value"
    fi
    export -n "$name"
}
for setting in NOVAPROXY_NODE_URI NOVAPROXY_SUB_URL NOVAPROXY_LAN_PASSWORD NOVAPROXY_PASSPHRASE; do
    read_setting "$setting"
done
if [[ -n "${NOVAPROXY_PASSPHRASE:-}" ]]; then export NOVAPROXY_PASSPHRASE; fi
if (( $# )); then exec novaproxy-cli "$@"; fi
unset NOVAPROXY_BACKUP_PASSPHRASE
mode="${NOVAPROXY_KEY_MODE:-file}"
if [[ -n "${NOVAPROXY_MASTER_KEY_FILE:-}" ]]; then mode=auto; fi
novaproxy-cli --quiet init --key-mode "$mode"
# Keep command substitutions outside [[ ... ]] so a failed query aborts startup.
nodes=$(novaproxy-cli node ls --limit 1 --json)
if [[ "$nodes" == '[]' ]]; then
    if [[ -n "${NOVAPROXY_NODE_URI:-}" ]]; then
        printf '%s' "$NOVAPROXY_NODE_URI" | novaproxy-cli --quiet node add - --use
    elif [[ -n "${NOVAPROXY_SUB_URL:-}" ]]; then
        subs=$(novaproxy-cli sub ls --json)
        if [[ "$subs" == '[]' ]]; then
            printf '%s' "$NOVAPROXY_SUB_URL" | novaproxy-cli --quiet sub add -
        else
            novaproxy-cli --quiet sub update --all
        fi
        novaproxy-cli --quiet use 1
    else
        echo 'Configure NOVAPROXY_NODE_URI_FILE or NOVAPROXY_SUB_URL_FILE' >&2
        exit 2
    fi
fi
if [[ -n "${NOVAPROXY_LAN_PASSWORD:-}" ]]; then
    novaproxy-cli --quiet config set allow-lan-username "${NOVAPROXY_LAN_USERNAME:-novaproxy}"
    printf '%s' "$NOVAPROXY_LAN_PASSWORD" | novaproxy-cli --quiet config set allow-lan-password -
    novaproxy-cli --quiet config set allow-lan true
else
    novaproxy-cli --quiet config set allow-lan false
    echo 'Container loopback only. Set NOVAPROXY_LAN_PASSWORD_FILE to enable published ports.' >&2
fi
unset NOVAPROXY_NODE_URI NOVAPROXY_SUB_URL NOVAPROXY_LAN_PASSWORD
exec novaproxy-cli daemon --auto-connect
