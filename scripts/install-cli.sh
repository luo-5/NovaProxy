#!/usr/bin/env bash
# Install from an extracted, verified Linux CLI archive.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
case "${1:-}" in
    --user) prefix="$HOME/.local" ;;
    --system) prefix=/usr/local ;;
    "") if (( EUID == 0 )); then prefix=/usr/local; else prefix="$HOME/.local"; fi ;;
    *) echo "Usage: ./install-cli.sh [--user|--system]" >&2; exit 2 ;;
esac
lib="$prefix/lib/novaproxy"
install -Dm755 novaproxy-cli "$lib/novaproxy-cli"
install -Dm755 resources/cores/sing-box "$lib/resources/cores/sing-box"
install -d "$prefix/bin" "$prefix/share/doc/novaproxy-cli"
ln -sfnT ../lib/novaproxy/novaproxy-cli "$prefix/bin/novaproxy-cli"
install -m644 LICENSE docs/*.md "$prefix/share/doc/novaproxy-cli/"
for pair in bash:bash-completion/completions/novaproxy-cli zsh:zsh/site-functions/_novaproxy-cli fish:fish/vendor_completions.d/novaproxy-cli.fish; do
    file="$prefix/share/${pair#*:}"
    install -d "$(dirname "$file")"
    "$lib/novaproxy-cli" completion "${pair%%:*}" > "$file"
done
printf 'Installed %s/bin/novaproxy-cli\n' "$prefix"
