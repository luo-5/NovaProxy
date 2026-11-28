# Test Fixtures for NovaProxy
This directory contains sample protocol URIs and subscription files used for unit and regression testing in Phase P2 & P3.

## Additional fixtures (new-protocol batch)
- `new_protocol_links.txt` — AmneziaWG, MASQUE, TrustTunnel, Tailscale/Headscale, Tor, Sudoku, `trojan-go://`, plus `fragment=1` / `mux=1` variants of VLESS/Trojan/SS/VMess links.
- `amneziawg_sample.conf` — WireGuard `.conf` with `Jc`/`Jmin`/`Jmax`/`S1`/`S2`/`H1`..`H4` (parsed as AmneziaWG).
- `clash_new_types.yaml` — Mihomo `trusttunnel`, `masque`, `sudoku`, AmneziaWG (`amnezia-wg-option`), `ss` + `shadow-tls` plugin, VLESS `xhttp-opts` / `encryption` / `ech-opts` / `smux`.
- `singbox_endpoints.json` — sing-box `endpoints` (wireguard + tailscale), `tor`, `multiplex`, `tls.ech` (array and string).
- `xray_config.json` — Xray/V2Ray native JSON (`vless`, `vmess`, `trojan`, `shadowsocks`, `wireguard`, `hysteria` v2, `socks`, `http`).
