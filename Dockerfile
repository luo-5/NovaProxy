# syntax=docker/dockerfile:1
FROM ubuntu:22.04 AS builder
ARG TARGETARCH
ENV PATH="/root/.cargo/bin:${PATH}"
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    ca-certificates curl build-essential python3 pkg-config binutils git \
    && curl -fsSL https://sh.rustup.rs -o /tmp/rustup.sh \
    && sh /tmp/rustup.sh -y --profile minimal --default-toolchain 1.101.0
WORKDIR /src
COPY scripts/fetch-cores.sh scripts/check-cli.sh scripts/
COPY cores.lock.json .
RUN case "$TARGETARCH" in amd64|arm64) ;; *) echo "Expected linux/amd64 or linux/arm64" >&2; exit 2 ;; esac \
    && bash scripts/fetch-cores.sh --platform linux --arch "$TARGETARCH" --core-mode lite --target-dir /out/resources/cores
COPY src-tauri/ src-tauri/
RUN cargo build --locked --manifest-path src-tauri/Cargo.toml --release --no-default-features --features cli --bin novaproxy-cli \
    && install -m755 src-tauri/target/release/novaproxy-cli /out/novaproxy-cli \
    && bash scripts/check-cli.sh /out/novaproxy-cli

FROM ubuntu:22.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    ca-certificates iproute2 iptables curl && rm -rf /var/lib/apt/lists/* \
    && useradd --user-group -u 10001 --home-dir /var/lib/novaproxy --no-create-home novaproxy \
    && install -d -m700 -o novaproxy -g novaproxy /var/lib/novaproxy
COPY --from=builder /out /opt/novaproxy
COPY LICENSE docs/THIRD_PARTY_LICENSES.md docs/CORE_SOURCE_OFFER.md /opt/novaproxy/licenses/
COPY --chmod=755 scripts/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
ENV NOVAPROXY_DATA_DIR=/var/lib/novaproxy PATH="/opt/novaproxy:${PATH}"
USER novaproxy
EXPOSE 7890/tcp
HEALTHCHECK --interval=30s --start-period=60s --timeout=10s CMD state="$(novaproxy-cli status --json)" \
    && printf '%s' "$state" | grep -q '"daemon":true' \
    && printf '%s' "$state" | grep -q '"running":true'
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
