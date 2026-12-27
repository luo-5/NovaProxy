#!/usr/bin/env bash
# Requires only the Kotlin/JVM compiler and a JRE, no Android device or SDK.
set -euo pipefail
cd "$(dirname "$0")/../src-tauri/plugins/tauri-plugin-android-vpn/android/src"
out=$(mktemp -d)
trap 'rm -r -- "$out"' EXIT
kotlinc -Werror main/java/com/novaproxy/androidvpn/TunnelStarts.kt \
  main/java/com/novaproxy/androidvpn/TunnelTraffic.kt \
  test/java/com/novaproxy/androidvpn/TunnelTrafficTest.kt \
  main/java/com/novaproxy/androidvpn/TunnelFailure.kt \
  main/java/com/novaproxy/androidvpn/TunnelActions.kt \
  test/java/com/novaproxy/androidvpn/TunnelActionsTest.kt \
  main/java/com/novaproxy/androidvpn/TunnelApps.kt \
  test/java/com/novaproxy/androidvpn/TunnelAppsTest.kt \
  main/java/com/novaproxy/androidvpn/RootTunnelRoutes.kt \
  test/java/com/novaproxy/androidvpn/RootTunnelRoutesTest.kt \
  test/java/com/novaproxy/androidvpn/TunnelStartsTest.kt -include-runtime -d "$out/test.jar"
java -jar "$out/test.jar"
