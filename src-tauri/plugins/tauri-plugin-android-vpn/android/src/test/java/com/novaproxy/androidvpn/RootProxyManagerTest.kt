package com.novaproxy.androidvpn

import org.junit.Test

class RootProxyManagerTest {
    @Test
    fun bridgeLogLevelNeverEmitsPerConnectionInfoOrDebugSpam() {
        check(RootProxyManager.normalizeBridgeLogLevel("debug") == "error")
        check(RootProxyManager.normalizeBridgeLogLevel("trace") == "error")
        check(RootProxyManager.normalizeBridgeLogLevel("info") == "error")
        check(RootProxyManager.normalizeBridgeLogLevel("warn") == "error")
        check(RootProxyManager.normalizeBridgeLogLevel("error") == "error")
        check(RootProxyManager.normalizeBridgeLogLevel("fatal") == "fatal")
        check(RootProxyManager.normalizeBridgeLogLevel(null) == "error")
    }

    @Test
    fun teardownScriptSkipsSelfKillAndReclaimsOversizedBridgeLog() {
        val script = RootProxyManager.buildTeardownScriptBody(
            corePid = 4321,
            bridgePidPath = "/data/user/0/com.novaproxy.app/files/root/bridge.pid",
            oomPidPath = "/data/user/0/com.novaproxy.app/files/root/oomguard.pid",
            logFilePath = "/data/user/0/com.novaproxy.app/files/root/tun-bridge.log"
        )
        check(script.contains("\"\$OOM_PID\" != \"\$\$\""))
        check(script.contains("tun-bridge.log"))
        check(script.contains("rm -f '/data/user/0/com.novaproxy.app/files/root/tun-bridge.log'"))
        check(script.contains("kill -9 \"\$B_PID\""))
    }
}
