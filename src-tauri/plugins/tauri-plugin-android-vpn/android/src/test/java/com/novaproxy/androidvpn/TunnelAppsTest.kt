package com.novaproxy.androidvpn

import org.junit.Test

class TunnelAppsTest {

    private val self = "com.test.proxy"
    private val ownUid = 10100
    private val installed = mapOf(
        self to ownUid,
        "com.test.alias" to ownUid,
        "com.test.app" to 10101,
        "com.test.shared" to 10101,
        "com.test.two" to 10102
    )
    private val selected = listOf(self, "com.test.alias", "com.test.missing", "com.test.app ", "com.test.app",
        "com.test.shared", "com.test.two", "invalid:", "")

    @Test
    fun vpnModesExcludeOwnUidAndDeduplicateSharedTargets() {
        val expected = listOf("com.test.app", "com.test.two")
        for (mode in listOf("all", "bypass", "only")) {
            val targets = TunnelApps.targets(mode, selected, self, ownUid, installed::get)
            val allowed = mutableListOf<String>()
            val excluded = mutableListOf<String>()
            TunnelApps.applyToVpn(mode, self, targets, allowed::add) { excluded.add(it) }
            check(allowed == if (mode == "only") expected else emptyList())
            check(excluded == when (mode) {
                "only" -> emptyList()
                "all" -> listOf(self)
                else -> listOf(self) + expected
            })
            val failed = runCatching {
                TunnelApps.applyToVpn(mode, self, targets, { false }) { if (it == self) error("self") }
            }
            check(failed.isFailure)
        }
    }

    @Test
    fun rejectMissingTargetsAndUnsupportedModes() {
        check(runCatching { TunnelApps.targets("only", selected.take(3), self, ownUid, installed::get) }.isFailure)
        check(runCatching { TunnelApps.targets("other", selected, self, ownUid, installed::get) }.isFailure)
    }
}
