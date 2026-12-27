package com.novaproxy.androidvpn

import org.junit.Test

class TunnelActionsTest {

    @Test
    fun debounceSameTapButAllowOppositeAction() {
        val actions = TunnelActions()
        check(actions.acceptTap(false, 0L))
        check(!actions.acceptTap(false, 749L))
        check(actions.acceptTap(false, 750L))
        check(actions.acceptTap(true, 751L))
        check(!actions.acceptTap(true, 752L))
    }

    @Test
    fun failedLaunchCannotEraseNewerAction() {
        val actions = TunnelActions()
        check(runCatching { actions.launch("start") { error("no launcher") } }.isFailure)
        check(actions.consume() == null)
        check(runCatching {
            actions.launch("start") {
                actions.offer("stop")
                error("old launcher failed")
            }
        }.isFailure)
        actions.restoreIfEmpty("start")
        actions.acknowledge("start")
        check(actions.consume() == "stop")
        check(actions.consume() == null)
        actions.restoreIfEmpty("start")
        actions.acknowledge("start")
        check(actions.consume() == null)
        actions.launch("start") {}
        check(actions.consume() == "start")
        check(actions.consume() == null)
    }
}
