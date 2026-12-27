package com.novaproxy.androidvpn

internal fun checkTunnelActions() {
    val actions = TunnelActions()
    check(actions.acceptTap(false, 0L))
    check(!actions.acceptTap(false, 749L))
    check(actions.acceptTap(false, 750L))
    check(actions.acceptTap(true, 751L))
    check(!actions.acceptTap(true, 752L))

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
    println("TunnelActions passed for tap debounce, opposite taps, failure, replacement and single consumption")
}
