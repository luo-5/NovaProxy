package com.novaproxy.androidvpn

import kotlin.concurrent.thread

// Pure JVM regression test. See scripts/test-android-starts.sh.
fun main() {
    checkRootTunnelRoutes()
    checkTunnelApps()
    checkTunnelActions()
    checkTunnelTraffic()
    val starts = TunnelStarts()
    val timedOut = starts.prepare(starts.epoch)
    check(starts.await(timedOut, 0) != null)
    check(!starts.isPending(timedOut.requestId, timedOut.expectedEpoch))
    check(!starts.complete(timedOut.requestId, null))

    val old = starts.prepare(starts.epoch)
    val replacement = starts.prepare(starts.epoch)
    check(starts.hasPending())
    check(starts.await(old, 0) != null)
    check(!starts.complete(old.requestId, null))
    check(starts.isPending(replacement.requestId, replacement.expectedEpoch))
    check(starts.complete(replacement.requestId, null))
    check(!starts.hasPending())
    check(starts.await(replacement, 0) == null)
    check(!starts.complete(replacement.requestId, "duplicate"))

    val stopped = starts.prepare(starts.epoch)
    starts.stop("stopped")
    check(starts.await(stopped, 0) == "stopped")
    check(!starts.complete(stopped.requestId, null))
    check(runCatching { starts.prepare(stopped.expectedEpoch) }.isFailure)

    // A fresh launch must invalidate the earlier notification/tile stop watchdog
    // even when no explicit stop intervened.
    val guard = starts.revision
    val relaunched = starts.prepare(starts.epoch)
    check(starts.revision != guard)
    check(!starts.stop("delayed stop", guard))
    check(!starts.stoppedAfter(guard))
    check(starts.complete(relaunched.requestId, null))

    val validGuard = starts.revision
    check(starts.stop("current stop", validGuard))
    check(starts.stoppedAfter(validGuard))
    val delivered = starts.prepare(starts.epoch)
    check(!starts.stoppedAfter(validGuard))
    check(starts.markDelivered(delivered.requestId, delivered.expectedEpoch))
    val inTransit = starts.prepare(starts.epoch)
    check(!starts.markDelivered(delivered.requestId, delivered.expectedEpoch))
    starts.cancelDelivered()
    check(starts.isPending(inTransit.requestId, inTransit.expectedEpoch))
    check(starts.markDelivered(inTransit.requestId, inTransit.expectedEpoch))
    starts.cancelDelivered()
    check(starts.await(inTransit, 0) == "隧道服务已关闭，启动已取消")
    check(!starts.complete(inTransit.requestId, null))

    repeat(200) {
        val request = starts.prepare(starts.epoch)
        var accepted = false
        val worker = thread { accepted = starts.complete(request.requestId, null) }
        val result = starts.await(request, 0)
        worker.join()
        check((result == null) == accepted)
    }
    println("TunnelStarts passed, including 200 completion/timeout races")
}
