package com.novaproxy.androidvpn

import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import org.junit.Test

class TunnelStartsTest {

    @Test
    fun failureMessagesExposeOnlyAppDetailsAndRootExitCodes() {
        val systemDetail = "system-detail-/data/com.example/token"
        check(TunnelFailure.describe(SecurityException(systemDetail), "失败").contains("权限"))
        check(TunnelFailure.describe(Exception(systemDetail), "启动失败") == "启动失败")
        check(TunnelFailure.describe(TunnelFailure.rootSetup(-1), "失败").contains("超时"))
        check(TunnelFailure.describe(TunnelFailure.rootSetup(17), "失败").contains("退出码 17"))
        val error = runCatching { TunnelApps.targets("only", emptyList(), "app", 10001) { null } }
        check(TunnelFailure.describe(error.exceptionOrNull(), "失败") == "请至少选择一个已安装且可代理的应用")
    }

    @Test
    fun timeoutAndReplacementRejectLateOrDuplicateCompletion() {
        val starts = TunnelStarts()
        val timedOut = starts.prepare(starts.reserveLaunch())
        check(starts.await(timedOut, 0) != null)
        check(!starts.isPending(timedOut.requestId, timedOut.expectedEpoch))
        check(!starts.complete(timedOut.requestId, null))

        val old = starts.prepare(starts.reserveLaunch())
        val replacement = starts.prepare(starts.reserveLaunch())
        check(starts.hasPending())
        check(starts.await(old, 0) != null)
        check(!starts.complete(old.requestId, null))
        check(starts.isPending(replacement.requestId, replacement.expectedEpoch))
        check(starts.complete(replacement.requestId, null))
        check(!starts.hasPending())
        check(starts.await(replacement, 0) == null)
        check(!starts.complete(replacement.requestId, "duplicate"))
    }

    @Test
    fun stopInvalidatesOutstandingPermission() {
        val starts = TunnelStarts()
        val stopped = starts.prepare(starts.reserveLaunch())
        val permissionWait = starts.reserveLaunch()
        starts.stop("stopped")
        check(starts.await(stopped, 0) == "stopped")
        check(!starts.complete(stopped.requestId, null))
        check(runCatching { starts.prepare(permissionWait) }.isFailure)
    }

    @Test
    fun delayedRootAuthorizationCannotTakeOver() {
        val starts = TunnelStarts()
        // An older Root authorization can complete after a newer intent has
        // already reached the service. It must not take over that request.
        val delayed = starts.reserveLaunch()
        val latest = starts.reserveLaunch()
        val active = starts.prepare(latest)
        check(starts.markDelivered(active.requestId, active.expectedEpoch))
        check(runCatching { starts.prepare(delayed) }.isFailure)
        check(runCatching { starts.prepare(latest) }.isFailure)
        check(starts.isPending(active.requestId, active.expectedEpoch))
        check(starts.complete(active.requestId, null))
    }

    @Test
    fun relaunchInvalidatesStopWatchdog() {
        val starts = TunnelStarts()
        // A fresh launch must invalidate the earlier notification/tile stop watchdog
        // even when no explicit stop intervened.
        val guard = starts.revision
        val relaunched = starts.prepare(starts.reserveLaunch())
        check(starts.revision != guard)
        check(!starts.stop("delayed stop", guard))
        check(!starts.stoppedAfter(guard))
        check(starts.complete(relaunched.requestId, null))
    }

    @Test
    fun destroyCancelsDeliveredRequestButPreservesOneInTransit() {
        val starts = TunnelStarts()
        val validGuard = starts.revision
        check(starts.stop("current stop", validGuard))
        check(starts.stoppedAfter(validGuard))
        val delivered = starts.prepare(starts.reserveLaunch())
        check(!starts.stoppedAfter(validGuard))
        check(starts.markDelivered(delivered.requestId, delivered.expectedEpoch))
        val inTransit = starts.prepare(starts.reserveLaunch())
        check(!starts.markDelivered(delivered.requestId, delivered.expectedEpoch))
        starts.cancelDelivered()
        check(starts.isPending(inTransit.requestId, inTransit.expectedEpoch))
        check(starts.markDelivered(inTransit.requestId, inTransit.expectedEpoch))
        starts.cancelDelivered()
        check(starts.await(inTransit, 0) == "隧道服务已关闭，启动已取消")
        check(!starts.complete(inTransit.requestId, null))
    }

    @Test
    fun queuedStopAndCleanupRespectNewerLaunch() {
        val starts = TunnelStarts()
        val deferred = starts.reserveStop("停止")
        val next = starts.prepare(starts.reserveLaunch())
        check(!starts.stop("旧停止", deferred))
        check(starts.complete(next.requestId, null))
        val serial = Executors.newSingleThreadExecutor()
        val release = CountDownLatch(1)
        try {
            val guard = starts.reserveStop("交接")
            check(starts.stop("交接", guard))
            check(starts.submitCleanup(serial, guard) { true }.get(2, TimeUnit.SECONDS))
            serial.submit { release.await() }
            val cleanup = starts.submitCleanup(serial, guard) { error("清理操作不得越过新启动") }
            val newer = starts.prepare(starts.reserveLaunch())
            release.countDown()
            check(!cleanup.get(2, TimeUnit.SECONDS))
            check(starts.complete(newer.requestId, null))
        } finally {
            release.countDown()
            serial.shutdownNow()
        }
    }

    @Test
    fun completionAndTimeoutAgreeIn200Races() {
        val starts = TunnelStarts()
        repeat(200) {
            val request = starts.prepare(starts.reserveLaunch())
            var accepted = false
            val worker = thread { accepted = starts.complete(request.requestId, null) }
            val result = starts.await(request, 0)
            worker.join()
            check((result == null) == accepted)
        }
    }
}
