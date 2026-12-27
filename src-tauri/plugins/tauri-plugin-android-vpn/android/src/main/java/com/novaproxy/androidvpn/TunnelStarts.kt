package com.novaproxy.androidvpn

import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutorService
import java.util.concurrent.TimeUnit

/** One pending launch per service. The waiter owns its result, including after cancellation. */
internal class TunnelStarts {
    class Request(val requestId: Long, val expectedEpoch: Long) {
        val done = CountDownLatch(1)
        var error: String? = null
        var delivered = false
    }

    // Permission checks and mode handoffs may finish in reverse order.
    // Only the newest caller may convert its reservation into a service intent.
    class Launch
    private var reserved: Launch? = null

    @Synchronized
    fun reserveLaunch(): Launch = Launch().also {
        // An older notification/tile stop can expire during a permission wait,
        // before prepare() assigns the new request ID.
        revision++
        reserved = it
    }

    // Stops invalidate delivered intents (epoch). Any new start or stop also
    // invalidates watchdogs that were armed for the preceding tunnel.
    @Volatile var revision = 0L
        private set
    private var lastStop = 0L
    private var pending: Request? = null
    @Volatile var epoch = 0L
        private set

    @Synchronized
    fun prepare(launch: Launch): Request {
        if (reserved !== launch) throw TunnelFailure("隧道启动已取消")
        reserved = null
        pending?.let { complete(it.requestId, "已由新的隧道启动请求替换") }
        return Request(++revision, epoch).also { pending = it }
    }

    @Synchronized
    fun hasPending(): Boolean = pending != null

    @Synchronized
    fun isPending(id: Long, expectedEpoch: Long): Boolean =
        expectedEpoch == epoch && pending?.requestId == id

    @Synchronized
    fun markDelivered(id: Long, expectedEpoch: Long): Boolean {
        if (!isPending(id, expectedEpoch)) return false
        pending?.delivered = true
        return true
    }

    @Synchronized
    fun cancelDelivered() {
        // A new intent may be in transit when the previous service is destroyed.
        if (pending?.delivered == true) stop("隧道服务已关闭，启动已取消")
    }

    @Synchronized
    fun complete(id: Long, error: String?): Boolean {
        val request = pending ?: return false
        if (request.requestId != id) return false
        pending = null
        request.error = error
        request.done.countDown()
        return true
    }

    @Synchronized
    fun stop(reason: String, expectedRevision: Long? = null): Boolean {
        if (expectedRevision != null && revision != expectedRevision) return false
        reserved = null
        epoch++
        lastStop = ++revision
        pending?.let { complete(it.requestId, reason) }
        return true
    }

    // Cancel permission waits synchronously. A worker that runs later may only
    // stop the same generation, never a replacement launched in the meantime.
    @Synchronized
    fun reserveStop(reason: String): Long {
        stop(reason)
        return revision
    }

    // Run leftover cleanup on the same serial executor as setup. Recheck the
    // generation *inside* the queue so cleanup cannot follow a newer setup.
    fun submitCleanup(executor: ExecutorService, guard: Long, cleanup: () -> Boolean) =
        executor.submit<Boolean> { stoppedAfter(guard) && cleanup() }

    @Synchronized
    fun stoppedAfter(guard: Long): Boolean = lastStop == guard + 1 && revision == lastStop

    fun await(request: Request, seconds: Long): String? {
        try {
            if (!request.done.await(seconds, TimeUnit.SECONDS)) {
                // If completion won the race, retain the result it published.
                complete(request.requestId, "等待隧道启动超时，请重试")
            }
        } catch (interrupted: InterruptedException) {
            complete(request.requestId, "隧道启动已中断")
            Thread.currentThread().interrupt()
        }
        return synchronized(this) { request.error }
    }
}
