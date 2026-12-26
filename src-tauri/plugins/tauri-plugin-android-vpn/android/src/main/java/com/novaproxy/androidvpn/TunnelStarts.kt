package com.novaproxy.androidvpn

import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/** One pending launch per service. The waiter owns its result, including after cancellation. */
internal class TunnelStarts {
    class Request(val requestId: Long, val expectedEpoch: Long) {
        val done = CountDownLatch(1)
        var error: String? = null
    }

    private var sequence = 0L
    private var pending: Request? = null
    @Volatile var epoch = 0L
        private set

    @Synchronized
    fun prepare(expectedEpoch: Long): Request {
        check(epoch == expectedEpoch) { "Tunnel start cancelled before dispatch" }
        pending?.let { complete(it.requestId, "Tunnel start superseded") }
        return Request(++sequence, epoch).also { pending = it }
    }

    @Synchronized
    fun hasPending(): Boolean = pending != null

    @Synchronized
    fun isPending(id: Long, expectedEpoch: Long): Boolean =
        expectedEpoch == epoch && pending?.requestId == id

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
    fun stop(reason: String) {
        epoch++
        pending?.let { complete(it.requestId, reason) }
    }

    fun await(request: Request, seconds: Long): String? {
        try {
            if (!request.done.await(seconds, TimeUnit.SECONDS)) {
                // If completion won the race, retain the result it published.
                complete(request.requestId, "Timed out waiting for tunnel startup")
            }
        } catch (interrupted: InterruptedException) {
            complete(request.requestId, "Tunnel startup interrupted")
            Thread.currentThread().interrupt()
        }
        return synchronized(this) { request.error }
    }
}
