package com.novaproxy.androidvpn

/** Shared between the tile, widget and the legacy widget receiver. */
internal class TunnelActions {
    private var lastRunning: Boolean? = null
    private var lastTap = 0L
    private var pending: String? = null
    private var sequence = 0L

    @Synchronized
    fun acceptTap(running: Boolean, now: Long): Boolean {
        if (lastRunning == running && now - lastTap in 0L until 750L) return false
        lastRunning = running
        lastTap = now
        return true
    }

    @Synchronized
    fun offer(action: String): Long {
        pending = action
        return ++sequence
    }

    // A launcher extra may describe an older tap than the pending stop.
    @Synchronized
    fun restoreIfEmpty(action: String) {
        if (pending == null) offer(action)
    }

    @Synchronized
    fun acknowledge(action: String) {
        if (pending == action) pending = null
    }

    @Synchronized
    fun consume(): String? = pending.also { pending = null }

    /** A failed launcher may not leave a start queued for an unrelated app open. */
    fun launch(action: String, dispatch: () -> Unit) {
        val ticket = offer(action)
        try {
            dispatch()
        } catch (error: Exception) {
            synchronized(this) {
                if (sequence == ticket) pending = null
            }
            throw error
        }
    }
}
