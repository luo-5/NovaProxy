package com.novaproxy.androidvpn

import java.util.concurrent.atomic.AtomicBoolean

private fun scheduleStop(delayMs: Long, action: () -> Unit) {
    Thread({
        try {
            Thread.sleep(delayMs)
        } catch (_: InterruptedException) {
            return@Thread
        }
        action()
    }, "novaproxy-notif-stop-guard").apply { isDaemon = true }.start()
}

/** One controller per service. Each service keeps its own serial executor and native teardown. */
internal class TunnelLifecycle private constructor(val notificationReason: String) {
    companion object {
        fun vpn() = TunnelLifecycle("已从通知栏断开 VPN")
        fun root() = TunnelLifecycle("已从通知栏断开 Root 隧道")
    }

    val starts = TunnelStarts()
    val running = AtomicBoolean(false)

    /** Give the app a chance to stop the core first. A missing app requires immediate local teardown. */
    fun dispatchNotificationStop(
        stateLock: Any,
        dispatch: () -> Boolean,
        ownsCommand: () -> Boolean,
        enqueueStop: (() -> Unit) -> Unit,
        onStopped: (String) -> Unit,
        schedule: (Long, () -> Unit) -> Unit = ::scheduleStop
    ): Boolean {
        val guard = starts.revision
        if (!dispatch()) return false
        // 1200ms gives an awake WebView plenty of headroom to invoke coreStop() (~100-300ms),
        // while tearing down 3x faster when Android Doze has frozen the WebView.
        schedule(1200L) {
            // Same lock order as stopActiveInstanceAndAwait. Only enqueue under lock:
            // a restart must not queue its setup before this teardown.
            synchronized(stateLock) {
                synchronized(starts) {
                    if (ownsCommand() && running.get() && starts.stop("隧道启动已取消", guard)) {
                        running.set(false)
                        enqueueStop {
                            if (ownsCommand() && starts.stoppedAfter(guard)) onStopped(notificationReason)
                        }
                    }
                }
            }
        }
        return true
    }
}
