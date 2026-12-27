package com.novaproxy.androidvpn

import org.junit.Test

/** Replay the same command order against the controllers constructed by the two services. */
class TunnelLifecycleTest {
    private class Service(val lifecycle: TunnelLifecycle) {
        val starts = lifecycle.starts
        private val lock = Any()
        var ownsCommand = true
        var watchdog: (() -> Unit)? = null
        var nativeCompletion: (() -> Unit)? = null
        val published = mutableListOf<String>()

        fun launch() {
            val start = starts.prepare(starts.reserveLaunch())
            check(starts.markDelivered(start.requestId, start.expectedEpoch))
            check(starts.complete(start.requestId, null))
            lifecycle.running.set(true)
        }

        fun notifyStop(delivered: Boolean = true) {
            val dispatched = lifecycle.dispatchNotificationStop(
                stateLock = lock,
                dispatch = { delivered },
                ownsCommand = { ownsCommand },
                enqueueStop = { done ->
                    check(Thread.holdsLock(lock) && Thread.holdsLock(starts))
                    check(nativeCompletion == null)
                    nativeCompletion = done
                },
                onStopped = { published.add(it) },
                schedule = { delay, action ->
                    check(delay == 3500L && watchdog == null)
                    watchdog = action
                }
            )
            check(dispatched == delivered)
        }
    }

    private fun bothServices(test: Service.() -> Unit) {
        for (lifecycle in listOf(TunnelLifecycle.vpn(), TunnelLifecycle.root())) {
            Service(lifecycle).apply {
                launch()
                test()
            }
        }
    }

    @Test
    fun frozenAppFallsBackAt3500msAndOnlyPublishesAfterTeardown() {
        bothServices {
            notifyStop()
            check(lifecycle.running.get() && nativeCompletion == null)
            val expire = checkNotNull(watchdog)
            expire()
            expire()
            check(!lifecycle.running.get() && published.isEmpty())
            checkNotNull(nativeCompletion).invoke()
            check(published.single() == lifecycle.notificationReason)
        }
    }

    @Test
    fun absentAppUsesImmediateServicePathWithoutArmingWatchdog() {
        bothServices {
            notifyStop(delivered = false)
            check(watchdog == null && nativeCompletion == null)
        }
    }

    @Test
    fun permissionWaitAndRapidRestartInvalidateOlderStops() {
        bothServices {
            notifyStop()
            val waiting = starts.reserveLaunch()
            checkNotNull(watchdog).invoke()
            check(lifecycle.running.get() && nativeCompletion == null)
            val pending = starts.prepare(waiting)
            val stopping = starts.reserveStop("已取消")
            check(starts.await(pending, 0) == "已取消")
            launch()
            check(!starts.complete(pending.requestId, null))
            check(!starts.stop("过期的停止请求", stopping))
            check(lifecycle.running.get() && published.isEmpty())
        }
    }

    @Test
    fun delayedCompletionCannotReportAReplacementAsStopped() {
        bothServices {
            notifyStop()
            checkNotNull(watchdog).invoke()
            launch()
            checkNotNull(nativeCompletion).invoke()
            check(lifecycle.running.get() && published.isEmpty())
        }
    }

    @Test
    fun replacedServiceOrNewerCommandInvalidatesBothCallbacks() {
        bothServices {
            notifyStop()
            ownsCommand = false
            checkNotNull(watchdog).invoke()
            check(lifecycle.running.get() && nativeCompletion == null)
        }
        bothServices {
            notifyStop()
            checkNotNull(watchdog).invoke()
            ownsCommand = false
            checkNotNull(nativeCompletion).invoke()
            check(published.isEmpty())
        }
    }
}
