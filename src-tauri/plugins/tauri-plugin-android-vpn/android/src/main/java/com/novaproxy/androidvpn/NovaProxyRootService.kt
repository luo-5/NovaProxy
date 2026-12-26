package com.novaproxy.androidvpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import android.os.SystemClock
import android.util.Log
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

class NovaProxyRootService : Service() {

    companion object {
        const val ACTION_START = "com.novaproxy.androidvpn.ROOT_START"
        const val ACTION_STOP = "com.novaproxy.androidvpn.ROOT_STOP"
        const val EXTRA_START_REQUEST_ID = "start_request_id"
        const val EXTRA_CONTROL_EPOCH = "control_epoch"
        const val EXTRA_MIXED_PORT = "mixed_port"
        const val EXTRA_IPV6 = "ipv6"
        const val EXTRA_MTU = "mtu"
        const val EXTRA_LOG_LEVEL = "log_level"
        const val EXTRA_PER_APP_MODE = "per_app_mode"
        const val EXTRA_PER_APP_PACKAGES = "per_app_packages"

        data class StartRequest(
            val requestId: Long,
            val expectedEpoch: Long,
            val latch: CountDownLatch
        )

        private data class RootStartConfig(
            val mixedPort: Int,
            val ipv6: Boolean,
            val mtu: Int,
            val logLevel: String,
            val perAppMode: String,
            val perAppPackages: List<String>
        )

        private const val TAG = "NovaProxyRootService"
        private const val CHANNEL_ID = "novaproxy_root_channel"
        private const val NOTIFICATION_ID = 1002
        private const val DUPLICATE_START_DEBOUNCE_MS = 2500L
        private const val MIN_NOTIFY_INTERVAL_MS = 1000L

        val isRunningFlag = AtomicBoolean(false)
        @Volatile
        var activeInstance: NovaProxyRootService? = null
        @Volatile
        var onRootStateLost: ((String) -> Unit)? = null
        private val lastNotifyAtMs = AtomicLong(0L)
        @Volatile
        private var lastNotifyKey: String = ""

        fun updateTrafficNotification(
            nodeName: String?,
            upBps: Long,
            downBps: Long,
            supportsSpeed: Boolean,
            force: Boolean = false
        ) {
            val inst = activeInstance ?: return
            if (!isRunningFlag.get()) return
            val pm = inst.getSystemService(Context.POWER_SERVICE) as? PowerManager
            if (pm != null && !pm.isInteractive) {
                return
            }
            val now = SystemClock.elapsedRealtime()
            val prev = lastNotifyAtMs.get()
            if (!force && now - prev in 0L until MIN_NOTIFY_INTERVAL_MS) {
                return
            }
            val title = inst.buildNotificationTitle(nodeName)
            val text = inst.buildNotificationBody(upBps, downBps, supportsSpeed)
            val key = "$title|$text"
            if (key == lastNotifyKey) {
                return
            }
            lastNotifyKey = key
            lastNotifyAtMs.set(now)
            try {
                val nm = inst.getSystemService(NotificationManager::class.java)
                nm?.notify(NOTIFICATION_ID, inst.buildForegroundNotification(title, text))
            } catch (ex: Exception) {
                Log.w(TAG, "Failed to update Root TUN notification: ${ex.message}")
            }
        }

        private val startSeq = AtomicLong(0L)
        private val controlEpoch = AtomicLong(0L)
        private val startSyncLock = Any()
        private val pendingStartLatches = HashMap<Long, CountDownLatch>()
        private val completedStartErrors = HashMap<Long, String?>()

        private val rootExecutor = Executors.newSingleThreadExecutor { runnable ->
            Thread(runnable, "novaproxy-root-io").apply {
                isDaemon = true
            }
        }

        fun prepareStartRequest(): StartRequest {
            val requestId = startSeq.incrementAndGet()
            val latch = CountDownLatch(1)
            val expectedEpoch = synchronized(startSyncLock) {
                pendingStartLatches[requestId] = latch
                completedStartErrors.remove(requestId)
                controlEpoch.get()
            }
            return StartRequest(requestId, expectedEpoch, latch)
        }

        fun prepareStartLatch(): Pair<Long, CountDownLatch> {
            val req = prepareStartRequest()
            return req.requestId to req.latch
        }

        fun consumeStartResult(requestId: Long): Pair<Boolean, String?> {
            synchronized(startSyncLock) {
                pendingStartLatches.remove(requestId)
                val hasKey = completedStartErrors.containsKey(requestId)
                val err = completedStartErrors.remove(requestId)
                return hasKey to err
            }
        }

        fun consumeStartError(requestId: Long): String? = consumeStartResult(requestId).second

        private fun signalStartResult(requestId: Long, error: String?) {
            synchronized(startSyncLock) {
                if (requestId > 0L) {
                    completedStartErrors[requestId] = error
                    pendingStartLatches.remove(requestId)?.countDown()
                }
            }
        }

        private fun failAllPendingStarts(error: String) {
            synchronized(startSyncLock) {
                for ((reqId, latch) in pendingStartLatches) {
                    completedStartErrors[reqId] = error
                    latch.countDown()
                }
                pendingStartLatches.clear()
            }
        }

        fun stopActiveInstanceAndAwait(timeoutMs: Long = 6000L): Boolean {
            synchronized(startSyncLock) {
                controlEpoch.incrementAndGet()
            }
            failAllPendingStarts("Android root TUN startup was cancelled by stop request")
            val inst = activeInstance ?: return false
            inst.stopRequested = true
            isRunningFlag.set(false)
            val future = rootExecutor.submit {
                inst.stopRootInternal()
            }
            val finishedCleanly = try {
                future.get(timeoutMs, TimeUnit.MILLISECONDS)
                true
            } catch (ex: Exception) {
                Log.w(TAG, "Timed out or interrupted waiting for root TUN stop: ${ex.message}")
                false
            }
            inst.stopSelf()
            return finishedCleanly
        }

        internal fun currentControlEpoch(): Long = controlEpoch.get()

        fun getTrafficStats(): Pair<Long, Long> {
            return if (!isRunningFlag.get()) {
                0L to 0L
            } else {
                RootProxyManager.readTunTrafficStats()
            }
        }
    }

    private val stateLock = Any()
    @Volatile
    private var stopRequested = false
    private var tornDown = true
    private var activeSessionId = 0L
    private var activeConfig: RootStartConfig? = null
    private var startedAtElapsedMs = 0L
    private var watchdogThread: Thread? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        activeInstance = this
        // Never restart with a null intent after LMK kills the process,
        // otherwise stale iptables rules could blackhole device connectivity.
        if (intent == null || intent.action != ACTION_START) {
            if (intent?.action == ACTION_STOP) {
                val expectedEpoch = controlEpoch.get()
                val dispatched = AndroidVpnPlugin.dispatchTileToggle(NovaProxyTileService.TILE_ACTION_STOP)
                if (dispatched) {
                    val appCtx = applicationContext
                    Thread({
                        try {
                            Thread.sleep(3500L)
                        } catch (_: InterruptedException) {
                            return@Thread
                        }
                        if (controlEpoch.get() == expectedEpoch && isRunningFlag.get()) {
                            synchronized(startSyncLock) {
                                controlEpoch.incrementAndGet()
                            }
                            stopRequested = true
                            isRunningFlag.set(false)
                            stopRootAsync {
                                NovaProxyTileService.resetTrafficMeta()
                                NovaProxyTileService.setPendingTileAction(NovaProxyTileService.TILE_ACTION_STOP)
                                onRootStateLost?.invoke("Disconnected from Android Root TUN notification")
                                NovaProxyTileService.requestSync(appCtx)
                                stopSelf(startId)
                            }
                        }
                    }, "novaproxy-root-notif-stop-guard").apply { isDaemon = true }.start()
                    return START_NOT_STICKY
                }
                NovaProxyTileService.setPendingTileAction(NovaProxyTileService.TILE_ACTION_STOP)
                onRootStateLost?.invoke("Disconnected from Android Root TUN notification")
            }
            synchronized(startSyncLock) {
                controlEpoch.incrementAndGet()
            }
            stopRequested = true
            isRunningFlag.set(false)
            NovaProxyTileService.resetTrafficMeta()
            stopRootAsync { stopSelf(startId) }
            return START_NOT_STICKY
        }

        val expectedEpoch = if (intent.hasExtra(EXTRA_CONTROL_EPOCH)) {
            intent.getLongExtra(EXTRA_CONTROL_EPOCH, -1L)
        } else {
            controlEpoch.get()
        }
        val requestId = intent.getLongExtra(EXTRA_START_REQUEST_ID, 0L)
        val mixedPort = intent.getIntExtra(EXTRA_MIXED_PORT, 7890)
        val ipv6 = intent.getBooleanExtra(EXTRA_IPV6, false)
        val mtu = intent.getIntExtra(EXTRA_MTU, 8500)
        val logLevel = intent.getStringExtra(EXTRA_LOG_LEVEL) ?: "warn"
        val perAppMode = intent.getStringExtra(EXTRA_PER_APP_MODE)?.trim()?.lowercase() ?: "all"
        val perAppPackages = intent.getStringArrayListExtra(EXTRA_PER_APP_PACKAGES) ?: arrayListOf()

        promoteForeground(mixedPort)
        rootExecutor.execute {
            startRootOnExecutor(
                startId,
                requestId,
                expectedEpoch,
                mixedPort,
                ipv6,
                mtu,
                logLevel,
                perAppMode,
                perAppPackages
            )
        }
        return START_NOT_STICKY
    }

    private fun resolveAppLabel(): String =
        applicationInfo.loadLabel(packageManager).toString().ifBlank { "NovaProxy" }

    private fun isZhLocale(): Boolean {
        val lang = resources.configuration.locales.get(0)?.language ?: ""
        return lang.startsWith("zh", ignoreCase = true)
    }

    private fun buildNotificationTitle(nodeName: String?): String {
        val appLabel = resolveAppLabel()
        val trimmed = nodeName?.trim()?.takeIf { it.isNotEmpty() }
            ?: NovaProxyTileService.getSavedActiveNodeName(applicationContext)
        return if (!trimmed.isNullOrEmpty()) "$appLabel · $trimmed" else appLabel
    }

    private fun buildNotificationBody(upBps: Long, downBps: Long, supportsSpeed: Boolean): String {
        return if (supportsSpeed) {
            "Root · ${NovaProxyTileService.formatRateText(upBps, downBps)}"
        } else if (isZhLocale()) {
            "Root · 已连接（独立内核不提供实时速率）"
        } else {
            "Root · Connected (live speed unavailable)"
        }
    }

    private fun buildForegroundNotification(title: String, body: String): Notification {
        val appLabel = resolveAppLabel()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            val channel = NotificationChannel(
                CHANNEL_ID,
                "$appLabel Root TUN",
                NotificationManager.IMPORTANCE_LOW
            )
            nm?.createNotificationChannel(channel)
        }

        val pendingFlags = PendingIntent.FLAG_UPDATE_CURRENT or
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) PendingIntent.FLAG_IMMUTABLE else 0
        val launchIntent = packageManager.getLaunchIntentForPackage(packageName)
        val contentIntent = launchIntent?.let {
            PendingIntent.getActivity(this, 0, it, pendingFlags)
        }
        val stopIntent = Intent(this, NovaProxyRootService::class.java).apply {
            action = ACTION_STOP
        }
        val stopPi = PendingIntent.getService(this, 1006, stopIntent, pendingFlags)

        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }

        val disconnectLabel = if (isZhLocale()) "断开" else "Disconnect"
        builder.setContentTitle(title)
            .setContentText(body)
            .setSmallIcon(R.drawable.ic_qs_novaproxy)
            .setOnlyAlertOnce(true)
            .setOngoing(true)
            .addAction(
                Notification.Action.Builder(
                    null as android.graphics.drawable.Icon?,
                    disconnectLabel,
                    stopPi
                ).build()
            )
        if (contentIntent != null) {
            builder.setContentIntent(contentIntent)
        }
        return builder.build()
    }

    private fun promoteForeground(mixedPort: Int) {
        val title = buildNotificationTitle(null)
        val body = if (isZhLocale()) {
            "Root TUN 正在通过 127.0.0.1:$mixedPort 运行"
        } else {
            "Root TUN active via 127.0.0.1:$mixedPort"
        }
        lastNotifyKey = "$title|$body"
        lastNotifyAtMs.set(SystemClock.elapsedRealtime())
        val notification = buildForegroundNotification(title, body)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun startRootOnExecutor(
        startId: Int,
        requestId: Long,
        expectedEpoch: Long,
        mixedPort: Int,
        ipv6: Boolean,
        mtu: Int,
        logLevel: String,
        perAppMode: String,
        perAppPackages: List<String>
    ) {
        fun isSupersededOrStopped(): Boolean =
            controlEpoch.get() != expectedEpoch || (requestId > 0L && requestId < startSeq.get())

        if (isSupersededOrStopped()) {
            signalStartResult(requestId, "Android root TUN startup was cancelled")
            stopSelf(startId)
            return
        }

        val requestedConfig = RootStartConfig(mixedPort, ipv6, mtu, logLevel, perAppMode, perAppPackages)
        val canReuseExisting = synchronized(stateLock) {
            isRunningFlag.get() &&
                !stopRequested &&
                !tornDown &&
                activeConfig == requestedConfig &&
                (SystemClock.elapsedRealtime() - startedAtElapsedMs) in 0L..DUPLICATE_START_DEBOUNCE_MS
        }
        if (canReuseExisting) {
            signalStartResult(requestId, null)
            return
        }

        stopRootInternal()
        if (isSupersededOrStopped()) {
            signalStartResult(requestId, "Android root TUN startup was cancelled")
            stopSelf(startId)
            return
        }

        val sessionId: Long
        synchronized(stateLock) {
            if (isSupersededOrStopped()) {
                signalStartResult(requestId, "Android root TUN startup was cancelled")
                stopSelf(startId)
                return
            }
            stopRequested = false
            tornDown = false
            activeSessionId += 1
            sessionId = activeSessionId
        }

        try {
            val result = RootProxyManager.start(this, mixedPort, ipv6, mtu, logLevel, perAppMode, perAppPackages)
            if (result.isFailure) {
                val errMsg = result.exceptionOrNull()?.message ?: "Failed to start root TUN bridge"
                Log.e(TAG, errMsg)
                synchronized(stateLock) {
                    isRunningFlag.set(false)
                    tornDown = true
                    activeConfig = null
                    startedAtElapsedMs = 0L
                    activeSessionId += 1
                }
                signalStartResult(requestId, errMsg)
                stopSelf(startId)
                return
            }

            val stillCurrent = synchronized(stateLock) {
                !stopRequested && activeSessionId == sessionId && !isSupersededOrStopped()
            }
            if (!stillCurrent) {
                RootProxyManager.teardown(this)
                synchronized(stateLock) {
                    isRunningFlag.set(false)
                    tornDown = true
                    activeConfig = null
                    startedAtElapsedMs = 0L
                    activeSessionId += 1
                    watchdogThread?.interrupt()
                    watchdogThread = null
                }
                signalStartResult(requestId, "Android root TUN startup was cancelled")
                stopSelf(startId)
                return
            }

            synchronized(stateLock) {
                activeConfig = requestedConfig
                startedAtElapsedMs = SystemClock.elapsedRealtime()
                isRunningFlag.set(true)
            }
            signalStartResult(requestId, null)
            NovaProxyTileService.requestSync(applicationContext)
            startWatchdog(sessionId)
        } catch (ex: Exception) {
            Log.e(TAG, "Failed to start Android root TUN: ${ex.message}", ex)
            RootProxyManager.teardown(this)
            synchronized(stateLock) {
                isRunningFlag.set(false)
                tornDown = true
                activeConfig = null
                startedAtElapsedMs = 0L
                activeSessionId += 1
            }
            signalStartResult(requestId, "Failed to start Android root TUN: ${ex.message}")
            stopSelf(startId)
        }
    }

    private fun startWatchdog(sessionId: Long) {
        val thread = Thread({
            var consecutiveFailures = 0
            while (true) {
                try {
                    Thread.sleep(1500L)
                } catch (_: InterruptedException) {
                    break
                }
                val active = synchronized(stateLock) {
                    !stopRequested && activeSessionId == sessionId
                }
                if (!active) {
                    break
                }
                val running = try {
                    RootProxyManager.isBridgeRunning(this)
                } catch (_: Throwable) {
                    false
                }
                if (running) {
                    consecutiveFailures = 0
                    continue
                }
                consecutiveFailures += 1
                if (consecutiveFailures < 2) {
                    continue
                }
                Log.w(TAG, "Root TUN bridge exited unexpectedly; tearing down rules immediately")
                rootExecutor.execute {
                    val shouldHandle = synchronized(stateLock) {
                        !stopRequested && activeSessionId == sessionId
                    }
                    if (shouldHandle) {
                        stopRootInternal()
                        onRootStateLost?.invoke("Root TUN bridge exited unexpectedly")
                        stopSelf()
                    }
                }
                break
            }
        }, "novaproxy-root-watchdog").apply {
            isDaemon = true
        }
        synchronized(stateLock) {
            watchdogThread?.interrupt()
            watchdogThread = thread
        }
        thread.start()
    }

    private fun stopRootAsync(onComplete: (() -> Unit)?) {
        rootExecutor.execute {
            stopRootInternal()
            onComplete?.invoke()
        }
    }

    private fun stopRootInternal() {
        val needsTeardown: Boolean
        synchronized(stateLock) {
            stopRequested = true
            isRunningFlag.set(false)
            activeConfig = null
            startedAtElapsedMs = 0L
            activeSessionId += 1
            watchdogThread?.interrupt()
            watchdogThread = null
            needsTeardown = !tornDown || RootProxyManager.hasStateFiles(this)
            tornDown = true
        }

        if (needsTeardown) {
            try {
                val res = RootProxyManager.teardown(this)
                if (res.code != 0) {
                    Log.w(TAG, "Root teardown returned exit ${res.code}: ${res.output.take(400)}")
                }
            } catch (t: Throwable) {
                Log.w(TAG, "RootProxyManager.teardown threw: ${t.message}")
            }
        }
        NovaProxyTileService.resetTrafficMeta()
        NovaProxyTileService.requestSync(applicationContext)
    }

    override fun onDestroy() {
        if (activeInstance === this) {
            synchronized(startSyncLock) {
                controlEpoch.incrementAndGet()
            }
            activeInstance = null
        }
        failAllPendingStarts("Android root TUN service was destroyed before startup completed")
        val needsTeardown = synchronized(stateLock) {
            val pending = !tornDown || isRunningFlag.get() || RootProxyManager.hasStateFiles(this)
            stopRequested = true
            isRunningFlag.set(false)
            activeConfig = null
            startedAtElapsedMs = 0L
            activeSessionId += 1
            watchdogThread?.interrupt()
            watchdogThread = null
            tornDown = true
            pending
        }
        if (needsTeardown) {
            // Never run blocking `su` teardown on the main UI thread (ANR risk).
            val appCtx = applicationContext
            rootExecutor.execute {
                try {
                    val res = RootProxyManager.teardown(appCtx)
                    if (res.code != 0) {
                        Log.w(TAG, "Root teardown in onDestroy returned exit ${res.code}: ${res.output.take(400)}")
                    }
                } catch (t: Throwable) {
                    Log.w(TAG, "RootProxyManager.teardown in onDestroy threw: ${t.message}")
                }
            }
        }
        NovaProxyTileService.resetTrafficMeta()
        NovaProxyTileService.requestSync(applicationContext)
        super.onDestroy()
    }
}
