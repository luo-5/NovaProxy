package com.novaproxy.androidvpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.SystemClock
import android.util.Log
import hev.htproxy.TProxyService
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

class NovaProxyVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.novaproxy.androidvpn.START"
        const val ACTION_STOP = "com.novaproxy.androidvpn.STOP"
        const val EXTRA_START_REQUEST_ID = "start_request_id"
        const val EXTRA_MIXED_PORT = "mixed_port"
        const val EXTRA_IPV6 = "ipv6"
        const val EXTRA_MTU = "mtu"
        const val EXTRA_DNS_SERVER = "dns_server"
        const val EXTRA_LOG_FILE = "log_file"
        const val EXTRA_LOG_LEVEL = "log_level"
        const val EXTRA_PER_APP_MODE = "per_app_mode"
        const val EXTRA_PER_APP_PACKAGES = "per_app_packages"

        private const val MAX_HEV_LOG_BYTES = 2L * 1024L * 1024L

        private fun normalizeLogLevel(raw: String?): String {
            return when (raw?.trim()?.lowercase()) {
                "trace", "debug" -> "debug"
                "info" -> "info"
                "warn", "warning" -> "warn"
                "error" -> "error"
                else -> "warn"
            }
        }

        private const val TAG = "NovaProxyVpnService"
        private const val CHANNEL_ID = "novaproxy_vpn_channel"
        private const val NOTIFICATION_ID = 1001
        private const val MIN_NOTIFY_INTERVAL_MS = 1000L

        val isRunningFlag = AtomicBoolean(false)
        @Volatile
        var activeInstance: NovaProxyVpnService? = null
        @Volatile
        var onVpnStateLost: ((String) -> Unit)? = null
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
                Log.w(TAG, "Failed to update VPN notification: ${ex.message}")
            }
        }
        private val startSeq = java.util.concurrent.atomic.AtomicLong(0L)
        private val controlEpoch = java.util.concurrent.atomic.AtomicLong(0L)
        private val startSyncLock = Any()
        private val pendingStartLatches = HashMap<Long, CountDownLatch>()
        private val completedStartErrors = HashMap<Long, String?>()

        // Single-threaded serial executor for all native TProxyService & TUN fd lifecycle operations.
        // Prevents main-thread ANR (pthread_join in TProxyStopService) and guarantees strict ordering
        // across overlapping Service restarts or onDestroy/onStartCommand transitions.
        private val vpnExecutor = Executors.newSingleThreadExecutor { runnable ->
            Thread(runnable, "novaproxy-vpn-io").apply {
                isDaemon = true
            }
        }

        fun prepareStartLatch(): Pair<Long, CountDownLatch> {
            val requestId = startSeq.incrementAndGet()
            val latch = CountDownLatch(1)
            synchronized(startSyncLock) {
                pendingStartLatches[requestId] = latch
                completedStartErrors.remove(requestId)
            }
            return requestId to latch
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

        /**
         * Stops the active VpnService instance on the dedicated VPN executor and awaits completion
         * (must be called from a background thread, never the main UI thread).
         */
        fun stopActiveInstanceAndAwait(timeoutMs: Long = 3500L): Boolean {
            controlEpoch.incrementAndGet()
            failAllPendingStarts("Android VPN startup was cancelled by stop request")
            val inst = activeInstance ?: return false
            inst.stopRequested = true
            isRunningFlag.set(false)
            val future = vpnExecutor.submit {
                inst.stopTunnelInternal()
            }
            val finishedCleanly = try {
                future.get(timeoutMs, TimeUnit.MILLISECONDS)
                true
            } catch (ex: Exception) {
                Log.w(TAG, "Timed out or interrupted waiting for VPN tunnel stop: ${ex.message}")
                false
            }
            inst.stopSelf()
            return finishedCleanly
        }

        internal fun currentControlEpoch(): Long = controlEpoch.get()

        fun getTrafficStats(): Pair<Long, Long> {
            return try {
                if (!isRunningFlag.get() || !TProxyService.TProxyIsRunning()) {
                    0L to 0L
                } else {
                    val stats = TProxyService.TProxyGetStats()
                    // hev-socks5-tunnel stats array: [tx_packets, tx_bytes, rx_packets, rx_bytes]
                    val tx = if (stats != null && stats.size >= 2) stats[1] else 0L
                    val rx = if (stats != null && stats.size >= 4) stats[3] else 0L
                    rx to tx
                }
            } catch (_: Throwable) {
                0L to 0L
            }
        }
    }

    private val stateLock = Any()
    @Volatile
    private var stopRequested = false
    private var tunInterface: ParcelFileDescriptor? = null
    private var nativeStarted = false
    private var startedAtElapsedMs = 0L
    private var activeSessionId = 0L
    private var watchdogThread: Thread? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        activeInstance = this
        // Never restart with a null intent after LMK kills the app + libsingbox.so,
        // otherwise a zombie TUN interface blackholes device-wide traffic.
        if (intent == null || intent.action != ACTION_START) {
            val isUserStopAction = intent?.action == ACTION_STOP
            if (isUserStopAction) {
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
                            controlEpoch.incrementAndGet()
                            stopRequested = true
                            isRunningFlag.set(false)
                            stopTunnelAsync {
                                NovaProxyTileService.resetTrafficMeta()
                                NovaProxyTileService.setPendingTileAction(NovaProxyTileService.TILE_ACTION_STOP)
                                onVpnStateLost?.invoke("Disconnected from Android VPN notification")
                                NovaProxyTileService.requestSync(appCtx)
                                stopSelf()
                            }
                        }
                    }, "novaproxy-notif-stop-guard").apply { isDaemon = true }.start()
                    return START_NOT_STICKY
                }
                NovaProxyTileService.setPendingTileAction(NovaProxyTileService.TILE_ACTION_STOP)
                onVpnStateLost?.invoke("Disconnected from Android VPN notification")
            }
            controlEpoch.incrementAndGet()
            stopRequested = true
            isRunningFlag.set(false)
            NovaProxyTileService.resetTrafficMeta()
            stopTunnelAsync { stopSelf() }
            return START_NOT_STICKY
        }

        val expectedEpoch = controlEpoch.get()
        val requestId = intent.getLongExtra(EXTRA_START_REQUEST_ID, 0L)
        val mixedPort = intent.getIntExtra(EXTRA_MIXED_PORT, 7890)
        val ipv6 = intent.getBooleanExtra(EXTRA_IPV6, false)
        val mtu = intent.getIntExtra(EXTRA_MTU, 1500)
        val dnsServer = intent.getStringExtra(EXTRA_DNS_SERVER) ?: "172.19.0.2"
        val logFile = resolveSafeLogFilePath(intent.getStringExtra(EXTRA_LOG_FILE))
        val logLevel = normalizeLogLevel(intent.getStringExtra(EXTRA_LOG_LEVEL))
        val perAppMode = intent.getStringExtra(EXTRA_PER_APP_MODE)?.trim()?.lowercase() ?: "all"
        val perAppPackages = intent.getStringArrayListExtra(EXTRA_PER_APP_PACKAGES) ?: arrayListOf()

        // Must promote foreground on main thread promptly (<5s Android 8+ requirement)
        promoteForeground(mixedPort)
        vpnExecutor.execute {
            startTunnelOnExecutor(
                requestId,
                expectedEpoch,
                mixedPort,
                ipv6,
                mtu,
                dnsServer,
                logFile,
                logLevel,
                perAppMode,
                perAppPackages
            )
        }
        return START_NOT_STICKY
    }

    private fun resolveSafeLogFilePath(rawPath: String?): String {
        val defaultFile = File(filesDir, "logs/hev-socks5-tunnel.log").canonicalFile
        val candidate = rawPath?.trim()
        if (candidate.isNullOrEmpty() || candidate.any { it == '\u0000' || it == '\r' || it == '\n' }) {
            return defaultFile.absolutePath
        }
        return try {
            val resolved = File(candidate).canonicalFile
            val allowedRoots = listOfNotNull(
                filesDir.canonicalFile,
                cacheDir.canonicalFile,
                dataDir?.canonicalFile
            ).distinctBy { it.path }
            val isAllowed = allowedRoots.any { root ->
                val prefix = root.path.trimEnd(File.separatorChar) + File.separator
                resolved.path.startsWith(prefix)
            }
            if (isAllowed) {
                resolved.absolutePath
            } else {
                Log.w(TAG, "Rejected out-of-sandbox hev log file path; falling back to default")
                defaultFile.absolutePath
            }
        } catch (ex: Exception) {
            Log.w(TAG, "Invalid hev log file path (${ex.message}); falling back to default")
            defaultFile.absolutePath
        }
    }

    private fun resolveAppLabel(): String =
        applicationInfo.loadLabel(packageManager).toString().ifBlank { "NovaProxy" }

    private fun rotateHevLogIfOversized(logFilePath: String) {
        try {
            val file = File(logFilePath)
            val parent = file.parentFile
            if (parent != null && !parent.exists()) {
                parent.mkdirs()
            }
            if (file.exists() && file.length() > MAX_HEV_LOG_BYTES) {
                val backup = File("${logFilePath}.1")
                if (backup.exists()) {
                    backup.delete()
                }
                if (!file.renameTo(backup)) {
                    file.writeText("")
                }
            }
        } catch (ex: Exception) {
            Log.w(TAG, "Failed to rotate hev tunnel log: ${ex.message}")
        }
    }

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
            NovaProxyTileService.formatRateText(upBps, downBps)
        } else if (isZhLocale()) {
            "已连接 · 独立内核不提供实时速率"
        } else {
            "Connected · Live speed unavailable"
        }
    }

    private fun buildForegroundNotification(title: String, body: String): Notification {
        val appLabel = resolveAppLabel()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            val channel = NotificationChannel(
                CHANNEL_ID,
                "$appLabel VPN",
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
        val stopIntent = Intent(this, NovaProxyVpnService::class.java).apply {
            action = ACTION_STOP
        }
        val stopPi = PendingIntent.getService(this, 1005, stopIntent, pendingFlags)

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
            "VPN 正在通过 127.0.0.1:$mixedPort 运行"
        } else {
            "VPN active via 127.0.0.1:$mixedPort"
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

    private fun startTunnelOnExecutor(
        requestId: Long,
        expectedEpoch: Long,
        mixedPort: Int,
        ipv6: Boolean,
        mtu: Int,
        dnsServer: String,
        logFilePath: String,
        logLevel: String,
        perAppMode: String,
        perAppPackages: List<String>
    ) {
        fun isSupersededOrStopped(): Boolean =
            controlEpoch.get() != expectedEpoch || (requestId > 0L && requestId < startSeq.get())

        // Ensure any previous native tunnel and TUN fd are cleanly torn down first.
        stopTunnelInternal()
        if (isSupersededOrStopped()) {
            signalStartResult(requestId, "Android VPN startup was cancelled")
            stopSelf()
            return
        }
        synchronized(stateLock) {
            if (isSupersededOrStopped()) {
                signalStartResult(requestId, "Android VPN startup was cancelled")
                stopSelf()
                return
            }
            stopRequested = false
        }

        try {
            val appLabel = resolveAppLabel()
            val captureIpv6ForLeakGuard = ipv6 || Build.VERSION.SDK_INT < Build.VERSION_CODES.S
            val builder = Builder()
                .setSession(appLabel)
                .setMtu(mtu)
                .addAddress("172.19.0.1", 30)
                .addRoute("0.0.0.0", 0)
                .addDnsServer(dnsServer)

            if (captureIpv6ForLeakGuard) {
                builder.addAddress("fdfe:dcba:9876::1", 126)
                builder.addRoute("::", 0)
            }
            if (ipv6 && dnsServer == "172.19.0.2") {
                builder.addDnsServer("fdfe:dcba:9876::2")
            }

            when (perAppMode) {
                "only" -> {
                    val allowed = perAppPackages
                        .asSequence()
                        .map { it.trim() }
                        .filter { it.isNotEmpty() && it != packageName }
                        .distinct()
                        .filter { pkg ->
                            try {
                                packageManager.getPackageInfo(pkg, 0)
                                true
                            } catch (_: Exception) {
                                false
                            }
                        }
                        .toList()
                    if (allowed.isEmpty()) {
                        signalStartResult(
                            requestId,
                            "Per-app proxy is set to 'Only selected apps', but no installed target apps were selected"
                        )
                        stopSelf()
                        return
                    }
                    // Android forbids mixing addAllowedApplication and addDisallowedApplication.
                    // Omitting packageName from the allowlist keeps NovaProxy itself excluded.
                    for (pkg in allowed) {
                        try {
                            builder.addAllowedApplication(pkg)
                        } catch (ex: Exception) {
                            Log.w(TAG, "addAllowedApplication($pkg) failed: ${ex.message}")
                        }
                    }
                }
                "bypass" -> {
                    try {
                        builder.addDisallowedApplication(packageName)
                    } catch (ex: Exception) {
                        Log.w(TAG, "addDisallowedApplication(self) failed: ${ex.message}")
                    }
                    for (pkg in perAppPackages.asSequence().map { it.trim() }.filter { it.isNotEmpty() && it != packageName }.distinct()) {
                        try {
                            builder.addDisallowedApplication(pkg)
                        } catch (_: Exception) {
                            // Ignore uninstalled packages cleanly.
                        }
                    }
                }
                else -> {
                    try {
                        // Exempt NovaProxy and child proxy binaries to eliminate loopback routing loops.
                        builder.addDisallowedApplication(packageName)
                    } catch (ex: Exception) {
                        Log.w(TAG, "addDisallowedApplication failed: ${ex.message}")
                    }
                }
            }

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false)
            }

            val pfd = builder.establish()
            if (pfd == null) {
                Log.e(TAG, "VpnService.Builder.establish() returned null (missing consent)")
                signalStartResult(requestId, "VpnService.Builder.establish() returned null (VPN permission missing or revoked)")
                stopSelf()
                return
            }
            if (isSupersededOrStopped()) {
                try {
                    pfd.close()
                } catch (_: Throwable) {
                }
                signalStartResult(requestId, "Android VPN startup was cancelled")
                stopSelf()
                return
            }

            val sessionId: Long
            synchronized(stateLock) {
                tunInterface = pfd
                activeSessionId += 1
                sessionId = activeSessionId
            }

            val safeLogFilePath = resolveSafeLogFilePath(logFilePath)
            rotateHevLogIfOversized(safeLogFilePath)
            val yamlLogFile = safeLogFilePath.replace("'", "''")

            val tunnelCfg = buildString {
                appendLine("tunnel:")
                appendLine("  mtu: $mtu")
                appendLine("  ipv4: 172.19.0.1")
                if (captureIpv6ForLeakGuard) {
                    appendLine("  ipv6: 'fdfe:dcba:9876::1'")
                }
                appendLine("socks5:")
                appendLine("  port: $mixedPort")
                appendLine("  address: '127.0.0.1'")
                appendLine("  udp: 'udp'")
                appendLine("misc:")
                appendLine("  task-stack-size: 81920")
                appendLine("  connect-timeout: 5000")
                appendLine("  read-write-timeout: 60000")
                appendLine("  log-file: '$yamlLogFile'")
                appendLine("  log-level: '$logLevel'")
            }

            val cfgFile = File(filesDir, "hev-socks5-tunnel.yml")
            cfgFile.writeText(tunnelCfg, Charsets.UTF_8)

            val rawFd = pfd.fd
            Log.i(TAG, "Starting TProxyService on fd=$rawFd port=$mixedPort ipv6=$ipv6 dns=$dnsServer")
            // TProxyStartService is non-blocking: it spawns the native pthread and returns true/false immediately.
            val started = TProxyService.TProxyStartService(cfgFile.absolutePath, rawFd)
            if (!started) {
                Log.e(TAG, "TProxyStartService returned false")
                synchronized(stateLock) {
                    nativeStarted = false
                    isRunningFlag.set(false)
                    activeSessionId += 1
                    try {
                        tunInterface?.close()
                    } catch (_: Throwable) {
                    }
                    tunInterface = null
                }
                signalStartResult(requestId, "TProxyStartService failed to start native tunnel thread")
                stopSelf()
                return
            }

            synchronized(stateLock) {
                nativeStarted = true
                startedAtElapsedMs = SystemClock.elapsedRealtime()
                isRunningFlag.set(true)
            }

            // Brief startup health check: allow native pthread to parse config & initialize event loop,
            // then verify it did not exit immediately due to malformed config or bind failure.
            try {
                Thread.sleep(150)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }

            val stillCurrent = synchronized(stateLock) {
                !stopRequested && activeSessionId == sessionId && !isSupersededOrStopped()
            }
            if (!stillCurrent) {
                stopTunnelInternal()
                signalStartResult(requestId, "Android VPN startup was cancelled")
                stopSelf()
                return
            }

            if (!TProxyService.TProxyIsRunning()) {
                Log.e(TAG, "hev-socks5-tunnel exited immediately after startup")
                stopTunnelInternal()
                signalStartResult(requestId, "hev-socks5-tunnel exited immediately after startup (check hev-socks5-tunnel.log)")
                stopSelf()
                return
            }

            signalStartResult(requestId, null)
            NovaProxyTileService.requestSync(applicationContext)
            startWatchdog(sessionId)
        } catch (ex: Exception) {
            Log.e(TAG, "Failed to start Android VPN tunnel: ${ex.message}", ex)
            signalStartResult(requestId, "Failed to start Android VPN tunnel: ${ex.message}")
            stopTunnelInternal()
            stopSelf()
        }
    }

    private fun startWatchdog(sessionId: Long) {
        val thread = Thread({
            while (true) {
                try {
                    Thread.sleep(500)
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
                    TProxyService.TProxyIsRunning()
                } catch (_: Throwable) {
                    false
                }
                if (!running) {
                    Log.w(TAG, "TProxyService exited unexpectedly; tearing down VpnService to avoid blackhole")
                    vpnExecutor.execute {
                        val shouldNotify = synchronized(stateLock) {
                            !stopRequested && activeSessionId == sessionId
                        }
                        if (shouldNotify) {
                            stopTunnelInternal()
                            onVpnStateLost?.invoke("Android VPN tunnel exited unexpectedly")
                            stopSelf()
                        }
                    }
                    break
                }
            }
        }, "novaproxy-hev-watchdog").apply {
            isDaemon = true
        }
        synchronized(stateLock) {
            watchdogThread?.interrupt()
            watchdogThread = thread
        }
        thread.start()
    }

    private fun stopTunnelAsync(onComplete: (() -> Unit)?) {
        vpnExecutor.execute {
            stopTunnelInternal()
            onComplete?.invoke()
        }
    }

    private fun stopTunnelInternal() {
        val wasNativeStarted: Boolean
        val startedAt: Long
        synchronized(stateLock) {
            stopRequested = true
            isRunningFlag.set(false)
            activeSessionId += 1
            watchdogThread?.interrupt()
            watchdogThread = null
            wasNativeStarted = nativeStarted
            startedAt = startedAtElapsedMs
            nativeStarted = false
        }

        if (wasNativeStarted) {
            try {
                if (TProxyService.TProxyIsRunning()) {
                    val elapsed = SystemClock.elapsedRealtime() - startedAt
                    if (elapsed in 0 until 250L) {
                        try {
                            Thread.sleep(250L - elapsed)
                        } catch (_: InterruptedException) {
                            Thread.currentThread().interrupt()
                        }
                    }
                }
                // Joins the native pthread; must run on vpnExecutor, never on the main UI thread.
                TProxyService.TProxyStopService()
            } catch (t: Throwable) {
                Log.w(TAG, "TProxyStopService threw: ${t.message}")
            }
        }

        val fdToClose = synchronized(stateLock) {
            val pfd = tunInterface
            tunInterface = null
            pfd
        }
        try {
            fdToClose?.close()
        } catch (_: Throwable) {
        }
        NovaProxyTileService.requestSync(applicationContext)
    }

    override fun onRevoke() {
        Log.w(TAG, "VPN permission revoked by OS or another VPN app")
        controlEpoch.incrementAndGet()
        stopRequested = true
        isRunningFlag.set(false)
        failAllPendingStarts("VPN permission revoked by system or another VPN app")
        NovaProxyTileService.resetTrafficMeta()
        val appCtx = applicationContext
        stopTunnelAsync {
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                    stopForeground(STOP_FOREGROUND_REMOVE)
                } else {
                    @Suppress("DEPRECATION")
                    stopForeground(true)
                }
            } catch (_: Throwable) {
            }
            NovaProxyTileService.requestSync(appCtx)
            stopSelf()
        }
        NovaProxyTileService.requestSync(appCtx)
        onVpnStateLost?.invoke("VPN permission revoked by system or another VPN app")
        super.onRevoke()
    }

    override fun onDestroy() {
        if (activeInstance === this) {
            controlEpoch.incrementAndGet()
            activeInstance = null
        }
        stopRequested = true
        isRunningFlag.set(false)
        failAllPendingStarts("Android VpnService destroyed")
        NovaProxyTileService.resetTrafficMeta()
        stopTunnelAsync(null)
        NovaProxyTileService.requestSync(applicationContext)
        super.onDestroy()
    }
}
