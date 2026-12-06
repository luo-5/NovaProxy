package com.novaproxy.androidvpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import hev.htproxy.TProxyService
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicBoolean

class NovaProxyVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.novaproxy.androidvpn.START"
        const val ACTION_STOP = "com.novaproxy.androidvpn.STOP"
        const val EXTRA_MIXED_PORT = "mixed_port"
        const val EXTRA_IPV6 = "ipv6"
        const val EXTRA_MTU = "mtu"
        const val EXTRA_DNS_SERVER = "dns_server"
        const val EXTRA_LOG_FILE = "log_file"
        const val EXTRA_LOG_LEVEL = "log_level"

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

        val isRunningFlag = AtomicBoolean(false)
        @Volatile
        var activeInstance: NovaProxyVpnService? = null
        @Volatile
        var onVpnStateLost: ((String) -> Unit)? = null
        @Volatile
        private var startResultLatch: CountDownLatch? = null
        @Volatile
        private var startResultError: String? = null

        fun prepareStartLatch(): CountDownLatch {
            startResultError = null
            val latch = CountDownLatch(1)
            startResultLatch = latch
            return latch
        }

        fun consumeStartError(): String? = startResultError

        private fun signalStartResult(error: String?) {
            startResultError = error
            startResultLatch?.countDown()
        }

        /**
         * Stops the active VpnService instance directly without calling `Context.startService`,
         * preventing `IllegalStateException` / `BackgroundServiceStartNotAllowedException` on Android 8+.
         */
        fun stopActiveInstance(): Boolean {
            val inst = activeInstance ?: return false
            inst.stopTunnel()
            inst.stopSelf()
            return true
        }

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

    private val tunnelLock = Any()
    @Volatile
    private var stopRequested = false
    private var tunInterface: ParcelFileDescriptor? = null
    private var tunnelThread: Thread? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        activeInstance = this
        // Never restart with a null intent after LMK kills the app + libsingbox.so,
        // otherwise a zombie TUN interface blackholes device-wide traffic.
        if (intent == null || intent.action != ACTION_START) {
            stopTunnel()
            stopSelf()
            return START_NOT_STICKY
        }

        val mixedPort = intent.getIntExtra(EXTRA_MIXED_PORT, 7890)
        val ipv6 = intent.getBooleanExtra(EXTRA_IPV6, false)
        val mtu = intent.getIntExtra(EXTRA_MTU, 1500)
        val dnsServer = intent.getStringExtra(EXTRA_DNS_SERVER) ?: "1.1.1.1"
        val logFile = intent.getStringExtra(EXTRA_LOG_FILE)
            ?: File(filesDir, "logs/hev-tunnel.log").absolutePath
        val logLevel = normalizeLogLevel(intent.getStringExtra(EXTRA_LOG_LEVEL))

        promoteForeground(mixedPort)
        startTunnel(mixedPort, ipv6, mtu, dnsServer, logFile, logLevel)
        return START_NOT_STICKY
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

    private fun promoteForeground(mixedPort: Int) {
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

        val launchIntent = packageManager.getLaunchIntentForPackage(packageName)
        val pendingFlags = PendingIntent.FLAG_UPDATE_CURRENT or
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) PendingIntent.FLAG_IMMUTABLE else 0
        val contentIntent = launchIntent?.let {
            PendingIntent.getActivity(this, 0, it, pendingFlags)
        }

        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }

        val iconRes = if (applicationInfo.icon != 0) {
            applicationInfo.icon
        } else {
            android.R.drawable.sym_def_app_icon
        }
        builder.setContentTitle(appLabel)
            .setContentText("VPN active via 127.0.0.1:$mixedPort")
            .setSmallIcon(iconRes)
            .setOngoing(true)
        if (contentIntent != null) {
            builder.setContentIntent(contentIntent)
        }

        val notification = builder.build()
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

    private fun startTunnel(
        mixedPort: Int,
        ipv6: Boolean,
        mtu: Int,
        dnsServer: String,
        logFilePath: String,
        logLevel: String
    ) {
        synchronized(tunnelLock) {
            stopTunnelLocked()
            stopRequested = false

            try {
                val appLabel = resolveAppLabel()
                val builder = Builder()
                    .setSession(appLabel)
                    .setMtu(mtu)
                    .addAddress("172.19.0.1", 30)
                    .addRoute("0.0.0.0", 0)
                    .addDnsServer(dnsServer)

                if (ipv6) {
                    builder.addAddress("fdfe:dcba:9876::1", 126)
                    builder.addRoute("::", 0)
                }

                try {
                    // Exempt NovaProxy and child proxy binaries to eliminate loopback routing loops.
                    builder.addDisallowedApplication(packageName)
                } catch (ex: Exception) {
                    Log.w(TAG, "addDisallowedApplication failed: ${ex.message}")
                }

                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    builder.setMetered(false)
                }

                val pfd = builder.establish()
                if (pfd == null) {
                    Log.e(TAG, "VpnService.Builder.establish() returned null (missing consent)")
                    signalStartResult("VpnService.Builder.establish() returned null (VPN permission missing or revoked)")
                    stopSelf()
                    return
                }
                tunInterface = pfd

                rotateHevLogIfOversized(logFilePath)

                val tunnelCfg = buildString {
                    appendLine("tunnel:")
                    appendLine("  mtu: $mtu")
                    appendLine("  ipv4: 172.19.0.1")
                    if (ipv6) {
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
                    appendLine("  log-file: '$logFilePath'")
                    appendLine("  log-level: '$logLevel'")
                }

                val cfgFile = File(filesDir, "hev-socks5-tunnel.yml")
                cfgFile.writeText(tunnelCfg, Charsets.UTF_8)

                val rawFd = pfd.fd
                isRunningFlag.set(true)

                var workerRef: Thread? = null
                val worker = Thread({
                    try {
                        Log.i(TAG, "Starting TProxyService on fd=$rawFd port=$mixedPort ipv6=$ipv6 dns=$dnsServer")
                        TProxyService.TProxyStartService(cfgFile.absolutePath, rawFd)
                    } catch (t: Throwable) {
                        Log.e(TAG, "TProxyService failed: ${t.message}", t)
                    } finally {
                        var unexpectedExit = false
                        synchronized(tunnelLock) {
                            if (tunnelThread === workerRef) {
                                isRunningFlag.set(false)
                                tunnelThread = null
                                if (!stopRequested) {
                                    unexpectedExit = true
                                    try {
                                        tunInterface?.close()
                                    } catch (_: Throwable) {
                                    }
                                    tunInterface = null
                                }
                            }
                        }
                        if (unexpectedExit) {
                            Log.w(TAG, "TProxyService exited unexpectedly; tearing down VpnService to avoid blackhole")
                            onVpnStateLost?.invoke("Android VPN tunnel exited unexpectedly")
                            stopSelf()
                        }
                    }
                }, "novaproxy-hev-tunnel")
                workerRef = worker
                worker.isDaemon = true
                tunnelThread = worker
                worker.start()
                signalStartResult(null)
            } catch (ex: Exception) {
                Log.e(TAG, "Failed to start Android VPN tunnel: ${ex.message}", ex)
                signalStartResult("Failed to start Android VPN tunnel: ${ex.message}")
                stopTunnelLocked()
                stopSelf()
            }
        }
    }

    private fun stopTunnel() {
        synchronized(tunnelLock) {
            stopTunnelLocked()
        }
    }

    private fun stopTunnelLocked() {
        stopRequested = true
        isRunningFlag.set(false)
        val prevThread = tunnelThread
        // Unconditionally signal TProxyStopService before joining the native thread
        // so native hev-socks5-tunnel global state tears down cleanly before closing tunInterface.
        try {
            TProxyService.TProxyStopService()
        } catch (_: Throwable) {
        }
        if (prevThread != null && prevThread !== Thread.currentThread()) {
            try {
                prevThread.join(2000)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
        }
        try {
            tunInterface?.close()
        } catch (_: Throwable) {
        }
        tunInterface = null
        if (tunnelThread === prevThread) {
            tunnelThread = null
        }
    }

    override fun onRevoke() {
        Log.w(TAG, "VPN permission revoked by OS or another VPN app")
        stopTunnel()
        onVpnStateLost?.invoke("VPN permission revoked by system or another VPN app")
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopTunnel()
        if (activeInstance === this) {
            activeInstance = null
        }
        super.onDestroy()
    }
}
