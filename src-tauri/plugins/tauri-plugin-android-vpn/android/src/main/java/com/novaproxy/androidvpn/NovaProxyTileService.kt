package com.novaproxy.androidvpn

import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.util.Log

/**
 * Android Quick Settings tile allowing one-tap NovaProxy start/stop from the notification shade.
 */
class NovaProxyTileService : TileService() {

    companion object {
        const val EXTRA_TILE_ACTION = "com.novaproxy.androidvpn.TILE_ACTION"
        const val TILE_ACTION_START = "start"
        const val TILE_ACTION_STOP = "stop"

        private const val TAG = "NovaProxyTileService"
        private const val PREFS_NAME = "novaproxy_tile_prefs"
        private const val KEY_ACTIVE_NODE_NAME = "active_node_name"
        private const val KEY_LAST_ROOT_MODE = "last_root_mode"

        private val pendingLock = Any()
        private var pendingAction: String? = null
        @Volatile
        private var cachedUpBps: Long = 0L
        @Volatile
        private var cachedDownBps: Long = 0L
        @Volatile
        private var cachedSupportsSpeed: Boolean = true

        fun saveTileMeta(
            context: Context,
            activeNodeName: String?,
            rootMode: Boolean?,
            clearBlankNodeName: Boolean = true
        ): Boolean {
            val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            val normalized = activeNodeName?.trim()?.take(48)?.takeIf { it.isNotEmpty() }
            val previous = prefs.getString(KEY_ACTIVE_NODE_NAME, null)?.takeIf { it.isNotBlank() }
            var nameChanged = false
            val editor = prefs.edit()
            if (normalized != null) {
                if (normalized != previous) {
                    editor.putString(KEY_ACTIVE_NODE_NAME, normalized)
                    nameChanged = true
                }
            } else if (clearBlankNodeName && previous != null) {
                editor.remove(KEY_ACTIVE_NODE_NAME)
                nameChanged = true
            }
            if (rootMode != null) {
                editor.putBoolean(KEY_LAST_ROOT_MODE, rootMode)
            }
            editor.apply()
            return nameChanged
        }

        internal fun getSavedActiveNodeName(context: Context): String? {
            val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            return prefs.getString(KEY_ACTIVE_NODE_NAME, null)?.takeIf { it.isNotBlank() }
        }

        internal fun getLastRootMode(context: Context): Boolean {
            val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            return prefs.getBoolean(KEY_LAST_ROOT_MODE, false)
        }

        internal fun saveTrafficMeta(upBps: Long, downBps: Long, supportsSpeed: Boolean) {
            cachedUpBps = upBps.coerceAtLeast(0L)
            cachedDownBps = downBps.coerceAtLeast(0L)
            cachedSupportsSpeed = supportsSpeed
        }

        internal fun resetTrafficMeta() {
            cachedUpBps = 0L
            cachedDownBps = 0L
            cachedSupportsSpeed = true
        }

        internal fun getCachedTraffic(): Triple<Long, Long, Boolean> =
            Triple(cachedUpBps, cachedDownBps, cachedSupportsSpeed)

        internal fun formatRateText(upBps: Long, downBps: Long): String {
            return "↑ ${formatSingleRate(upBps)}  ↓ ${formatSingleRate(downBps)}"
        }

        private fun formatSingleRate(bps: Long): String {
            val safe = bps.coerceAtLeast(0L).toDouble()
            return when {
                safe < 1024.0 -> "${safe.toLong()} B/s"
                safe < 1024.0 * 1024.0 -> String.format(java.util.Locale.US, "%.0f KB/s", safe / 1024.0)
                safe < 1024.0 * 1024.0 * 1024.0 -> String.format(
                    java.util.Locale.US,
                    "%.1f MB/s",
                    safe / (1024.0 * 1024.0)
                )
                else -> String.format(
                    java.util.Locale.US,
                    "%.2f GB/s",
                    safe / (1024.0 * 1024.0 * 1024.0)
                )
            }
        }

        fun consumePendingTileAction(): String? {
            synchronized(pendingLock) {
                val action = pendingAction
                pendingAction = null
                return action
            }
        }

        internal fun setPendingTileAction(action: String) {
            synchronized(pendingLock) {
                pendingAction = action
            }
        }

        fun requestSync(context: Context) {
            val appCtx = context.applicationContext
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                try {
                    requestListeningState(
                        appCtx,
                        ComponentName(appCtx, NovaProxyTileService::class.java)
                    )
                } catch (ex: Exception) {
                    Log.w(TAG, "requestListeningState failed: ${ex.javaClass.simpleName}")
                }
            }
            NovaProxyWidgetProvider.requestUpdate(appCtx, force = true)
        }

        internal fun stopAllActiveTunnelsDirect(appCtx: Context, expected: Pair<Long, Long>) {
            if (currentTunnelRevisions() != expected) return
            val reason = "已通过快捷设置或小组件断开连接"
            val hadVpn = NovaProxyVpnService.isRunningFlag.get() ||
                NovaProxyVpnService.activeInstance != null || NovaProxyVpnService.starts.hasPending()
            val hadRoot = NovaProxyRootService.isRunningFlag.get() ||
                NovaProxyRootService.activeInstance != null ||
                NovaProxyRootService.starts.hasPending() || RootProxyManager.hasStateFiles(appCtx)
            NovaProxyVpnService.stopActiveInstanceAndAwait(3000L, expected.first)
            if (!NovaProxyVpnService.starts.stoppedAfter(expected.first)) return
            val rootStopped = NovaProxyRootService.stopActiveInstanceAndAwait(5000L, expected.second)
            fun stillStopped() = NovaProxyVpnService.starts.stoppedAfter(expected.first) &&
                NovaProxyRootService.starts.stoppedAfter(expected.second)
            if (!stillStopped()) return
            if (hadRoot && rootStopped && RootProxyManager.hasStateFiles(appCtx)) {
                RootProxyManager.teardown(appCtx)
            }
            if (!stillStopped()) return
            resetTrafficMeta()
            // Ensure Rust CoreManager stops too even when WebView was Doze-frozen during the 3.5s watchdog.
            if (hadVpn || hadRoot) {
                setPendingTileAction(TILE_ACTION_STOP)
                if (hadRoot) {
                    NovaProxyRootService.onRootStateLost?.invoke(reason)
                } else {
                    NovaProxyVpnService.onVpnStateLost?.invoke(reason)
                }
            }
        }

        internal fun currentTunnelRevisions(): Pair<Long, Long> =
            NovaProxyVpnService.starts.revision to NovaProxyRootService.starts.revision

        internal fun isProxyRunning(): Boolean {
            return NovaProxyVpnService.isRunningFlag.get() ||
                NovaProxyRootService.isRunningFlag.get()
        }
    }

    private fun isZhLocale(): Boolean {
        val lang = resources.configuration.locales.get(0)?.language ?: ""
        return lang.startsWith("zh", ignoreCase = true)
    }

    private fun updateTileUi(state: Int, subtitleText: String?) {
        val tile = qsTile ?: return
        tile.state = state
        tile.label = "NovaProxy"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = subtitleText
        }
        tile.updateTile()
    }

    private fun syncTileWithRuntime() {
        val running = isProxyRunning()
        val prefs = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val nodeName = prefs.getString(KEY_ACTIVE_NODE_NAME, null)?.takeIf { it.isNotBlank() }
        val zh = isZhLocale()
        if (running) {
            val sub = nodeName ?: if (zh) "已连接" else "Connected"
            updateTileUi(Tile.STATE_ACTIVE, sub)
        } else {
            updateTileUi(Tile.STATE_INACTIVE, if (zh) "未连接" else "Off")
        }
    }

    override fun onStartListening() {
        super.onStartListening()
        syncTileWithRuntime()
    }

    override fun onTileAdded() {
        super.onTileAdded()
        syncTileWithRuntime()
    }

    override fun onClick() {
        super.onClick()
        val zh = isZhLocale()
        if (isProxyRunning()) {
            updateTileUi(Tile.STATE_UNAVAILABLE, if (zh) "正在断开…" else "Stopping…")
            val expectedRevisions = currentTunnelRevisions()
            val dispatched = AndroidVpnPlugin.dispatchTileToggle(TILE_ACTION_STOP)
            val appCtx = applicationContext
            if (dispatched) {
                // Watchdog fallback: if WebView is frozen/killed, tear down tunnel directly after 3.5s
                // only if no newer start/stop transition superseded this request.
                Thread({
                    try {
                        Thread.sleep(3500L)
                    } catch (_: InterruptedException) {
                        return@Thread
                    }
                    if (currentTunnelRevisions() == expectedRevisions && isProxyRunning()) {
                        stopAllActiveTunnelsDirect(appCtx, expectedRevisions)
                        requestSync(appCtx)
                    }
                }, "novaproxy-tile-stop-guard").apply { isDaemon = true }.start()
            } else {
                Thread({
                    stopAllActiveTunnelsDirect(appCtx, expectedRevisions)
                    requestSync(appCtx)
                }, "novaproxy-tile-stop-direct").apply { isDaemon = true }.start()
            }
            return
        }

        val prefs = getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val lastRootMode = prefs.getBoolean(KEY_LAST_ROOT_MODE, false)
        val vpnPrepared = VpnService.prepare(this) == null

        if (AndroidVpnPlugin.isAlive() && (vpnPrepared || lastRootMode)) {
            updateTileUi(Tile.STATE_UNAVAILABLE, if (zh) "正在连接…" else "Connecting…")
            if (AndroidVpnPlugin.dispatchTileToggle(TILE_ACTION_START)) {
                return
            }
        }

        setPendingTileAction(TILE_ACTION_START)
        val launchIntent = packageManager.getLaunchIntentForPackage(packageName)?.apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP)
            putExtra(EXTRA_TILE_ACTION, TILE_ACTION_START)
        } ?: return

        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                val flags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
                val pi = PendingIntent.getActivity(this, 1009, launchIntent, flags)
                startActivityAndCollapse(pi)
            } else {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(launchIntent)
            }
        } catch (ex: Exception) {
            Log.w(TAG, "Failed to launch NovaProxy from QS tile: ${ex.javaClass.simpleName}")
            syncTileWithRuntime()
        }
    }
}
