package com.novaproxy.androidvpn

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.PowerManager
import android.os.SystemClock
import android.util.Log
import android.widget.RemoteViews
import java.util.concurrent.atomic.AtomicLong

/**
 * Home-screen AppWidget for NovaProxy showing connection state, active node,
 * throttled live traffic speed, and a one-tap toggle reusing TileService flow.
 */
class NovaProxyWidgetProvider : AppWidgetProvider() {

    companion object {
        const val ACTION_WIDGET_TOGGLE = "com.novaproxy.androidvpn.ACTION_WIDGET_TOGGLE"

        private const val TAG = "NovaProxyWidget"
        private const val MIN_UPDATE_INTERVAL_MS = 1500L

        private val lastUpdateMs = AtomicLong(0L)
        @Volatile
        private var lastRenderedKey: String = ""

        fun requestUpdate(context: Context, force: Boolean = false, overrideSubtitle: String? = null) {
            val appCtx = context.applicationContext
            val manager = AppWidgetManager.getInstance(appCtx)
            val component = ComponentName(appCtx, NovaProxyWidgetProvider::class.java)
            val ids = try {
                manager.getAppWidgetIds(component)
            } catch (_: Exception) {
                return
            }
            if (ids.isEmpty()) {
                return
            }

            if (!force && overrideSubtitle == null) {
                val pm = appCtx.getSystemService(Context.POWER_SERVICE) as? PowerManager
                if (pm != null && !pm.isInteractive) {
                    return
                }
                val now = SystemClock.elapsedRealtime()
                val prev = lastUpdateMs.get()
                if (now - prev in 0L until MIN_UPDATE_INTERVAL_MS) {
                    return
                }
            }

            val running = NovaProxyTileService.isProxyRunning()
            val nodeName = NovaProxyTileService.getSavedActiveNodeName(appCtx)
            val (upBps, downBps, supportsSpeed) = NovaProxyTileService.getCachedTraffic()
            val zh = isZhLocale(appCtx)

            val title = if (running && !nodeName.isNullOrBlank()) {
                nodeName
            } else {
                "NovaProxy"
            }
            val subtitle = overrideSubtitle ?: if (running) {
                if (supportsSpeed) {
                    NovaProxyTileService.formatRateText(upBps, downBps)
                } else {
                    if (zh) "已连接" else "Connected"
                }
            } else {
                if (zh) "未连接" else "Off"
            }

            val renderKey = "$running|$title|$subtitle"
            if (!force && overrideSubtitle == null && renderKey == lastRenderedKey) {
                return
            }
            lastRenderedKey = renderKey
            lastUpdateMs.set(SystemClock.elapsedRealtime())

            val views = buildRemoteViews(appCtx, running, title, subtitle)
            for (id in ids) {
                try {
                    manager.updateAppWidget(id, views)
                } catch (ex: Exception) {
                    Log.w(TAG, "updateAppWidget failed: ${ex.javaClass.simpleName}")
                }
            }
        }

        private fun isZhLocale(context: Context): Boolean {
            val lang = context.resources.configuration.locales.get(0)?.language ?: ""
            return lang.startsWith("zh", ignoreCase = true)
        }

        private fun buildRemoteViews(
            context: Context,
            running: Boolean,
            title: String,
            subtitle: String
        ): RemoteViews {
            val views = RemoteViews(context.packageName, R.layout.widget_novaproxy)
            views.setTextViewText(R.id.widget_title, title)
            views.setTextViewText(R.id.widget_subtitle, subtitle)
            views.setImageViewResource(
                R.id.widget_status_dot,
                if (running) R.drawable.widget_status_dot_on else R.drawable.widget_status_dot_off
            )
            views.setInt(
                R.id.widget_toggle_button,
                "setBackgroundResource",
                if (running) R.drawable.widget_toggle_bg_on else R.drawable.widget_toggle_bg_off
            )

            val launchFlags = PendingIntent.FLAG_UPDATE_CURRENT or
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) PendingIntent.FLAG_IMMUTABLE else 0

            val launchIntent = context.packageManager.getLaunchIntentForPackage(context.packageName)?.apply {
                addFlags(
                    Intent.FLAG_ACTIVITY_NEW_TASK or
                        Intent.FLAG_ACTIVITY_SINGLE_TOP or
                        Intent.FLAG_ACTIVITY_CLEAR_TOP
                )
            }
            if (launchIntent != null) {
                val infoPi = PendingIntent.getActivity(context, 1020, launchIntent, launchFlags)
                views.setOnClickPendingIntent(R.id.widget_info_area, infoPi)
            }

            // Use PendingIntent.getActivity targeting a transparent non-exported trampoline
            // Activity so cold-launching MainActivity on Android 10-15 always carries the
            // launcher tap BAL exemption instead of being silently blocked from a BroadcastReceiver.
            val toggleIntent = Intent(context, NovaProxyWidgetToggleActivity::class.java).apply {
                action = ACTION_WIDGET_TOGGLE
                `package` = context.packageName
                addFlags(
                    Intent.FLAG_ACTIVITY_NEW_TASK or
                        Intent.FLAG_ACTIVITY_NO_ANIMATION or
                        Intent.FLAG_ACTIVITY_EXCLUDE_FROM_RECENTS
                )
            }
            val togglePi = PendingIntent.getActivity(context, 1021, toggleIntent, launchFlags)
            views.setOnClickPendingIntent(R.id.widget_toggle_button, togglePi)
            return views
        }

        internal fun dispatchStopAsync(appCtx: Context, zh: Boolean, onFinished: (() -> Unit)? = null) {
            requestUpdate(
                appCtx,
                force = true,
                overrideSubtitle = if (zh) "正在断开…" else "Stopping…"
            )
            val expectedRevisions = NovaProxyTileService.currentTunnelRevisions()
            val dispatched = AndroidVpnPlugin.dispatchTileToggle(NovaProxyTileService.TILE_ACTION_STOP)
            Thread({
                try {
                    if (dispatched) {
                        try {
                            Thread.sleep(3500L)
                        } catch (_: InterruptedException) {
                            return@Thread
                        }
                        if (NovaProxyTileService.currentTunnelRevisions() == expectedRevisions &&
                            NovaProxyTileService.isProxyRunning()
                        ) {
                            NovaProxyTileService.stopAllActiveTunnelsDirect(appCtx, expectedRevisions)
                        }
                    } else {
                        NovaProxyTileService.stopAllActiveTunnelsDirect(appCtx, expectedRevisions)
                    }
                    NovaProxyTileService.requestSync(appCtx)
                } finally {
                    onFinished?.invoke()
                }
            }, "novaproxy-widget-stop").apply { isDaemon = true }.start()
        }
    }

    override fun onUpdate(
        context: Context,
        appWidgetManager: AppWidgetManager,
        appWidgetIds: IntArray
    ) {
        super.onUpdate(context, appWidgetManager, appWidgetIds)
        requestUpdate(context, force = true)
    }

    override fun onEnabled(context: Context) {
        super.onEnabled(context)
        requestUpdate(context, force = true)
    }
}

/**
 * Transparent, non-exported Activity trampoline launched directly by the AppWidget's
 * PendingIntent.getActivity() so Android 10-15 Background Activity Launch (BAL) restrictions
 * never silently drop cold-start connections from the home-screen widget.
 */
class NovaProxyWidgetToggleActivity : android.app.Activity() {

    override fun onCreate(savedInstanceState: android.os.Bundle?) {
        super.onCreate(savedInstanceState)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            overrideActivityTransition(OVERRIDE_TRANSITION_OPEN, 0, 0)
        } else {
            @Suppress("DEPRECATION")
            overridePendingTransition(0, 0)
        }

        val appCtx = applicationContext
        val zh = (appCtx.resources.configuration.locales.get(0)?.language ?: "")
            .startsWith("zh", ignoreCase = true)

        try {
            val running = NovaProxyTileService.isProxyRunning()
            if (!NovaProxyTileService.actions.acceptTap(running, SystemClock.elapsedRealtime())) return
            if (running) {
                NovaProxyWidgetProvider.dispatchStopAsync(appCtx, zh)
                return
            }

            val lastRootMode = NovaProxyTileService.getLastRootMode(appCtx)
            val vpnPrepared = VpnService.prepare(appCtx) == null
            if (AndroidVpnPlugin.isAlive() && (vpnPrepared || lastRootMode)) {
                NovaProxyWidgetProvider.requestUpdate(
                    appCtx,
                    force = true,
                    overrideSubtitle = if (zh) "正在连接…" else "Connecting…"
                )
                if (AndroidVpnPlugin.dispatchTileToggle(NovaProxyTileService.TILE_ACTION_START)) {
                    return
                }
            }

            val launchIntent = packageManager.getLaunchIntentForPackage(packageName)?.apply {
                addFlags(
                    Intent.FLAG_ACTIVITY_NEW_TASK or
                        Intent.FLAG_ACTIVITY_SINGLE_TOP or
                        Intent.FLAG_ACTIVITY_CLEAR_TOP
                )
                putExtra(NovaProxyTileService.EXTRA_TILE_ACTION, NovaProxyTileService.TILE_ACTION_START)
            }
            if (launchIntent != null) {
                NovaProxyTileService.actions.launch(NovaProxyTileService.TILE_ACTION_START) {
                    startActivity(launchIntent)
                }
            } else {
                NovaProxyWidgetProvider.requestUpdate(appCtx, force = true)
            }
        } catch (ex: Exception) {
            Log.w("NovaProxyWidget", "Widget toggle activity failed: ${ex.javaClass.simpleName}")
            NovaProxyWidgetProvider.requestUpdate(appCtx, force = true)
        } finally {
            finish()
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                overrideActivityTransition(OVERRIDE_TRANSITION_CLOSE, 0, 0)
            } else {
                @Suppress("DEPRECATION")
                overridePendingTransition(0, 0)
            }
        }
    }
}

/**
 * Legacy non-exported receiver kept for previously pinned AppWidget instances until refreshed.
 * Never calls startActivity() directly from background broadcast context (Android 10-15 BAL);
 * instead refreshes widget RemoteViews to bind the BAL-compliant PendingIntent.getActivity().
 */
class NovaProxyWidgetActionReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action != NovaProxyWidgetProvider.ACTION_WIDGET_TOGGLE) {
            return
        }
        val appCtx = context.applicationContext
        val zh = (appCtx.resources.configuration.locales.get(0)?.language ?: "")
            .startsWith("zh", ignoreCase = true)

        val running = NovaProxyTileService.isProxyRunning()
        if (!NovaProxyTileService.actions.acceptTap(running, SystemClock.elapsedRealtime())) return
        if (running) {
            val pendingResult = goAsync()
            NovaProxyWidgetProvider.dispatchStopAsync(appCtx, zh) {
                pendingResult.finish()
            }
            return
        }

        val lastRootMode = NovaProxyTileService.getLastRootMode(appCtx)
        val vpnPrepared = VpnService.prepare(appCtx) == null
        if (AndroidVpnPlugin.isAlive() && (vpnPrepared || lastRootMode)) {
            NovaProxyWidgetProvider.requestUpdate(
                appCtx,
                force = true,
                overrideSubtitle = if (zh) "正在连接…" else "Connecting…"
            )
            if (AndroidVpnPlugin.dispatchTileToggle(NovaProxyTileService.TILE_ACTION_START)) {
                return
            }
        }

        // Refresh the widget to upgrade its PendingIntent to NovaProxyWidgetToggleActivity.
        NovaProxyWidgetProvider.requestUpdate(appCtx, force = true)
    }
}
