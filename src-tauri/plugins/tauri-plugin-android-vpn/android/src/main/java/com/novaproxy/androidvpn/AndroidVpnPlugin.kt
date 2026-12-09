package com.novaproxy.androidvpn

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.provider.Settings
import android.webkit.WebView
import androidx.activity.result.ActivityResult
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import app.tauri.annotation.ActivityCallback
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSArray
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import java.io.File
import java.util.concurrent.TimeUnit

@InvokeArg
class StartVpnArgs {
    var mixedPort: Int = 7890
    var ipv6: Boolean = false
    var mtu: Int = 1500
    var dnsServer: String? = null
    var logFile: String? = null
    var logLevel: String? = null
}

@InvokeArg
class InstallApkArgs {
    var path: String = ""
}

@TauriPlugin
class AndroidVpnPlugin(private val activity: Activity) : Plugin(activity) {

    private val pendingLinksLock = Any()
    private val pendingDeepLinks = mutableListOf<String>()

    private fun isSupportedDeepLink(url: String?): Boolean {
        if (url.isNullOrBlank()) return false
        val lower = url.trim().lowercase()
        return lower.startsWith("novaproxy://") || lower.startsWith("clash://")
    }

    private fun enqueueDeepLink(url: String) {
        val trimmed = url.trim()
        synchronized(pendingLinksLock) {
            if (!pendingDeepLinks.contains(trimmed)) {
                pendingDeepLinks.add(trimmed)
            }
        }
    }

    override fun load(webView: WebView) {
        super.load(webView)
        // C-04: Propagate OS VPN revocation or unexpected tunnel exit back to frontend/Rust
        NovaProxyVpnService.onVpnStateLost = { reason ->
            trigger("vpn-revoked", JSObject().put("reason", reason))
        }
        // C-05: Capture cold-start deep-link intent so frontend can drain it reliably once mounted
        val coldUrl = activity.intent?.dataString
        if (isSupportedDeepLink(coldUrl) && coldUrl != null) {
            enqueueDeepLink(coldUrl)
            trigger("deep-link", JSObject().put("url", coldUrl))
        }
    }

    @Command
    fun takePendingDeepLinks(invoke: Invoke) {
        val drained = synchronized(pendingLinksLock) {
            val copy = pendingDeepLinks.toList()
            pendingDeepLinks.clear()
            copy
        }
        val arr = JSArray()
        for (url in drained) {
            arr.put(url)
        }
        invoke.resolve(JSObject().put("urls", arr))
    }

    @Command
    fun prepareVpn(invoke: Invoke) {
        val prepareIntent = VpnService.prepare(activity)
        if (prepareIntent == null) {
            invoke.resolve(JSObject().put("granted", true))
        } else {
            startActivityForResult(invoke, prepareIntent, "onVpnPermissionResult")
        }
    }

    @ActivityCallback
    fun onVpnPermissionResult(invoke: Invoke, result: ActivityResult) {
        val granted = result.resultCode == Activity.RESULT_OK
        invoke.resolve(JSObject().put("granted", granted))
    }

    @Command
    fun startVpn(invoke: Invoke) {
        try {
            val args = invoke.parseArgs(StartVpnArgs::class.java)
            if (VpnService.prepare(activity) != null) {
                invoke.reject("VPN permission not yet granted; call prepareVpn first")
                return
            }

            val latch = NovaProxyVpnService.prepareStartLatch()
            val svcIntent = Intent(activity, NovaProxyVpnService::class.java).apply {
                action = NovaProxyVpnService.ACTION_START
                putExtra(NovaProxyVpnService.EXTRA_MIXED_PORT, args.mixedPort)
                putExtra(NovaProxyVpnService.EXTRA_IPV6, args.ipv6)
                putExtra(NovaProxyVpnService.EXTRA_MTU, args.mtu)
                args.dnsServer?.let { putExtra(NovaProxyVpnService.EXTRA_DNS_SERVER, it) }
                args.logFile?.let { putExtra(NovaProxyVpnService.EXTRA_LOG_FILE, it) }
                args.logLevel?.let { putExtra(NovaProxyVpnService.EXTRA_LOG_LEVEL, it) }
            }

            ContextCompat.startForegroundService(activity, svcIntent)
            // C-04: Wait on a background thread for VpnService.Builder.establish() result
            Thread({
                try {
                    val completed = latch.await(3, TimeUnit.SECONDS)
                    val err = NovaProxyVpnService.consumeStartError()
                    if (err != null) {
                        invoke.reject(err)
                    } else if (!completed && !NovaProxyVpnService.isRunningFlag.get()) {
                        invoke.reject("Timed out waiting for Android VpnService to establish tunnel")
                    } else {
                        invoke.resolve(JSObject().put("started", true))
                    }
                } catch (ex: Exception) {
                    invoke.reject("Interrupted while waiting for VpnService startup: ${ex.message}")
                }
            }, "novaproxy-vpn-start-wait").start()
        } catch (ex: Exception) {
            invoke.reject("Failed to start VpnService: ${ex.message}")
        }
    }

    @Command
    fun stopVpn(invoke: Invoke) {
        try {
            // C-04: Stop active service instance directly without calling startService() in background
            val stoppedDirect = NovaProxyVpnService.stopActiveInstance()
            if (!stoppedDirect && NovaProxyVpnService.isRunningFlag.get()) {
                val svcIntent = Intent(activity, NovaProxyVpnService::class.java).apply {
                    action = NovaProxyVpnService.ACTION_STOP
                }
                activity.stopService(svcIntent)
            }
            invoke.resolve(JSObject().put("stopped", true))
        } catch (ex: Exception) {
            invoke.reject("Failed to stop VpnService: ${ex.message}")
        }
    }

    @Command
    fun getVpnStatus(invoke: Invoke) {
        val prepared = VpnService.prepare(activity) == null
        val (rx, tx) = NovaProxyVpnService.getTrafficStats()
        val obj = JSObject().apply {
            put("running", NovaProxyVpnService.isRunningFlag.get())
            put("prepared", prepared)
            put("nativeLibDir", activity.applicationInfo.nativeLibraryDir)
            put("rxBytes", rx)
            put("txBytes", tx)
        }
        invoke.resolve(obj)
    }

    @Command
    fun getNativeLibDir(invoke: Invoke) {
        val obj = JSObject().apply {
            put("path", activity.applicationInfo.nativeLibraryDir)
        }
        invoke.resolve(obj)
    }

    @Command
    fun canRequestPackageInstalls(invoke: Invoke) {
        val allowed = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            activity.packageManager.canRequestPackageInstalls()
        } else {
            true
        }
        invoke.resolve(JSObject().put("allowed", allowed))
    }

    @Command
    fun installApk(invoke: Invoke) {
        try {
            val args = invoke.parseArgs(InstallApkArgs::class.java)
            val rawPath = args.path.trim()
            if (rawPath.isEmpty()) {
                invoke.reject("APK file path is required")
                return
            }
            val apkFile = File(rawPath)
            if (!apkFile.isFile || !apkFile.canRead()) {
                invoke.reject("APK file not found or unreadable: $rawPath")
                return
            }
            if (!apkFile.name.lowercase().endsWith(".apk")) {
                invoke.reject("File is not an Android APK: ${apkFile.name}")
                return
            }

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
                !activity.packageManager.canRequestPackageInstalls()
            ) {
                val settingsIntent = Intent(
                    Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                    Uri.parse("package:${activity.packageName}")
                ).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                activity.startActivity(settingsIntent)
                val obj = JSObject().apply {
                    put("status", "permission_required")
                    put(
                        "message",
                        "Please allow 'Install unknown apps' for NovaProxy in system settings, then return and tap Update again."
                    )
                }
                invoke.resolve(obj)
                return
            }

            val authority = "${activity.packageName}.fileprovider"
            val apkUri = FileProvider.getUriForFile(activity, authority, apkFile)
            val installIntent = Intent(Intent.ACTION_VIEW).apply {
                setDataAndType(apkUri, "application/vnd.android.package-archive")
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            activity.startActivity(installIntent)

            val obj = JSObject().apply {
                put("status", "launched")
                put("message", "Android system package installer opened.")
            }
            invoke.resolve(obj)
        } catch (ex: Exception) {
            invoke.reject("Failed to launch Android APK installer: ${ex.message}")
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        val url = intent.dataString ?: return
        if (isSupportedDeepLink(url)) {
            enqueueDeepLink(url)
            trigger("deep-link", JSObject().put("url", url))
        }
    }
}
