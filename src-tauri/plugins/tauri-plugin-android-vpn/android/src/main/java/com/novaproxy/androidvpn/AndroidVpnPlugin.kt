package com.novaproxy.androidvpn

import android.Manifest
import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.provider.Settings
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.webkit.WebView
import androidx.activity.result.ActivityResult
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import app.tauri.annotation.ActivityCallback
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.Permission
import app.tauri.annotation.PermissionCallback
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSArray
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.GlobalHistogramBinarizer
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanIntentResult
import com.journeyapps.barcodescanner.ScanOptions
import java.io.File
import java.security.KeyStore
import java.security.SecureRandom
import java.util.EnumMap
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

@InvokeArg
class StartVpnArgs {
    var mixedPort: Int = 7890
    var ipv6: Boolean = false
    var mtu: Int = 1500
    var dnsServer: String? = null
    var logFile: String? = null
    var logLevel: String? = null
    var rootMode: Boolean = false
    var perAppMode: String? = null
    var perAppPackages: List<String> = emptyList()
    var activeNodeName: String? = null
}

@InvokeArg
class UpdateTileArgs {
    var activeNodeName: String? = null
}

@InvokeArg
class UpdateTrafficNotificationArgs {
    var activeNodeName: String? = null
    var upBps: Long = 0L
    var downBps: Long = 0L
    var supportsSpeed: Boolean = true
    var preserveRates: Boolean = false
}

@InvokeArg
class CheckRootArgs {
    var forceRefresh: Boolean = false
}

@InvokeArg
class InstallApkArgs {
    var path: String = ""
}

@InvokeArg
class WriteClipboardArgs {
    var text: String = ""
}

@TauriPlugin(
    permissions = [
        Permission(strings = [Manifest.permission.CAMERA], alias = "camera")
    ]
)
class AndroidVpnPlugin(private val activity: Activity) : Plugin(activity) {

    private val pendingLinksLock = Any()
    private val pendingDeepLinks = mutableListOf<String>()
    private val masterKeyLock = Any()

    companion object {
        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val MASTER_KEY_ALIAS = "novaproxy_db_master_key_v1"
        private const val CRYPTO_PREFS_NAME = "novaproxy_crypto_prefs"
        private const val PREF_WRAPPED_KEY = "wrapped_key_b64"
        private const val PREF_WRAPPED_IV = "wrapped_iv_b64"
        private const val MASTER_KEY_LEN_BYTES = 32
        private const val GCM_TAG_LEN_BITS = 128

        @Volatile
        private var activePluginRef: java.lang.ref.WeakReference<AndroidVpnPlugin>? = null

        fun isAlive(): Boolean = activePluginRef?.get() != null

        fun dispatchTileToggle(action: String): Boolean {
            val plugin = activePluginRef?.get() ?: return false
            return try {
                plugin.trigger("tile-toggle", JSObject().put("action", action))
                true
            } catch (_: Throwable) {
                false
            }
        }
    }

    private fun getOrCreateKeystoreWrappingKey(): SecretKey {
        val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        val existing = keyStore.getKey(MASTER_KEY_ALIAS, null) as? SecretKey
        if (existing != null) {
            return existing
        }
        val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        val spec = KeyGenParameterSpec.Builder(
            MASTER_KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        keyGen.init(spec)
        return keyGen.generateKey()
    }

    @Command
    fun getOrCreateMasterKey(invoke: Invoke) {
        synchronized(masterKeyLock) {
            var rawKey: ByteArray? = null
            try {
                val prefs = activity.getSharedPreferences(CRYPTO_PREFS_NAME, Context.MODE_PRIVATE)
                val wrappedB64 = prefs.getString(PREF_WRAPPED_KEY, null)
                val ivB64 = prefs.getString(PREF_WRAPPED_IV, null)
                val wrappingKey = getOrCreateKeystoreWrappingKey()

                val keyBytes: ByteArray = if (wrappedB64 != null && ivB64 != null) {
                    val wrapped = Base64.decode(wrappedB64, Base64.NO_WRAP)
                    val iv = Base64.decode(ivB64, Base64.NO_WRAP)
                    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                    cipher.init(Cipher.DECRYPT_MODE, wrappingKey, GCMParameterSpec(GCM_TAG_LEN_BITS, iv))
                    val decrypted = cipher.doFinal(wrapped)
                    if (decrypted.size != MASTER_KEY_LEN_BYTES) {
                        decrypted.fill(0)
                        invoke.reject("Unwrapped AndroidKeyStore master key has invalid length")
                        return
                    }
                    decrypted
                } else if (wrappedB64 == null && ivB64 == null) {
                    val generated = ByteArray(MASTER_KEY_LEN_BYTES)
                    SecureRandom().nextBytes(generated)
                    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                    cipher.init(Cipher.ENCRYPT_MODE, wrappingKey)
                    val wrapped = cipher.doFinal(generated)
                    val iv = cipher.iv
                    val committed = prefs.edit()
                        .putString(PREF_WRAPPED_KEY, Base64.encodeToString(wrapped, Base64.NO_WRAP))
                        .putString(PREF_WRAPPED_IV, Base64.encodeToString(iv, Base64.NO_WRAP))
                        .commit()
                    if (!committed) {
                        generated.fill(0)
                        invoke.reject("Failed to persist AndroidKeyStore-wrapped master key")
                        return
                    }
                    generated
                } else {
                    invoke.reject("Corrupted AndroidKeyStore master key preferences state")
                    return
                }
                rawKey = keyBytes
                invoke.resolve(JSObject().put("keyBase64", Base64.encodeToString(keyBytes, Base64.NO_WRAP)))
            } catch (ex: Exception) {
                invoke.reject("Failed to access AndroidKeyStore master key: ${ex.message}")
            } finally {
                rawKey?.fill(0)
            }
        }
    }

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
        // C-04 / M-36: Propagate OS VPN revocation via WeakReference so companion static
        // callback never pins a destroyed Activity/WebView across lifecycle transitions.
        val selfRef = java.lang.ref.WeakReference(this)
        activePluginRef = selfRef
        NovaProxyVpnService.onVpnStateLost = { reason ->
            selfRef.get()?.trigger("vpn-revoked", JSObject().put("reason", reason))
        }
        NovaProxyRootService.onRootStateLost = { reason ->
            selfRef.get()?.trigger("vpn-revoked", JSObject().put("reason", reason))
        }
        // Self-heal any orphaned Root TUN bridge / iptables rules left behind by a prior crash,
        // force-stop, or upgrade from an older build when no Root service is currently active.
        if (!NovaProxyRootService.isRunningFlag.get() &&
            NovaProxyRootService.activeInstance == null &&
            !NovaProxyRootService.starts.hasPending() &&
            RootProxyManager.hasStateFiles(activity)
        ) {
            val guard = NovaProxyRootService.starts.revision
            if (NovaProxyRootService.starts.stop("清理残留的 Root 隧道规则", guard)) {
                val appCtx = activity.applicationContext
                Thread({
                    NovaProxyRootService.cleanupAfterStop(appCtx, guard)
                }, "novaproxy-root-orphan-cleanup").apply {
                    isDaemon = true
                    start()
                }
            }
        }
        // Capture cold-start Quick Settings tile intent or companion slot.
        val intentTileAction = activity.intent?.getStringExtra(NovaProxyTileService.EXTRA_TILE_ACTION)
        if (intentTileAction != null) {
            activity.intent?.removeExtra(NovaProxyTileService.EXTRA_TILE_ACTION)
        }
        if (intentTileAction == NovaProxyTileService.TILE_ACTION_START ||
            intentTileAction == NovaProxyTileService.TILE_ACTION_STOP
        ) {
            NovaProxyTileService.actions.restoreIfEmpty(intentTileAction)
        }
        // C-05: Capture cold-start deep-link intent so frontend drains it once via takePendingDeepLinks
        // without double-firing alongside the warm `deep-link` event listener (NP-P1-06).
        val coldUrl = activity.intent?.dataString
        if (isSupportedDeepLink(coldUrl) && coldUrl != null) {
            enqueueDeepLink(coldUrl)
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

    private fun stopVpnServiceSync(guard: Long): Boolean {
        return NovaProxyVpnService.stopActiveInstanceAndAwait(3500L, guard)
    }

    private fun shouldStopRootService(): Boolean {
        return NovaProxyRootService.isRunningFlag.get() ||
            NovaProxyRootService.activeInstance != null ||
            RootProxyManager.hasStateFiles(activity)
    }

    private fun stopRootServiceSync(guard: Long): Boolean {
        // A timeout leaves teardown queued on the service executor. Never race it
        // with a second teardown or report that the handoff has completed.
        if (!NovaProxyRootService.stopActiveInstanceAndAwait(6000L, guard)) return false
        return NovaProxyRootService.cleanupAfterStop(activity, guard) &&
            !NovaProxyRootService.isRunningFlag.get()
    }

    @Command
    fun startVpn(invoke: Invoke) {
        try {
            val args = invoke.parseArgs(StartVpnArgs::class.java)
            NovaProxyTileService.saveTileMeta(activity, args.activeNodeName, args.rootMode)
            val perAppMode = args.perAppMode?.trim()?.lowercase() ?: "all"
            val perAppList = ArrayList(args.perAppPackages)
            if (args.rootMode) {
                val vpnGuard = NovaProxyVpnService.starts.reserveStop("正在切换至 Root 模式")
                val launch = NovaProxyRootService.starts.reserveLaunch()
                Thread({
                    val starts = NovaProxyRootService.starts
                    var dispatched: TunnelStarts.Request? = null
                    try {
                        if (NovaProxyVpnService.isRunningFlag.get() || NovaProxyVpnService.activeInstance != null) {
                            if (!stopVpnServiceSync(vpnGuard)) {
                                invoke.reject("原 VPN 未能停止，已取消切换至 Root 模式")
                                return@Thread
                            }
                        }
                        if (!RootManager.isRootAvailable(true)) {
                            invoke.reject("Root 权限不可用或已被超级用户管理器拒绝")
                            return@Thread
                        }
                        val req = starts.prepare(launch)
                        dispatched = req
                        val svcIntent = Intent(activity, NovaProxyRootService::class.java).apply {
                            action = NovaProxyRootService.ACTION_START
                            putExtra(NovaProxyRootService.EXTRA_START_REQUEST_ID, req.requestId)
                            putExtra(NovaProxyRootService.EXTRA_CONTROL_EPOCH, req.expectedEpoch)
                            putExtra(NovaProxyRootService.EXTRA_MIXED_PORT, args.mixedPort)
                            putExtra(NovaProxyRootService.EXTRA_IPV6, args.ipv6)
                            putExtra(NovaProxyRootService.EXTRA_MTU, args.mtu)
                            args.logLevel?.let { putExtra(NovaProxyRootService.EXTRA_LOG_LEVEL, it) }
                            putExtra(NovaProxyRootService.EXTRA_PER_APP_MODE, perAppMode)
                            putStringArrayListExtra(NovaProxyRootService.EXTRA_PER_APP_PACKAGES, perAppList)
                        }
                        ContextCompat.startForegroundService(activity, svcIntent)
                        val err = starts.await(req, 25)
                        if (err != null) {
                            invoke.reject(err)
                        } else {
                            NovaProxyTileService.actions.acknowledge(NovaProxyTileService.TILE_ACTION_START)
                            invoke.resolve(JSObject().put("started", true))
                        }
                    } catch (ex: Exception) {
                        dispatched?.let { starts.complete(it.requestId, "Root 隧道启动失败") }
                        invoke.reject(TunnelFailure.describe(ex, "Root 隧道服务启动失败"))
                    }
                }, "novaproxy-root-start-wait").start()
                return
            }

            if (VpnService.prepare(activity) != null) {
                invoke.reject("请先授予 VPN 权限")
                return
            }

            val rootGuard = NovaProxyRootService.starts.reserveStop("正在切换至 VPN 模式")
            val starts = NovaProxyVpnService.starts
            val launch = starts.reserveLaunch()
            val launchVpn = {
                val req = starts.prepare(launch)
                try {
                    val svcIntent = Intent(activity, NovaProxyVpnService::class.java).apply {
                        action = NovaProxyVpnService.ACTION_START
                        putExtra(NovaProxyVpnService.EXTRA_START_REQUEST_ID, req.requestId)
                        putExtra(NovaProxyVpnService.EXTRA_CONTROL_EPOCH, req.expectedEpoch)
                        putExtra(NovaProxyVpnService.EXTRA_MIXED_PORT, args.mixedPort)
                        putExtra(NovaProxyVpnService.EXTRA_IPV6, args.ipv6)
                        putExtra(NovaProxyVpnService.EXTRA_MTU, args.mtu)
                        args.dnsServer?.let { putExtra(NovaProxyVpnService.EXTRA_DNS_SERVER, it) }
                        args.logFile?.let { putExtra(NovaProxyVpnService.EXTRA_LOG_FILE, it) }
                        args.logLevel?.let { putExtra(NovaProxyVpnService.EXTRA_LOG_LEVEL, it) }
                        putExtra(NovaProxyVpnService.EXTRA_PER_APP_MODE, perAppMode)
                        putStringArrayListExtra(NovaProxyVpnService.EXTRA_PER_APP_PACKAGES, perAppList)
                    }

                    ContextCompat.startForegroundService(activity, svcIntent)
                    Thread({
                        val err = starts.await(req, 5)
                        if (err != null) {
                            invoke.reject(err)
                        } else {
                            NovaProxyTileService.actions.acknowledge(NovaProxyTileService.TILE_ACTION_START)
                            invoke.resolve(JSObject().put("started", true))
                        }
                    }, "novaproxy-vpn-start-wait").start()
                } catch (ex: Exception) {
                    starts.complete(req.requestId, "VPN 隧道启动失败")
                    throw ex
                }
            }

            if (shouldStopRootService()) {
                Thread({
                    try {
                        if (!stopRootServiceSync(rootGuard)) {
                            invoke.reject("Root 规则未能清理，已取消切换至 VPN 模式")
                            return@Thread
                        }
                        launchVpn()
                    } catch (ex: Exception) {
                        invoke.reject(TunnelFailure.describe(ex, "无法从 Root 模式切换至 VPN 模式"))
                    }
                }, "novaproxy-root-handoff").start()
            } else {
                launchVpn()
            }
        } catch (ex: Exception) {
            invoke.reject(TunnelFailure.describe(ex, "VPN 服务启动失败"))
        }
    }

    @Command
    fun stopVpn(invoke: Invoke) {
        // A launch may still be awaiting permission or delivery to onStartCommand.
        val vpnGuard = NovaProxyVpnService.starts.reserveStop("VPN 已停止")
        val rootGuard = NovaProxyRootService.starts.reserveStop("Root 隧道已停止")
        Thread({
            try {
                // C-04: Stop active service instance on background thread without calling startService()
                // or blocking the main UI thread during TProxyStopService pthread_join.
                val vpnStopped = stopVpnServiceSync(vpnGuard)
                val rootStopped = if (shouldStopRootService()) {
                    stopRootServiceSync(rootGuard)
                } else {
                    true
                }
                if (!vpnStopped || !rootStopped) {
                    invoke.reject("隧道未能停止，请检查当前连接状态")
                } else {
                    invoke.resolve(JSObject().put("stopped", true))
                }
            } catch (ex: Exception) {
                invoke.reject(TunnelFailure.describe(ex, "VPN 服务停止失败"))
            }
        }, "novaproxy-vpn-stop").start()
    }

    @Command
    fun getVpnStatus(invoke: Invoke) {
        val prepared = VpnService.prepare(activity) == null
        val vpnRunning = NovaProxyVpnService.isRunningFlag.get()
        val rootRunning = NovaProxyRootService.isRunningFlag.get()
        val (rx, tx) = if (rootRunning) {
            NovaProxyRootService.getTrafficStats()
        } else {
            NovaProxyVpnService.getTrafficStats()
        }
        val obj = JSObject().apply {
            put("running", vpnRunning || rootRunning)
            put("rootModeActive", rootRunning)
            put("prepared", prepared)
            put("nativeLibDir", activity.applicationInfo.nativeLibraryDir)
            put("rxBytes", rx)
            put("txBytes", tx)
        }
        invoke.resolve(obj)
    }

    @Command
    fun checkRootAvailable(invoke: Invoke) {
        val forceRefresh = try {
            invoke.parseArgs(CheckRootArgs::class.java).forceRefresh
        } catch (_: Exception) {
            false
        }
        Thread({
            try {
                val available = RootManager.isRootAvailable(forceRefresh)
                invoke.resolve(JSObject().put("available", available))
            } catch (ex: Exception) {
                invoke.reject(TunnelFailure.describe(ex, "无法检查 Root 权限"))
            }
        }, "novaproxy-root-check").start()
    }

    @Command
    fun cleanupRootRules(invoke: Invoke) {
        val guard = NovaProxyRootService.starts.reserveStop("正在清理 Root 路由规则")
        Thread({
            try {
                if (!NovaProxyRootService.stopActiveInstanceAndAwait(6000L, guard)) {
                    invoke.reject("Root 隧道未能完全停止")
                    return@Thread
                }
                val cleaned = NovaProxyRootService.cleanupAfterStop(activity, guard, force = true)
                invoke.resolve(JSObject().put("cleaned", cleaned))
            } catch (ex: Exception) {
                invoke.reject(TunnelFailure.describe(ex, "Root 路由规则清理失败"))
            }
        }, "novaproxy-root-cleanup").start()
    }

    @Command
    fun getNativeLibDir(invoke: Invoke) {
        val obj = JSObject().apply {
            put("path", activity.applicationInfo.nativeLibraryDir)
        }
        invoke.resolve(obj)
    }

    // The standard manifest has no marker. An unreadable manifest must not
    // enable package installation on a store-managed build.
    private val distributionChannel: String by lazy {
        try {
            @Suppress("DEPRECATION")
            val appInfo = activity.packageManager.getApplicationInfo(activity.packageName, PackageManager.GET_META_DATA)
            appInfo.metaData?.getString("novaproxy.distribution_channel") ?: "standard"
        } catch (_: Exception) {
            "unknown"
        }
    }

    @Command
    fun getDistributionChannel(invoke: Invoke) {
        invoke.resolve(JSObject().put("channel", distributionChannel))
    }

    @Command
    fun canRequestPackageInstalls(invoke: Invoke) {
        if (distributionChannel != "standard") {
            invoke.resolve(JSObject().put("allowed", false))
            return
        }
        val allowed = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            activity.packageManager.canRequestPackageInstalls()
        } else {
            true
        }
        invoke.resolve(JSObject().put("allowed", allowed))
    }

    private fun resolveInstallableApkUri(
        authority: String,
        rawFile: File,
        canonicalFile: File
    ): Uri {
        try {
            return FileProvider.getUriForFile(activity, authority, canonicalFile)
        } catch (_: IllegalArgumentException) {
            // Some OEMs expose externalCacheDir via a symlink whose canonical path
            // differs from FileProvider's configured root; try raw path first.
        }
        try {
            return FileProvider.getUriForFile(activity, authority, rawFile)
        } catch (_: IllegalArgumentException) {
            // Final fallback: stage the verified APK inside internal cacheDir/updates.
        }
        val internalUpdatesDir = File(activity.cacheDir, "updates")
        if (!internalUpdatesDir.exists()) {
            internalUpdatesDir.mkdirs()
        }
        val stagedFile = File(internalUpdatesDir, canonicalFile.name)
        if (stagedFile.canonicalFile != canonicalFile) {
            canonicalFile.copyTo(stagedFile, overwrite = true)
        }
        return FileProvider.getUriForFile(activity, authority, stagedFile)
    }

    @Command
    fun installApk(invoke: Invoke) {
        if (distributionChannel != "standard") {
            invoke.reject("Updates are managed by the distribution channel")
            return
        }
        try {
            val args = invoke.parseArgs(InstallApkArgs::class.java)
            val rawPath = args.path.trim()
            if (rawPath.isEmpty()) {
                invoke.reject("APK file path is required")
                return
            }
            val rawFile = File(rawPath)
            val apkFile = rawFile.canonicalFile
            val allowedDirs = buildList {
                add(File(activity.cacheDir, "updates").canonicalFile)
                activity.externalCacheDir?.let { add(File(it, "updates").canonicalFile) }
            }
            val inAllowedDir = allowedDirs.any { dir ->
                apkFile.path.startsWith(dir.path + File.separator)
            }
            if (!inAllowedDir) {
                invoke.reject(
                    "Refusing to install APK outside app updates cache directory: ${apkFile.path}"
                )
                return
            }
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
                activity.runOnUiThread {
                    try {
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
                    } catch (ex: Exception) {
                        invoke.reject("Failed to open unknown apps settings: ${ex.message}")
                    }
                }
                return
            }

            Thread({
                try {
                    val authority = "${activity.packageName}.fileprovider"
                    val apkUri = resolveInstallableApkUri(authority, rawFile, apkFile)
                    activity.runOnUiThread {
                        try {
                            if (activity.isFinishing || activity.isDestroyed) {
                                invoke.reject("Activity is no longer active")
                                return@runOnUiThread
                            }
                            val installIntent = Intent(Intent.ACTION_VIEW).apply {
                                setDataAndType(apkUri, "application/vnd.android.package-archive")
                                clipData = ClipData.newRawUri("apk", apkUri)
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
                } catch (ex: Exception) {
                    invoke.reject("Failed to prepare Android APK URI: ${ex.message}")
                }
            }, "novaproxy-apk-install").start()
        } catch (ex: Exception) {
            invoke.reject("Failed to launch Android APK installer: ${ex.message}")
        }
    }

    @Command
    fun readClipboardText(invoke: Invoke) {
        activity.runOnUiThread {
            try {
                val cm = activity.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                val clip = cm?.primaryClip
                val text = if (clip != null && clip.itemCount > 0) {
                    clip.getItemAt(0)?.coerceToText(activity)?.toString() ?: ""
                } else {
                    ""
                }
                invoke.resolve(JSObject().put("text", text))
            } catch (ex: Exception) {
                invoke.reject("Failed to read Android clipboard: ${ex.message}")
            }
        }
    }

    @Command
    fun writeClipboardText(invoke: Invoke) {
        val text = try {
            invoke.parseArgs(WriteClipboardArgs::class.java).text
        } catch (ex: Exception) {
            invoke.reject("Invalid clipboard payload: ${ex.message}")
            return
        }
        activity.runOnUiThread {
            try {
                val cm = activity.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                if (cm == null) {
                    invoke.reject("ClipboardManager unavailable")
                    return@runOnUiThread
                }
                cm.setPrimaryClip(ClipData.newPlainText("NovaProxy", text))
                invoke.resolve(JSObject().put("ok", true))
            } catch (ex: Exception) {
                invoke.reject("Failed to write Android clipboard: ${ex.message}")
            }
        }
    }

    private fun hasCameraPermission(): Boolean {
        return ContextCompat.checkSelfPermission(
            activity,
            Manifest.permission.CAMERA
        ) == PackageManager.PERMISSION_GRANTED
    }

    @Command
    fun scanQrCode(invoke: Invoke) {
        if (!hasCameraPermission()) {
            requestPermissionForAlias("camera", invoke, "onCameraPermissionResult")
            return
        }
        launchQrScanner(invoke)
    }

    @PermissionCallback
    fun onCameraPermissionResult(invoke: Invoke) {
        if (hasCameraPermission()) {
            launchQrScanner(invoke)
        } else {
            invoke.reject("Camera permission is required to scan QR codes")
        }
    }

    private fun launchQrScanner(invoke: Invoke) {
        try {
            val options = ScanOptions().apply {
                setCaptureActivity(NovaQrCaptureActivity::class.java)
                setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                setBeepEnabled(false)
                setOrientationLocked(true)
                setPrompt("Scan QR code")
            }
            val scanIntent = ScanContract().createIntent(activity, options)
            startActivityForResult(invoke, scanIntent, "onQrScanResult")
        } catch (ex: Exception) {
            invoke.reject("Failed to start QR scanner: ${ex.message}")
        }
    }

    @ActivityCallback
    fun onQrScanResult(invoke: Invoke, result: ActivityResult) {
        val parsed = ScanIntentResult.parseActivityResult(result.resultCode, result.data)
        val content = parsed.contents?.trim()
        if (content.isNullOrEmpty()) {
            invoke.resolve(JSObject().put("content", "").put("cancelled", true))
        } else {
            invoke.resolve(JSObject().put("content", content).put("cancelled", false))
        }
    }

    @Command
    fun pickAndDecodeQrImage(invoke: Invoke) {
        try {
            val pickerIntent = Intent(Intent.ACTION_GET_CONTENT).apply {
                type = "image/*"
                addCategory(Intent.CATEGORY_OPENABLE)
            }
            startActivityForResult(invoke, pickerIntent, "onQrImagePicked")
        } catch (ex: Exception) {
            invoke.reject("Failed to open image picker: ${ex.message}")
        }
    }

    @ActivityCallback
    fun onQrImagePicked(invoke: Invoke, result: ActivityResult) {
        val imageUri = result.data?.data
        if (result.resultCode != Activity.RESULT_OK || imageUri == null) {
            invoke.resolve(JSObject().put("content", "").put("cancelled", true))
            return
        }

        val settled = java.util.concurrent.atomic.AtomicBoolean(false)
        Thread({
            try {
                if (activity.isFinishing || activity.isDestroyed) {
                    if (settled.compareAndSet(false, true)) {
                        invoke.reject("Activity closed before QR decoding started")
                    }
                    return@Thread
                }
                val decoded = decodeQrFromUri(imageUri)
                if (activity.isFinishing || activity.isDestroyed) {
                    if (settled.compareAndSet(false, true)) {
                        invoke.reject("Activity closed before QR decoding completed")
                    }
                    return@Thread
                }
                if (settled.compareAndSet(false, true)) {
                    if (decoded.isNullOrEmpty()) {
                        invoke.reject("No valid QR code found in image")
                    } else {
                        invoke.resolve(JSObject().put("content", decoded).put("cancelled", false))
                    }
                }
            } catch (oom: OutOfMemoryError) {
                if (settled.compareAndSet(false, true)) {
                    invoke.reject("Image too large to decode QR code (out of memory)")
                }
            } catch (ex: Throwable) {
                if (settled.compareAndSet(false, true)) {
                    invoke.reject("Failed to decode QR image: ${ex.message ?: ex.javaClass.simpleName}")
                }
            } finally {
                if (settled.compareAndSet(false, true)) {
                    invoke.reject("QR image decoding terminated unexpectedly")
                }
            }
        }, "novaproxy-qr-decode").start()
    }

    private fun decodeQrFromUri(uri: Uri): String? {
        // NP-P1-03: Read single-use content InputStream once into a bounded byte buffer (max 12 MiB)
        // so one-shot DocumentProviders never fail on a second openInputStream() call.
        val maxImageBytes = 12 * 1024 * 1024
        val rawBytes = activity.contentResolver.openInputStream(uri)?.use { stream ->
            val out = java.io.ByteArrayOutputStream()
            val buf = ByteArray(16 * 1024)
            var total = 0
            while (true) {
                val n = stream.read(buf)
                if (n <= 0) break
                total += n
                if (total > maxImageBytes) {
                    throw IllegalArgumentException("Selected image exceeds maximum allowed size of 12 MiB")
                }
                out.write(buf, 0, n)
            }
            out.toByteArray()
        } ?: throw IllegalArgumentException("Unable to open selected image stream")

        val boundsOpts = BitmapFactory.Options().apply {
            inJustDecodeBounds = true
        }
        BitmapFactory.decodeByteArray(rawBytes, 0, rawBytes.size, boundsOpts)
        if (boundsOpts.outWidth <= 0 || boundsOpts.outHeight <= 0) {
            throw IllegalArgumentException("Unreadable or unsupported image format")
        }

        val maxDim = maxOf(boundsOpts.outWidth, boundsOpts.outHeight)
        val minDim = minOf(boundsOpts.outWidth, boundsOpts.outHeight).coerceAtLeast(1)
        // Relax long-edge cap for tall phone screenshots so embedded QR codes stay crisp
        val targetMaxDim = if (maxDim.toFloat() / minDim.toFloat() > 2.2f) 2400 else 1600
        var sampleSize = 1
        while (maxDim / sampleSize > targetMaxDim) {
            sampleSize *= 2
        }

        val decodeOpts = BitmapFactory.Options().apply {
            inSampleSize = sampleSize
            inPreferredConfig = Bitmap.Config.ARGB_8888
        }
        val rawBitmap = BitmapFactory.decodeByteArray(rawBytes, 0, rawBytes.size, decodeOpts)
            ?: throw IllegalArgumentException("Failed to decode selected image")

        // M-35: Composite onto opaque white background when alpha is present so black QR modules
        // on transparent PNG backgrounds do not collapse into solid black in RGBLuminanceSource.
        val bitmap: Bitmap = if (rawBitmap.hasAlpha()) {
            val flattened = Bitmap.createBitmap(rawBitmap.width, rawBitmap.height, Bitmap.Config.ARGB_8888)
            val canvas = android.graphics.Canvas(flattened)
            canvas.drawColor(android.graphics.Color.WHITE)
            canvas.drawBitmap(rawBitmap, 0f, 0f, null)
            rawBitmap.recycle()
            flattened
        } else {
            rawBitmap
        }

        try {
            val w = bitmap.width
            val h = bitmap.height
            val pixels = IntArray(w * h)
            bitmap.getPixels(pixels, 0, w, 0, 0, w, h)
            val source = RGBLuminanceSource(w, h, pixels)

            val autoHints = EnumMap<DecodeHintType, Any>(DecodeHintType::class.java).apply {
                put(DecodeHintType.TRY_HARDER, true)
            }
            val utf8Hints = EnumMap<DecodeHintType, Any>(DecodeHintType::class.java).apply {
                put(DecodeHintType.TRY_HARDER, true)
                put(DecodeHintType.CHARACTER_SET, "UTF-8")
            }
            val reader = QRCodeReader()

            val attempts = listOf(
                BinaryBitmap(HybridBinarizer(source)),
                BinaryBitmap(GlobalHistogramBinarizer(source)),
                BinaryBitmap(HybridBinarizer(source.invert())),
                BinaryBitmap(GlobalHistogramBinarizer(source.invert()))
            )
            for (hints in listOf(autoHints, utf8Hints)) {
                for (binaryBitmap in attempts) {
                    try {
                        val res = reader.decode(binaryBitmap, hints)
                        val text = res.text?.trim()
                        if (!text.isNullOrEmpty()) {
                            return text
                        }
                    } catch (_: Exception) {
                        reader.reset()
                    }
                }
            }
            return null
        } finally {
            bitmap.recycle()
        }
    }

    @Command
    fun listInstalledApps(invoke: Invoke) {
        Thread({
            try {
                val pm = activity.packageManager
                val selfPkg = activity.packageName
                val apps = pm.getInstalledApplications(PackageManager.GET_META_DATA)
                    .asSequence()
                    .filter { it.packageName != selfPkg }
                    .map { info ->
                        val isSysFlag = (info.flags and android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0
                        val hasLauncher = pm.getLaunchIntentForPackage(info.packageName) != null
                        val label = try {
                            pm.getApplicationLabel(info).toString().ifBlank { info.packageName }
                        } catch (_: Exception) {
                            info.packageName
                        }
                        Triple(info.packageName, label, isSysFlag && !hasLauncher) to info.uid
                    }
                    .sortedWith(
                        compareBy<Pair<Triple<String, String, Boolean>, Int>> { it.first.third }
                            .thenBy { it.first.second.lowercase() }
                            .thenBy { it.first.first.lowercase() }
                    )
                    .toList()

                val arr = JSArray()
                for ((meta, uid) in apps) {
                    arr.put(
                        JSObject()
                            .put("packageName", meta.first)
                            .put("label", meta.second)
                            .put("isSystem", meta.third)
                            .put("uid", uid)
                    )
                }
                invoke.resolve(JSObject().put("apps", arr))
            } catch (ex: Exception) {
                invoke.reject("Failed to list installed Android apps: ${ex.message}")
            }
        }, "novaproxy-list-apps").start()
    }

    @Command
    fun takePendingTileAction(invoke: Invoke) {
        val action = NovaProxyTileService.consumePendingTileAction()
        invoke.resolve(JSObject().put("action", action))
    }

    @Command
    fun updateTileState(invoke: Invoke) {
        try {
            val args = invoke.parseArgs(UpdateTileArgs::class.java)
            NovaProxyTileService.saveTileMeta(activity, args.activeNodeName, null)
            NovaProxyTileService.requestSync(activity)
            invoke.resolve(JSObject().put("updated", true))
        } catch (ex: Exception) {
            invoke.reject(TunnelFailure.describe(ex, "快捷设置磁贴更新失败"))
        }
    }

    @Command
    fun updateTrafficNotification(invoke: Invoke) {
        try {
            val args = invoke.parseArgs(UpdateTrafficNotificationArgs::class.java)
            val tunnelRunning = NovaProxyTileService.isProxyRunning()
            val sample = NovaProxyTileService.traffic.update(
                args.upBps, args.downBps, args.supportsSpeed, args.preserveRates
            )
            if (sample == null) {
                invoke.resolve(
                    JSObject()
                        .put("updated", false)
                        .put("tunnelRunning", tunnelRunning)
                )
                return
            }
            val (upBps, downBps, supportsSpeed) = sample
            val nameChanged = NovaProxyTileService.saveTileMeta(activity, args.activeNodeName, null)
            val forceRefresh = sample.mustRefresh(nameChanged, args.preserveRates)
            if (NovaProxyVpnService.isRunningFlag.get()) {
                NovaProxyVpnService.updateTrafficNotification(
                    args.activeNodeName,
                    upBps,
                    downBps,
                    supportsSpeed,
                    force = forceRefresh
                )
            }
            if (NovaProxyRootService.isRunningFlag.get()) {
                NovaProxyRootService.updateTrafficNotification(
                    args.activeNodeName,
                    upBps,
                    downBps,
                    supportsSpeed,
                    force = forceRefresh
                )
            }
            if (nameChanged) {
                NovaProxyTileService.requestSync(activity)
            } else {
                NovaProxyWidgetProvider.requestUpdate(activity, force = forceRefresh)
            }
            invoke.resolve(
                JSObject()
                    .put("updated", true)
                    .put("tunnelRunning", NovaProxyTileService.isProxyRunning())
            )
        } catch (ex: Exception) {
            invoke.reject(TunnelFailure.describe(ex, "流量通知更新失败"))
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        val tileAction = intent.getStringExtra(NovaProxyTileService.EXTRA_TILE_ACTION)
        if (tileAction == NovaProxyTileService.TILE_ACTION_START ||
            tileAction == NovaProxyTileService.TILE_ACTION_STOP
        ) {
            intent.removeExtra(NovaProxyTileService.EXTRA_TILE_ACTION)
            val latest = NovaProxyTileService.consumePendingTileAction() ?: tileAction
            trigger("tile-toggle", JSObject().put("action", latest))
        }
        val url = intent.dataString ?: return
        if (isSupportedDeepLink(url)) {
            // Deliver warm deep-link via live event; avoid queuing a duplicate copy.
            trigger("deep-link", JSObject().put("url", url))
        }
    }
}
