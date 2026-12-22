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
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.GlobalHistogramBinarizer
import com.google.zxing.common.HybridBinarizer
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanIntentResult
import com.journeyapps.barcodescanner.ScanOptions
import java.io.File
import java.util.EnumMap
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

    @Command
    fun startVpn(invoke: Invoke) {
        try {
            val args = invoke.parseArgs(StartVpnArgs::class.java)
            if (VpnService.prepare(activity) != null) {
                invoke.reject("VPN permission not yet granted; call prepareVpn first")
                return
            }

            val (requestId, latch) = NovaProxyVpnService.prepareStartLatch()
            val svcIntent = Intent(activity, NovaProxyVpnService::class.java).apply {
                action = NovaProxyVpnService.ACTION_START
                putExtra(NovaProxyVpnService.EXTRA_START_REQUEST_ID, requestId)
                putExtra(NovaProxyVpnService.EXTRA_MIXED_PORT, args.mixedPort)
                putExtra(NovaProxyVpnService.EXTRA_IPV6, args.ipv6)
                putExtra(NovaProxyVpnService.EXTRA_MTU, args.mtu)
                args.dnsServer?.let { putExtra(NovaProxyVpnService.EXTRA_DNS_SERVER, it) }
                args.logFile?.let { putExtra(NovaProxyVpnService.EXTRA_LOG_FILE, it) }
                args.logLevel?.let { putExtra(NovaProxyVpnService.EXTRA_LOG_LEVEL, it) }
            }

            ContextCompat.startForegroundService(activity, svcIntent)
            // C-04 + NP-P1-03: Wait for requestId-scoped VpnService.Builder.establish() result
            Thread({
                try {
                    val completed = latch.await(5, TimeUnit.SECONDS)
                    val err = NovaProxyVpnService.consumeStartError(requestId)
                    if (err != null) {
                        invoke.reject(err)
                    } else if (!completed && !NovaProxyVpnService.isRunningFlag.get()) {
                        invoke.reject("Timed out waiting for Android VpnService to establish tunnel")
                    } else {
                        invoke.resolve(JSObject().put("started", true))
                    }
                } catch (ex: Exception) {
                    NovaProxyVpnService.consumeStartError(requestId)
                    invoke.reject("Interrupted while waiting for VpnService startup: ${ex.message}")
                }
            }, "novaproxy-vpn-start-wait").start()
        } catch (ex: Exception) {
            invoke.reject("Failed to start VpnService: ${ex.message}")
        }
    }

    @Command
    fun stopVpn(invoke: Invoke) {
        Thread({
            try {
                // C-04: Stop active service instance on background thread without calling startService()
                // or blocking the main UI thread during TProxyStopService pthread_join.
                val stoppedDirect = NovaProxyVpnService.stopActiveInstanceAndAwait(3500L)
                if (!stoppedDirect && NovaProxyVpnService.isRunningFlag.get()) {
                    val svcIntent = Intent(activity, NovaProxyVpnService::class.java).apply {
                        action = NovaProxyVpnService.ACTION_STOP
                    }
                    activity.stopService(svcIntent)
                }
                val isStillRunning = NovaProxyVpnService.isRunningFlag.get()
                if (!stoppedDirect && isStillRunning) {
                    invoke.reject("Timed out stopping Android VpnService tunnel")
                } else {
                    invoke.resolve(JSObject().put("stopped", true))
                }
            } catch (ex: Exception) {
                invoke.reject("Failed to stop VpnService: ${ex.message}")
            }
        }, "novaproxy-vpn-stop").start()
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

        Thread({
            try {
                if (activity.isFinishing || activity.isDestroyed) return@Thread
                val decoded = decodeQrFromUri(imageUri)
                if (activity.isFinishing || activity.isDestroyed) return@Thread
                if (decoded.isNullOrEmpty()) {
                    invoke.reject("No valid QR code found in image")
                } else {
                    invoke.resolve(JSObject().put("content", decoded).put("cancelled", false))
                }
            } catch (ex: Exception) {
                if (!activity.isFinishing && !activity.isDestroyed) {
                    invoke.reject("Failed to decode QR image: ${ex.message}")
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

        var sampleSize = 1
        val maxDim = maxOf(boundsOpts.outWidth, boundsOpts.outHeight)
        while (maxDim / sampleSize > 1600) {
            sampleSize *= 2
        }

        val decodeOpts = BitmapFactory.Options().apply {
            inSampleSize = sampleSize
            inPreferredConfig = Bitmap.Config.ARGB_8888
        }
        val bitmap = BitmapFactory.decodeByteArray(rawBytes, 0, rawBytes.size, decodeOpts)
            ?: throw IllegalArgumentException("Failed to decode selected image")

        try {
            val w = bitmap.width
            val h = bitmap.height
            val pixels = IntArray(w * h)
            bitmap.getPixels(pixels, 0, w, 0, 0, w, h)
            val source = RGBLuminanceSource(w, h, pixels)

            val hints = EnumMap<DecodeHintType, Any>(DecodeHintType::class.java).apply {
                put(DecodeHintType.TRY_HARDER, true)
                put(DecodeHintType.POSSIBLE_FORMATS, listOf(BarcodeFormat.QR_CODE))
                put(DecodeHintType.CHARACTER_SET, "UTF-8")
            }
            val reader = MultiFormatReader()

            val attempts = listOf(
                BinaryBitmap(HybridBinarizer(source)),
                BinaryBitmap(GlobalHistogramBinarizer(source)),
                BinaryBitmap(HybridBinarizer(source.invert()))
            )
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
            return null
        } finally {
            bitmap.recycle()
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        val url = intent.dataString ?: return
        if (isSupportedDeepLink(url)) {
            // Deliver warm deep-link via live event; avoid queuing a duplicate copy.
            trigger("deep-link", JSObject().put("url", url))
        }
    }
}
