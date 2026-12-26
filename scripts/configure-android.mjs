#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const projectRoot = path.resolve(__dirname, "..");
const androidAppDir = path.join(projectRoot, "src-tauri", "gen", "android", "app");
const manifestPath = path.join(androidAppDir, "src", "main", "AndroidManifest.xml");
const buildGradlePath = path.join(androidAppDir, "build.gradle.kts");
const stringsXmlPath = path.join(androidAppDir, "src", "main", "res", "values", "strings.xml");

const localDebugSignRelease = process.argv.includes("--local-debug-sign-release");
const fdroid = process.argv.includes("--fdroid");
const singboxOnly = process.argv.includes("--singbox-only");
const targetAppId = "com.novaproxy.app";
const targetAppName = "NovaProxy";
const targetActivityTitle = "NovaProxy";

if (!fs.existsSync(manifestPath) || !fs.existsSync(buildGradlePath)) {
  console.error("Android project not initialized yet. Run `pnpm tauri android init` first.");
  process.exit(1);
}

// 1. Ensure AndroidManifest.xml enables extractNativeLibs=true (required for Android 10+ W^X
//    execution of bundled core .so binaries inside nativeLibraryDir), declares REQUEST_INSTALL_PACKAGES
//    + FileProvider for in-app APK updates, and handles novaproxy:// / clash:// links.
let manifest = fs.readFileSync(manifestPath, "utf8");
// Re-running on an already configured project must also remove our old variant markers.
manifest = manifest.replace(
  /[ \t]*<meta-data\b[^>]*android:name\s*=\s*["']novaproxy\.distribution_channel["'][^>]*\/>[ \t]*\r?\n?/g,
  ""
);
if (fdroid) {
  manifest = manifest.replace(
    /[ \t]*<uses-permission(?:-sdk-23)?\b[^>]*android:name\s*=\s*["']android\.permission\.REQUEST_INSTALL_PACKAGES["'][^>]*(?:\/>|>\s*<\/uses-permission(?:-sdk-23)?>)[ \t]*\r?\n?/g,
    ""
  );
  manifest = manifest.replace(
    /<application\b[^>]*>/,
    '$&\n        <meta-data android:name="novaproxy.distribution_channel" android:value="fdroid" />'
  );
  if (manifest.includes("REQUEST_INSTALL_PACKAGES") || !manifest.includes('android:value="fdroid"')) {
    throw new Error("Cannot verify the F-Droid manifest");
  }
} else if (!manifest.includes("android.permission.REQUEST_INSTALL_PACKAGES")) {
  manifest = manifest.replace(
    /<uses-permission\s+android:name="android\.permission\.INTERNET"\s*\/>/,
    '<uses-permission android:name="android.permission.INTERNET" />\n    <uses-permission android:name="android.permission.REQUEST_INSTALL_PACKAGES" />'
  );
}
if (!manifest.includes("android:extractNativeLibs")) {
  manifest = manifest.replace(
    /<application\b/,
    '<application\n        android:extractNativeLibs="true"'
  );
} else {
  manifest = manifest.replace(
    /android:extractNativeLibs="(true|false)"/,
    'android:extractNativeLibs="true"'
  );
}
if (!manifest.includes("android:allowBackup")) {
  manifest = manifest.replace(
    /<application\b/,
    '<application\n        android:allowBackup="false"'
  );
} else {
  manifest = manifest.replace(
    /android:allowBackup="(true|false)"/,
    'android:allowBackup="false"'
  );
}

const intentSchemes = ["novaproxy", "clash"];
for (const scheme of intentSchemes) {
  if (!manifest.includes(`android:scheme="${scheme}"`)) {
    const schemeFilter = `
            <intent-filter>
                <action android:name="android.intent.action.VIEW" />
                <category android:name="android.intent.category.DEFAULT" />
                <category android:name="android.intent.category.BROWSABLE" />
                <data android:scheme="${scheme}" />
            </intent-filter>`;
    manifest = manifest.replace(/<\/activity>/, `${schemeFilter}\n        </activity>`);
  }
}

manifest = manifest.replace(
  /android:name="\.MainActivity"/g,
  'android:name="com.novaproxy.app.MainActivity"'
);

// Ensure FileProvider points to @xml/novaproxy_file_paths (exposing cacheDir/updates/ for APK installs)
const xmlDir = path.join(androidAppDir, "src", "main", "res", "xml");
fs.mkdirSync(xmlDir, { recursive: true });
const filePathsXmlPath = path.join(xmlDir, "novaproxy_file_paths.xml");
const filePathsXml = `<?xml version="1.0" encoding="utf-8"?>
<paths xmlns:android="http://schemas.android.com/apk/res/android">
    <cache-path name="novaproxy_updates" path="updates/" />
    <external-cache-path name="novaproxy_ext_updates" path="updates/" />
    <cache-path name="novaproxy_qr_cache" path="qr-cache/" />
</paths>
`;
fs.writeFileSync(filePathsXmlPath, filePathsXml, "utf8");

if (manifest.includes("androidx.core.content.FileProvider")) {
  manifest = manifest.replace(
    /android:resource="@xml\/file_paths"/g,
    'android:resource="@xml/novaproxy_file_paths"'
  );
} else {
  const providerXml = `
        <provider
            android:name="androidx.core.content.FileProvider"
            android:authorities="\${applicationId}.fileprovider"
            android:exported="false"
            android:grantUriPermissions="true">
            <meta-data
                android:name="android.support.FILE_PROVIDER_PATHS"
                android:resource="@xml/novaproxy_file_paths" />
        </provider>`;
  manifest = manifest.replace(/<\/application>/, `${providerXml}\n    </application>`);
}

fs.writeFileSync(manifestPath, manifest, "utf8");
console.log("Updated AndroidManifest.xml and res/xml/novaproxy_file_paths.xml cleanly.");

if (fs.existsSync(stringsXmlPath)) {
  let stringsXml = fs.readFileSync(stringsXmlPath, "utf8");
  stringsXml = stringsXml.replace(
    /<string name="app_name">[^<]*<\/string>/,
    `<string name="app_name">${targetAppName}</string>`
  );
  stringsXml = stringsXml.replace(
    /<string name="main_activity_title">[^<]*<\/string>/,
    `<string name="main_activity_title">${targetActivityTitle}</string>`
  );
  fs.writeFileSync(stringsXmlPath, stringsXml, "utf8");
  console.log("Updated strings.xml cleanly.");
}

// 1A. Patch MainActivity.kt to apply systemBars + IME WindowInsets padding so Android 14/15
//     edge-to-edge status bar and gesture navigation bar never overlap the WebView UI.
const mainActivityPath = path.join(
  androidAppDir,
  "src",
  "main",
  "java",
  "com",
  "novaproxy",
  "app",
  "MainActivity.kt"
);
if (fs.existsSync(mainActivityPath)) {
  const mainActivityKt = `package com.novaproxy.app

import android.graphics.Color
import android.os.Bundle
import android.view.View
import android.webkit.JavascriptInterface
import android.webkit.WebView
import androidx.activity.OnBackPressedCallback
import androidx.activity.SystemBarStyle
import androidx.activity.enableEdgeToEdge
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsControllerCompat

class MainActivity : TauriActivity() {
  override val handleBackNavigation: Boolean = false

  private fun applySystemBarColors(isLight: Boolean) {
    val contentBg = Color.parseColor(if (isLight) "#EFEBE2" else "#151514")
    val statusBg = Color.parseColor(if (isLight) "#FAF8F3" else "#151514")
    val navBg = Color.parseColor(if (isLight) "#EFEBE2" else "#151514")
    findViewById<View>(android.R.id.content)?.setBackgroundColor(contentBg)
    window.decorView.setBackgroundColor(contentBg)
    @Suppress("DEPRECATION")
    window.statusBarColor = statusBg
    @Suppress("DEPRECATION")
    window.navigationBarColor = navBg
    val controller = WindowInsetsControllerCompat(window, window.decorView)
    controller.isAppearanceLightStatusBars = isLight
    controller.isAppearanceLightNavigationBars = isLight
  }

  private inner class ThemeBridge {
    @JavascriptInterface
    fun setLightTheme(isLight: Boolean) {
      runOnUiThread {
        applySystemBarColors(isLight)
      }
    }
  }

  override fun onCreate(savedInstanceState: Bundle?) {
    enableEdgeToEdge(
      statusBarStyle = SystemBarStyle.light(Color.parseColor("#FAF8F3"), Color.parseColor("#151514")),
      navigationBarStyle = SystemBarStyle.light(Color.parseColor("#EFEBE2"), Color.parseColor("#151514"))
    )
    super.onCreate(savedInstanceState)
    val contentView = findViewById<View>(android.R.id.content)
    contentView?.let { view ->
      applySystemBarColors(true)
      ViewCompat.setOnApplyWindowInsetsListener(view) { v, insets ->
        val bars = insets.getInsets(
          WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.ime()
        )
        v.setPadding(bars.left, bars.top, bars.right, bars.bottom)
        insets
      }
      ViewCompat.requestApplyInsets(view)
    }
  }

  override fun onWebViewCreate(webView: WebView) {
    super.onWebViewCreate(webView)
    webView.addJavascriptInterface(ThemeBridge(), "NovaAndroidTheme")
    onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
      override fun handleOnBackPressed() {
        webView.evaluateJavascript(
          "(function(){ try { return window.__novaHandleAndroidBack ? window.__novaHandleAndroidBack() : false; } catch (e) { return false; } })()"
        ) { result ->
          if (result != "true") {
            moveTaskToBack(true)
          }
        }
      }
    })
  }
}
`;
  fs.writeFileSync(mainActivityPath, mainActivityKt, "utf8");
  console.log("Updated MainActivity.kt with edge-to-edge WindowInsets padding.");
}

// 1B. Copy NovaProxy brand launcher & adaptive icons into Android res/
const resDir = path.join(androidAppDir, "src", "main", "res");
const androidIconsSrc = path.join(projectRoot, "scripts", "android-icons");
if (fs.existsSync(androidIconsSrc)) {
  const densities = ["mdpi", "hdpi", "xhdpi", "xxhdpi", "xxxhdpi"];
  for (const d of densities) {
    const srcDensityDir = path.join(androidIconsSrc, `mipmap-${d}`);
    const dstDensityDir = path.join(resDir, `mipmap-${d}`);
    if (!fs.existsSync(srcDensityDir)) continue;
    fs.mkdirSync(dstDensityDir, { recursive: true });
    for (const fname of ["ic_launcher.png", "ic_launcher_round.png", "ic_launcher_foreground.png"]) {
      const srcFile = path.join(srcDensityDir, fname);
      if (fs.existsSync(srcFile)) {
        fs.copyFileSync(srcFile, path.join(dstDensityDir, fname));
      }
    }
  }
  const valuesDir = path.join(resDir, "values");
  fs.mkdirSync(valuesDir, { recursive: true });
  const bgXmlPath = path.join(valuesDir, "ic_launcher_background.xml");
  fs.writeFileSync(
    bgXmlPath,
    '<?xml version="1.0" encoding="utf-8"?>\n<resources>\n    <color name="ic_launcher_background">#EEE8DF</color>\n</resources>\n',
    "utf8"
  );
  console.log("Copied NovaProxy brand icons to Android res/.");
}

// 2. Patch app/build.gradle.kts so:
//    - compileSdk / targetSdk align with installed Android 36 SDK platform
//    - native jniLibs extract to disk (useLegacyPackaging = true)
//    - defaultConfig does NOT override per-flavor abiFilters (so arm64 APK strictly contains arm64-v8a only!)
//    - release build enables R8 code & resource shrinking with safe WebView/JNI ProGuard keep rules
//    - desktop executables (.exe/.dll) are excluded from APK assets
let gradle = fs.readFileSync(buildGradlePath, "utf8");

gradle = gradle.replace(/compileSdk\s*=\s*37/, "compileSdk = 36");
gradle = gradle.replace(/targetSdk\s*=\s*37/, "targetSdk = 36");
gradle = gradle.replace(/applicationId\s*=\s*"[^"]+"/, `applicationId = "${targetAppId}"`);

// Remove legacy defaultConfig.ndk.abiFilters union that accidentally leaked x86_64 into arm64 APKs;
// RustPlugin.kt productFlavors (arm64, arm, x86_64, universal) enforce exact ABI filtering.
gradle = gradle.replace(/\r?\n?\s*ndk\s*\{\s*abiFilters\s*\+=\s*listOf\([^)]*\)\s*\}/g, "");

// Configure persistent release signing via environment variables (ANDROID_KEYSTORE_PATH,
// ANDROID_KEYSTORE_PASSWORD, ANDROID_KEY_ALIAS, ANDROID_KEY_PASSWORD) so in-place APK upgrades
// always share a stable signing certificate, while keeping optional --local-debug-sign-release.
const desiredSigningBlock = `    signingConfigs {
        create("release") {
            val ksPath = System.getenv("ANDROID_KEYSTORE_PATH") ?: ""
            val ksPass = System.getenv("ANDROID_KEYSTORE_PASSWORD") ?: ""
            val keyAliasVal = System.getenv("ANDROID_KEY_ALIAS") ?: ""
            val keyPass = System.getenv("ANDROID_KEY_PASSWORD") ?: ""
            if (ksPath.isNotBlank() && file(ksPath).exists() && ksPass.isNotBlank() && keyAliasVal.isNotBlank() && keyPass.isNotBlank()) {
                storeFile = file(ksPath)
                storePassword = ksPass
                keyAlias = keyAliasVal
                keyPassword = keyPass
            }
        }
    }`;

const releaseSignBlock = localDebugSignRelease
  ? '\n            signingConfig = signingConfigs.getByName("debug")'
  : `\n            val relSign = signingConfigs.findByName("release")\n            if (relSign?.storeFile?.exists() == true) {\n                signingConfig = relSign\n            }`;

const desiredReleaseBlock = `getByName("release") {
            isMinifyEnabled = true
            isShrinkResources = true${releaseSignBlock}
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                *fileTree(".") {
                  include("**/*.pro")
                  exclude("build/**")
                }.files.toTypedArray()
            )
        }`;

function replaceBalancedBlock(source, marker, replacement) {
  const start = source.indexOf(marker);
  if (start === -1) return source;
  const openBrace = source.indexOf("{", start);
  if (openBrace === -1) return source;
  let depth = 0;
  let end = -1;
  for (let i = openBrace; i < source.length; i++) {
    const ch = source[i];
    if (ch === "{") depth += 1;
    else if (ch === "}") {
      depth -= 1;
      if (depth === 0) {
        end = i + 1;
        break;
      }
    }
  }
  if (end === -1) return source;
  return source.slice(0, start) + replacement + source.slice(end);
}

if (gradle.includes("signingConfigs {")) {
  gradle = replaceBalancedBlock(gradle, "signingConfigs {", desiredSigningBlock.trimStart());
} else if (gradle.includes("buildTypes {")) {
  gradle = gradle.replace(/(\s*)buildTypes\s*\{/, `\n${desiredSigningBlock}\n$1buildTypes {`);
}

gradle = replaceBalancedBlock(gradle, 'getByName("release")', desiredReleaseBlock);

if (!gradle.includes("useLegacyPackaging")) {
  const packagingSnippet = `
    packaging {
        jniLibs {
            useLegacyPackaging = true
            // Exclude orphaned 32-bit x86 native libs (no Rust libnovaproxy_lib.so built for x86)
            excludes += "lib/x86/**"
        }
    }
    androidResources {
        ignoreAssetsPattern = "!.svn:!.git:!.ds_store:!*.scc:.*:!CVS:!thumbs.db:!picasa.ini:!*~:*.exe:*.dll:*.bak:*.zip:*.gz"
    }
`;
  if (gradle.includes("android {")) {
    gradle = gradle.replace(/android\s*\{/, `android {\n${packagingSnippet}`);
  }
} else {
  if (!gradle.includes('excludes += "lib/x86/**"')) {
    gradle = gradle.replace(
      /(useLegacyPackaging(?:\s*=\s*(?:true|false)|\.set\((?:true|false)\)))/,
      'useLegacyPackaging = true\n            // Exclude orphaned 32-bit x86 native libs (no Rust libnovaproxy_lib.so built for x86)\n            excludes += "lib/x86/**"'
    );
  }
  if (!gradle.includes("ignoreAssetsPattern")) {
    gradle = gradle.replace(
      /android\s*\{/,
      `android {\n    androidResources {\n        ignoreAssetsPattern = "!.svn:!.git:!.ds_store:!*.scc:.*:!CVS:!thumbs.db:!picasa.ini:!*~:*.exe:*.dll:*.bak:*.zip:*.gz"\n    }\n`
    );
  }
}

if (!gradle.includes('useLegacyPackaging = true') || !gradle.includes('excludes += "lib/x86/**"')) {
  throw new Error(
    "Failed to inject required jniLibs packaging rules (useLegacyPackaging + excludes lib/x86/**) into build.gradle.kts"
  );
}

// Keep user-defined exclusions intact. Only remove the generated Lite block.
const litePackaging = `
            // NovaProxy Lite begin
            excludes += "lib/**/libmihomo.so"
            excludes += "lib/**/libxray.so"
            // NovaProxy Lite end`;
// Match only generated lines, including files rewritten with CRLF or re-indented by an IDE.
const litePattern = litePackaging
  .split("\n")
  .slice(1)
  .map((line) => line.trim().replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))
  .map((line) => String.raw`\r?\n[ \t]*${line}[ \t]*`)
  .join("");
gradle = gradle.replace(new RegExp(litePattern, "g"), "");
if (singboxOnly) {
  gradle = gradle.replace('excludes += "lib/x86/**"', `$&${litePackaging}`);
}

fs.writeFileSync(buildGradlePath, gradle, "utf8");
console.log("Updated build.gradle.kts cleanly (strict per-flavor ABI isolation + R8 shrink).");

// 2B. Ensure proguard-rules.pro preserves WebView @JavascriptInterface, JNI bridges, and VpnService
const proguardPath = path.join(androidAppDir, "proguard-rules.pro");
const proguardRules = `# NovaProxy R8 / ProGuard keep rules (auto-managed by scripts/configure-android.mjs)
-keepattributes *Annotation*,Signature,InnerClasses,EnclosingMethod
-keepclassmembers class * {
    @android.webkit.JavascriptInterface <methods>;
}
-keep class com.novaproxy.app.** { *; }
-keep class com.novaproxy.androidvpn.** { *; }
-keep class hev.** { *; }
-keep class app.tauri.** { *; }
-keep class * extends android.net.VpnService { *; }
-keep class com.fasterxml.jackson.** { *; }
-keep class com.journeyapps.barcodescanner.** { *; }
-keep class com.google.zxing.** { *; }
-dontwarn kotlin.annotations.**
-dontwarn com.fasterxml.jackson.**
`;
fs.writeFileSync(proguardPath, proguardRules, "utf8");
console.log("Updated proguard-rules.pro cleanly.");

// 3. Allow Windows non-ASCII workspace paths (e.g. C:\Users\...\VPN客户端开发) cleanly
const gradlePropsPath = path.join(projectRoot, "src-tauri", "gen", "android", "gradle.properties");
if (fs.existsSync(gradlePropsPath)) {
  let props = fs.readFileSync(gradlePropsPath, "utf8");
  if (!props.includes("android.overridePathCheck=true")) {
    props = `${props.trimEnd()}\nandroid.overridePathCheck=true\n`;
    fs.writeFileSync(gradlePropsPath, props, "utf8");
    console.log("Updated gradle.properties cleanly.");
  }
}

// 4. Prepend Google Maven Central mirror to Gradle Kotlin DSL files to avoid repo.maven.apache.org HTTP 429 rate-limits
const googleMirrorRepo = 'maven("https://maven-central.storage-download.googleapis.com/maven2")';
const gradleKtsTargets = [
  path.join(projectRoot, "src-tauri", "gen", "android", "buildSrc", "build.gradle.kts"),
  path.join(projectRoot, "src-tauri", "gen", "android", "buildSrc", "settings.gradle.kts"),
  path.join(projectRoot, "src-tauri", "gen", "android", "build.gradle.kts"),
  path.join(projectRoot, "src-tauri", "gen", "android", "settings.gradle.kts"),
];
for (const targetFile of gradleKtsTargets) {
  if (!fs.existsSync(targetFile)) continue;
  let text = fs.readFileSync(targetFile, "utf8");
  if (text.includes("maven-central.storage-download.googleapis.com")) continue;
  if (/repositories\s*\{/.test(text)) {
    text = text.replace(/repositories\s*\{/g, `repositories {\n    ${googleMirrorRepo}`);
    fs.writeFileSync(targetFile, text, "utf8");
    console.log(`Added Google Maven mirror to ${path.relative(projectRoot, targetFile)}.`);
  }
}
