#!/usr/bin/env node
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const script = fileURLToPath(new URL("./configure-android.mjs", import.meta.url));
const root = mkdtempSync(path.join(tmpdir(), "novaproxy-android-"));
const app = path.join(root, "src-tauri/gen/android/app");
const manifest = path.join(app, "src/main/AndroidManifest.xml");
const gradle = path.join(app, "build.gradle.kts");
const copy = path.join(root, "scripts/configure-android.mjs");
const run = (...args) => {
  execFileSync(process.execPath, [copy, ...args], { cwd: root });
  const xml = readFileSync(manifest, "utf8");
  const kts = readFileSync(gradle, "utf8");
  assert.match(xml, /android:allowBackup="false"/);
  assert.match(xml, /android:extractNativeLibs="true"/);
  assert.match(xml, /android:scheme="novaproxy"/);
  assert.match(kts, /useLegacyPackaging = true/);
  assert.match(kts, /excludes \+= "lib\/x86\/\*\*"/);
  assert.match(kts, /ANDROID_KEYSTORE_PATH/);
  assert.equal(kts.includes('signingConfigs.getByName("debug")'), args.includes("--local-debug-sign-release"));
  const store = args.includes("--fdroid");
  assert.equal((xml.match(/REQUEST_INSTALL_PACKAGES/g) ?? []).length, store ? 0 : 1);
  assert.equal((xml.match(/novaproxy\.distribution_channel/g) ?? []).length, store ? 1 : 0);
  assert.equal(xml.includes('android:value="fdroid"'), store);
  for (const lib of ["libmihomo.so", "libxray.so"]) {
    assert.equal(kts.split(`excludes += "lib/**/${lib}"`).length, args.includes("--singbox-only") ? 2 : 1);
  }
  assert.doesNotMatch(kts, /excludes.*(?:libsingbox|libhev-socks5-tunnel|libnovaproxy_lib)/);
  return { xml, kts };
};
try {
  mkdirSync(path.dirname(copy));
  copyFileSync(script, copy);
  mkdirSync(path.dirname(manifest), { recursive: true });
  writeFileSync(manifest, `<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <uses-permission android:name="android.permission.INTERNET" />
    <application android:allowBackup="true">
        <activity android:name=".MainActivity"></activity>
    </application>
</manifest>`);
  writeFileSync(gradle, `android {
    compileSdk = 37
    defaultConfig { applicationId = "test" }
    buildTypes {
        getByName("release") { isMinifyEnabled = false }
    }
}`);
  const standard = run();
  assert.deepEqual(run(), standard);
  const store = run("--fdroid", "--singbox-only");
  assert.deepEqual(run("--fdroid", "--singbox-only"), store);
  assert.deepEqual(run(), standard);
  // An IDE on Windows can rewrite both generated files with CRLF line endings.
  const customRule = 'excludes += "lib/x86_64/libxray.so"';
  const editedKts = store.kts
    .replace("// NovaProxy Lite end", `// NovaProxy Lite end\n            ${customRule}`)
    .replaceAll("            ", "      ")
    .replaceAll("\n", "\r\n");
  writeFileSync(gradle, editedKts);
  writeFileSync(manifest, store.xml.replaceAll("\n", "\r\n"));
  assert.ok(run().kts.includes(customRule));
  run("--singbox-only");
  run("--fdroid");
  run("--local-debug-sign-release");
  writeFileSync(manifest, readFileSync(manifest, "utf8").replace("</manifest>", `<uses-permission
     android:maxSdkVersion="34" android:name='android.permission.REQUEST_INSTALL_PACKAGES'/>
</manifest>`));
  run("--fdroid");
  console.log("Android standard, F-Droid, Lite, debug signing and variant transitions passed.");
} finally {
  rmSync(root, { recursive: true, force: true });
}
