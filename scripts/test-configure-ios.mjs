import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");
const scriptPath = path.join(repoRoot, "scripts", "configure-ios.mjs");

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "nvp-ios-cfg-"));
try {
  // Prepare a realistic Tauri-generated apple fixture + extension templates + fake Libbox.xcframework.
  fs.writeFileSync(
    path.join(tmpRoot, "package.json"),
    JSON.stringify({ name: "novaproxy", version: "0.2.35" }),
    "utf8"
  );

  const extSrc = path.join(repoRoot, "src-tauri", "ios-extension");
  const extDst = path.join(tmpRoot, "src-tauri", "ios-extension");
  fs.cpSync(extSrc, extDst, { recursive: true });
  fs.mkdirSync(path.join(extDst, "Frameworks", "Libbox.xcframework"), { recursive: true });
  fs.writeFileSync(
    path.join(extDst, "Frameworks", "Libbox.xcframework", "Info.plist"),
    "<plist></plist>\n",
    "utf8"
  );

  const appleDir = path.join(tmpRoot, "src-tauri", "gen", "apple");
  fs.mkdirSync(path.join(appleDir, "NovaProxy_iOS"), { recursive: true });
  const initialProjectYml = `name: NovaProxy
options:
  bundleIdPrefix: com.novaproxy.app
  deploymentTarget:
    iOS: 13.0
targets:
  NovaProxy_iOS:
    type: application
    platform: iOS
    info:
      path: NovaProxy_iOS/Info.plist
      properties:
        CFBundleShortVersionString: 0.2.35
        CFBundleVersion: "0.2.35"
    entitlements:
      path: NovaProxy_iOS/NovaProxy_iOS.entitlements
    dependencies:
      - sdk: UIKit.framework
      - sdk: WebKit.framework
`;
  const projectYmlPath = path.join(appleDir, "project.yml");
  fs.writeFileSync(projectYmlPath, initialProjectYml, "utf8");

  // Run twice to guarantee strict idempotency.
  for (let i = 0; i < 2; i += 1) {
    execFileSync(
      process.execPath,
      [
        scriptPath,
        "--project-root",
        tmpRoot,
        "--no-xcodegen",
        "--bundle-id",
        "com.example.novaproxy",
      ],
      { stdio: "pipe" }
    );
  }

  const finalYml = fs.readFileSync(projectYmlPath, "utf8");
  assert.match(finalYml, /iOS:\s*"15\.0"/);
  assert.equal((finalYml.match(/# BEGIN NOVAPROXY_IOS_PACKET_TUNNEL/g) || []).length, 1);
  assert.equal((finalYml.match(/# BEGIN NOVAPROXY_IOS_PLIST/g) || []).length, 1);
  assert.equal((finalYml.match(/# BEGIN NOVAPROXY_IOS_DEPS/g) || []).length, 1);
  assert.ok(finalYml.includes('NovaProxyAppGroup: "group.com.example.novaproxy"'));
  assert.ok(finalYml.includes('NovaProxyTunnelBundleId: "com.example.novaproxy.PacketTunnel"'));
  assert.ok(finalYml.includes("- novaproxy"));
  assert.ok(finalYml.includes("- clash"));
  assert.ok(finalYml.includes("- target: PacketTunnel"));
  assert.ok(finalYml.includes("- framework: Frameworks/Libbox.xcframework"));

  const mainEntitlements = fs.readFileSync(
    path.join(appleDir, "NovaProxy_iOS", "NovaProxy_iOS.entitlements"),
    "utf8"
  );
  assert.ok(mainEntitlements.includes("packet-tunnel-provider"));
  assert.ok(mainEntitlements.includes("group.com.example.novaproxy"));

  const tunnelEntitlements = fs.readFileSync(
    path.join(appleDir, "PacketTunnel", "PacketTunnel.entitlements"),
    "utf8"
  );
  assert.ok(tunnelEntitlements.includes("packet-tunnel-provider"));
  assert.ok(tunnelEntitlements.includes("group.com.example.novaproxy"));

  const tunnelInfo = fs.readFileSync(path.join(appleDir, "PacketTunnel", "Info.plist"), "utf8");
  assert.ok(tunnelInfo.includes("com.apple.networkextension.packet-tunnel"));
  assert.ok(tunnelInfo.includes("group.com.example.novaproxy"));

  assert.ok(fs.existsSync(path.join(appleDir, "PacketTunnel", "PacketTunnelProvider.swift")));
  assert.ok(fs.existsSync(path.join(appleDir, "Frameworks", "Libbox.xcframework", "Info.plist")));

  console.log("test-configure-ios.mjs PASSED");
} finally {
  fs.rmSync(tmpRoot, { recursive: true, force: true });
}
