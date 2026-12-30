#!/usr/bin/env node
/**
 * Idempotently configures the Tauri-generated iOS XcodeGen project (`src-tauri/gen/apple`):
 * 1. Copies `PacketTunnel` Network Extension sources, Info.plist, and Entitlements
 *    plus `Libbox.xcframework` into `src-tauri/gen/apple/`.
 * 2. Patches `project.yml` with iOS 15.0 deployment target, App Group / URL scheme Info.plist
 *    entries (`novaproxy://`, `clash://`), `NetworkExtension.framework`, embedded `PacketTunnel`
 *    app-extension target, and `Libbox.xcframework` linkage.
 * 3. Regenerates `NovaProxy.xcodeproj` via `xcodegen` (unless `--no-xcodegen` is passed).
 */
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function parseArgValue(argv, flag) {
  const idx = argv.indexOf(flag);
  return idx >= 0 && idx + 1 < argv.length ? argv[idx + 1] : null;
}

const projectRoot = path.resolve(
  parseArgValue(process.argv, "--project-root") || path.resolve(__dirname, "..")
);
const appleDir = path.join(projectRoot, "src-tauri", "gen", "apple");
const projectYmlPath = path.join(appleDir, "project.yml");
const extensionSrcDir = path.join(projectRoot, "src-tauri", "ios-extension");
const noXcodegen = process.argv.includes("--no-xcodegen");
const bundleId = parseArgValue(process.argv, "--bundle-id") || "com.novaproxy.app";
const appGroupId = parseArgValue(process.argv, "--app-group") || `group.${bundleId}`;
const tunnelBundleId = `${bundleId}.PacketTunnel`;

const packageJsonPath = path.join(projectRoot, "package.json");
let appVersion = "0.2.35";
if (fs.existsSync(packageJsonPath)) {
  try {
    appVersion = JSON.parse(fs.readFileSync(packageJsonPath, "utf8")).version || appVersion;
  } catch {
    // Keep default fallback version when invoked against a synthetic fixture root.
  }
}

function copyDirRecursive(src, dst) {
  fs.mkdirSync(dst, { recursive: true });
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    const srcPath = path.join(src, entry.name);
    const dstPath = path.join(dst, entry.name);
    if (entry.isDirectory()) {
      copyDirRecursive(srcPath, dstPath);
    } else if (entry.isSymbolicLink()) {
      const target = fs.readlinkSync(srcPath);
      try {
        fs.unlinkSync(dstPath);
      } catch {
        // Ignore if destination symlink did not exist.
      }
      fs.symlinkSync(target, dstPath);
    } else {
      fs.copyFileSync(srcPath, dstPath);
    }
  }
}

function replaceGroupPlaceholder(filePath) {
  if (!fs.existsSync(filePath)) return;
  const content = fs
    .readFileSync(filePath, "utf8")
    .replaceAll("group.com.novaproxy.app", appGroupId);
  fs.writeFileSync(filePath, content, "utf8");
}

function detectIosTargetName(yml) {
  const match = yml.match(/^  ([A-Za-z0-9_]+_iOS):\s*$/m);
  return match ? match[1] : "NovaProxy_iOS";
}

function patchProjectYml(rawYml, targetName, hasLibbox) {
  let yml = rawYml.replace(/\r\n/g, "\n");

  // 1. Ensure iOS deployment target is >= 15.0 (required by Libbox.xcframework & modern NE APIs).
  yml = yml.replace(/(deploymentTarget:\n\s+iOS:\s*)["']?[0-9.]+["']?/, '$1"15.0"');

  // 2. Remove any previously injected PacketTunnel target block so re-runs are strictly idempotent.
  yml = yml.replace(/\n  # BEGIN NOVAPROXY_IOS_PACKET_TUNNEL[\s\S]*?# END NOVAPROXY_IOS_PACKET_TUNNEL\n?/g, "\n");
  yml = yml.replace(/\n        # BEGIN NOVAPROXY_IOS_PLIST[\s\S]*?# END NOVAPROXY_IOS_PLIST/g, "");
  yml = yml.replace(/\n      # BEGIN NOVAPROXY_IOS_DEPS[\s\S]*?# END NOVAPROXY_IOS_DEPS/g, "");

  // 3. Inject NovaProxy App Group, Tunnel Bundle ID, and deep-link URL schemes into main app Info.plist.
  const plistBlock = `
        # BEGIN NOVAPROXY_IOS_PLIST
        NovaProxyAppGroup: "${appGroupId}"
        NovaProxyTunnelBundleId: "${tunnelBundleId}"
        CFBundleURLTypes:
          - CFBundleURLName: "${bundleId}"
            CFBundleURLSchemes:
              - novaproxy
              - clash
        # END NOVAPROXY_IOS_PLIST`;

  if (yml.includes("CFBundleVersion:")) {
    yml = yml.replace(/(CFBundleVersion:\s*[^\n]+)/, `$1${plistBlock}`);
  } else {
    throw new Error("Could not locate CFBundleVersion in project.yml to inject iOS Info.plist keys");
  }

  // 4. Add NetworkExtension.framework & embedded PacketTunnel.appex dependency to main iOS target.
  const depsBlock = `
      # BEGIN NOVAPROXY_IOS_DEPS
      - sdk: NetworkExtension.framework
      - target: PacketTunnel
        embed: true
      # END NOVAPROXY_IOS_DEPS`;

  if (yml.includes("- sdk: WebKit.framework")) {
    yml = yml.replace(/(- sdk: WebKit\.framework)/, `$1${depsBlock}`);
  } else {
    throw new Error("Could not locate WebKit.framework dependency in project.yml");
  }

  // 5. Append the PacketTunnel Network Extension target.
  const libboxDep = hasLibbox
    ? `      - framework: Frameworks/Libbox.xcframework\n        embed: false\n`
    : "";

  const packetTunnelBlock = `
  # BEGIN NOVAPROXY_IOS_PACKET_TUNNEL
  PacketTunnel:
    type: app-extension
    platform: iOS
    deploymentTarget: "15.0"
    sources:
      - path: PacketTunnel
        excludes:
          - Info.plist
          - "*.entitlements"
    info:
      path: PacketTunnel/Info.plist
    entitlements:
      path: PacketTunnel/PacketTunnel.entitlements
    settings:
      base:
        PRODUCT_NAME: PacketTunnel
        PRODUCT_BUNDLE_IDENTIFIER: ${tunnelBundleId}
        MARKETING_VERSION: "${appVersion}"
        CURRENT_PROJECT_VERSION: "${appVersion}"
        APPLICATION_EXTENSION_API_ONLY: YES
        ENABLE_BITCODE: false
        SWIFT_VERSION: "5.0"
        CODE_SIGN_ENTITLEMENTS: PacketTunnel/PacketTunnel.entitlements
        FRAMEWORK_SEARCH_PATHS: $(inherited) $(PROJECT_DIR)/Frameworks
        EXCLUDED_ARCHS[sdk=iphoneos*]: x86_64
    dependencies:
${libboxDep}      - sdk: NetworkExtension.framework
      - sdk: Network.framework
      - sdk: libresolv.tbd
  # END NOVAPROXY_IOS_PACKET_TUNNEL
`;

  if (!yml.endsWith("\n")) {
    yml += "\n";
  }
  yml += packetTunnelBlock;

  // Verify the main target still references its entitlements file cleanly.
  const mainEntitlementsRel = `${targetName}/${targetName}.entitlements`;
  if (!yml.includes(mainEntitlementsRel)) {
    throw new Error(`Expected main target entitlements reference '${mainEntitlementsRel}' in project.yml`);
  }

  return yml;
}

if (!fs.existsSync(projectYmlPath)) {
  console.error(`iOS project not initialized at ${projectYmlPath}. Run 'pnpm tauri ios init --ci' first.`);
  process.exit(1);
}

const rawYml = fs.readFileSync(projectYmlPath, "utf8");
const targetName = detectIosTargetName(rawYml);

// Copy main app entitlements into `<appleDir>/<targetName>/<targetName>.entitlements`.
const mainEntitlementsSrc = path.join(extensionSrcDir, "NovaProxy_iOS.entitlements");
const mainEntitlementsDst = path.join(appleDir, targetName, `${targetName}.entitlements`);
fs.mkdirSync(path.dirname(mainEntitlementsDst), { recursive: true });
fs.copyFileSync(mainEntitlementsSrc, mainEntitlementsDst);
replaceGroupPlaceholder(mainEntitlementsDst);

// Copy PacketTunnel extension sources, Info.plist, and Entitlements.
const tunnelSrc = path.join(extensionSrcDir, "PacketTunnel");
const tunnelDst = path.join(appleDir, "PacketTunnel");
copyDirRecursive(tunnelSrc, tunnelDst);
replaceGroupPlaceholder(path.join(tunnelDst, "Info.plist"));
replaceGroupPlaceholder(path.join(tunnelDst, "PacketTunnel.entitlements"));

// Copy Libbox.xcframework when built into src-tauri/ios-extension/Frameworks.
const libboxSrc = path.join(extensionSrcDir, "Frameworks", "Libbox.xcframework");
const libboxDst = path.join(appleDir, "Frameworks", "Libbox.xcframework");
const hasLibbox = fs.existsSync(path.join(libboxSrc, "Info.plist"));
if (hasLibbox) {
  fs.rmSync(libboxDst, { recursive: true, force: true });
  copyDirRecursive(libboxSrc, libboxDst);
} else {
  console.warn(`WARN: Libbox.xcframework not found at ${libboxSrc}; PacketTunnel will need Libbox before linking.`);
}

const updatedYml = patchProjectYml(rawYml, targetName, hasLibbox);
fs.writeFileSync(projectYmlPath, updatedYml, "utf8");
console.log(
  `Configured iOS XcodeGen spec (${targetName} + PacketTunnel, bundleId=${bundleId}, appGroup=${appGroupId}, libbox=${hasLibbox}).`
);

if (!noXcodegen) {
  execFileSync("xcodegen", ["generate", "--spec", projectYmlPath], {
    cwd: appleDir,
    stdio: "inherit",
  });
  console.log("Regenerated Xcode project via xcodegen cleanly.");
}
