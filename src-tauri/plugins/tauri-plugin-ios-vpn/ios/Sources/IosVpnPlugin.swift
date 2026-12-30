import Foundation
import NetworkExtension
import Security
import SwiftRs
import Tauri
import UIKit
import WebKit

private struct StartIosVpnArgs: Decodable {
  let configJson: String
  let clashApiPort: Int?
  let clashApiSecret: String?
  let activeNodeName: String?
  let tunMtu: Int?
}

private struct WriteClipboardArgs: Decodable {
  let text: String
}

private struct PrepareVpnResponse: Encodable {
  let granted: Bool
}

private struct AppGroupDirResponse: Encodable {
  let path: String?
}

private struct MasterKeyResponse: Encodable {
  let keyBase64: String
}

private struct ClipboardTextResponse: Encodable {
  let text: String
}

private struct PendingDeepLinksResponse: Encodable {
  let urls: [String]
}

private struct IosVpnStatusResponse: Encodable {
  let running: Bool
  let state: String
  let prepared: Bool
  let appGroupDir: String?
  let activeNodeName: String?
  let lastError: String?
}

private struct VpnStateEvent: Encodable {
  let running: Bool
  let state: String
}

private struct BoolActionResponse: Encodable {
  let ok: Bool
}

final class IosVpnPlugin: Plugin {
  private static let keychainService = "com.novaproxy.ios"
  private static let keychainAccount = "db-master-key"
  private static let activeNodeDefaultsKey = "novaproxy.active_node_name"
  private static let lastErrorFileName = "last-tunnel-error.txt"
  private static let runtimeConfigFileName = "runtime_sing-box.json"

  private var statusObserver: NSObjectProtocol?
  private var pendingDeepLinks: [String] = []
  private let deepLinkLock = NSLock()

  @objc override public func load(webview: WKWebView) {
    super.load(webview: webview)
    statusObserver = NotificationCenter.default.addObserver(
      forName: .NEVPNStatusDidChange,
      object: nil,
      queue: .main
    ) { [weak self] notification in
      guard let self else { return }
      let status = (notification.object as? NEVPNConnection)?.status ?? .invalid
      try? self.trigger(
        "vpn-state-changed",
        data: VpnStateEvent(
          running: status == .connected || status == .reasserting,
          state: Self.statusString(status)
        )
      )
    }
  }

  deinit {
    if let observer = statusObserver {
      NotificationCenter.default.removeObserver(observer)
    }
  }

  private func resolvedBundleId() -> String {
    Bundle.main.bundleIdentifier ?? "com.novaproxy.app"
  }

  private func resolvedAppGroupId() -> String {
    if let configured = Bundle.main.object(forInfoDictionaryKey: "NovaProxyAppGroup") as? String {
      let trimmed = configured.trimmingCharacters(in: .whitespacesAndNewlines)
      if !trimmed.isEmpty {
        return trimmed
      }
    }
    return "group.\(resolvedBundleId())"
  }

  private func resolvedTunnelBundleId() -> String {
    if let configured = Bundle.main.object(forInfoDictionaryKey: "NovaProxyTunnelBundleId") as? String {
      let trimmed = configured.trimmingCharacters(in: .whitespacesAndNewlines)
      if !trimmed.isEmpty {
        return trimmed
      }
    }
    return "\(resolvedBundleId()).PacketTunnel"
  }

  private func sharedContainerDirectory() -> URL? {
    FileManager.default.containerURL(
      forSecurityApplicationGroupIdentifier: resolvedAppGroupId()
    )
  }

  private func runtimeDirectory() throws -> URL {
    guard let groupRoot = sharedContainerDirectory() else {
      throw NSError(
        domain: "NovaProxyIosVpn",
        code: 1001,
        userInfo: [
          NSLocalizedDescriptionKey:
            "无法访问 App Group 共享容器 (\(resolvedAppGroupId()))，请检查签名证书的 App Groups 权限"
        ]
      )
    }
    let dir = groupRoot.appendingPathComponent("runtime", isDirectory: true)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    return dir
  }

  private func writeSharedConfig(_ configJson: String) throws -> URL {
    let dir = try runtimeDirectory()
    let configUrl = dir.appendingPathComponent(Self.runtimeConfigFileName)
    guard let data = configJson.data(using: .utf8) else {
      throw NSError(
        domain: "NovaProxyIosVpn",
        code: 1002,
        userInfo: [NSLocalizedDescriptionKey: "无法将 iOS 隧道配置编码为 UTF-8"]
      )
    }
    try data.write(to: configUrl, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    return configUrl
  }

  private func readLastTunnelError() -> String? {
    guard let groupRoot = sharedContainerDirectory() else { return nil }
    let errUrl = groupRoot
      .appendingPathComponent("runtime", isDirectory: true)
      .appendingPathComponent(Self.lastErrorFileName)
    guard let text = try? String(contentsOf: errUrl, encoding: .utf8) else { return nil }
    let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
    return trimmed.isEmpty ? nil : trimmed
  }

  private func clearLastTunnelError() {
    guard let groupRoot = sharedContainerDirectory() else { return }
    let errUrl = groupRoot
      .appendingPathComponent("runtime", isDirectory: true)
      .appendingPathComponent(Self.lastErrorFileName)
    try? FileManager.default.removeItem(at: errUrl)
  }

  private func loadOrCreateManager(completion: @escaping (Result<NETunnelProviderManager, Error>) -> Void) {
    NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, error in
      guard let self else { return }
      if let error {
        completion(.failure(error))
        return
      }
      let tunnelId = self.resolvedTunnelBundleId()
      let manager = managers?.first(where: { mgr in
        (mgr.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == tunnelId
      }) ?? managers?.first ?? NETunnelProviderManager()

      let proto = (manager.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
      proto.providerBundleIdentifier = tunnelId
      proto.serverAddress = "NovaProxy"
      proto.providerConfiguration = [
        "appGroup": self.resolvedAppGroupId()
      ]
      manager.protocolConfiguration = proto
      manager.localizedDescription = "NovaProxy"
      manager.isEnabled = true

      manager.saveToPreferences { saveError in
        if let saveError {
          completion(.failure(saveError))
          return
        }
        manager.loadFromPreferences { reloadError in
          if let reloadError {
            completion(.failure(reloadError))
            return
          }
          completion(.success(manager))
        }
      }
    }
  }

  private static func statusString(_ status: NEVPNStatus) -> String {
    switch status {
    case .invalid: return "invalid"
    case .disconnected: return "stopped"
    case .connecting: return "starting"
    case .connected: return "running"
    case .reasserting: return "starting"
    case .disconnecting: return "stopping"
    @unknown default: return "unknown"
    }
  }

  @objc public func prepareVpn(_ invoke: Invoke) {
    loadOrCreateManager { result in
      switch result {
      case .success:
        invoke.resolve(PrepareVpnResponse(granted: true))
      case .failure(let error):
        invoke.reject("准备 iOS VPN 配置失败：\(error.localizedDescription)")
      }
    }
  }

  @objc public func startVpn(_ invoke: Invoke) {
    let args: StartIosVpnArgs
    do {
      args = try invoke.parseArgs(StartIosVpnArgs.self)
      _ = try writeSharedConfig(args.configJson)
      clearLastTunnelError()
    } catch {
      invoke.reject(error.localizedDescription)
      return
    }

    if let nodeName = args.activeNodeName {
      UserDefaults(suiteName: resolvedAppGroupId())?.set(nodeName, forKey: Self.activeNodeDefaultsKey)
    }

    let appGroup = resolvedAppGroupId()
    loadOrCreateManager { result in
      switch result {
      case .failure(let error):
        invoke.reject("加载 iOS VPN 配置失败：\(error.localizedDescription)")
      case .success(let manager):
        do {
          var startOpts: [String: NSObject] = [
            "appGroup": appGroup as NSString,
            "tunMtu": NSNumber(value: args.tunMtu ?? 1400),
          ]
          if let port = args.clashApiPort {
            startOpts["clashApiPort"] = NSNumber(value: port)
          }
          try (manager.connection as? NETunnelProviderSession)?.startTunnel(options: startOpts)
          invoke.resolve(BoolActionResponse(ok: true))
        } catch {
          invoke.reject("启动 iOS PacketTunnel 失败：\(error.localizedDescription)")
        }
      }
    }
  }

  @objc public func reloadVpn(_ invoke: Invoke) {
    let args: StartIosVpnArgs
    do {
      args = try invoke.parseArgs(StartIosVpnArgs.self)
      _ = try writeSharedConfig(args.configJson)
      clearLastTunnelError()
    } catch {
      invoke.reject(error.localizedDescription)
      return
    }

    if let nodeName = args.activeNodeName {
      UserDefaults(suiteName: resolvedAppGroupId())?.set(nodeName, forKey: Self.activeNodeDefaultsKey)
    }

    NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, error in
      guard let self else { return }
      if let error {
        invoke.reject("读取 iOS VPN 配置失败：\(error.localizedDescription)")
        return
      }
      let tunnelId = self.resolvedTunnelBundleId()
      guard
        let manager = managers?.first(where: { mgr in
          (mgr.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == tunnelId
        }) ?? managers?.first,
        let session = manager.connection as? NETunnelProviderSession,
        session.status == .connected || session.status == .reasserting
      else {
        self.startVpn(invoke)
        return
      }

      guard let payload = "reload".data(using: .utf8) else {
        invoke.reject("无法编码热重载消息")
        return
      }
      do {
        try session.sendProviderMessage(payload) { response in
          if let response, let msg = String(data: response, encoding: .utf8), msg.hasPrefix("error:") {
            invoke.reject(String(msg.dropFirst("error:".count)))
          } else {
            invoke.resolve(BoolActionResponse(ok: true))
          }
        }
      } catch {
        invoke.reject("通知 iOS PacketTunnel 热重载失败：\(error.localizedDescription)")
      }
    }
  }

  @objc public func stopVpn(_ invoke: Invoke) {
    NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, error in
      guard let self else { return }
      if let error {
        invoke.reject("停止 iOS VPN 失败：\(error.localizedDescription)")
        return
      }
      let tunnelId = self.resolvedTunnelBundleId()
      if let manager = managers?.first(where: { mgr in
        (mgr.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == tunnelId
      }) ?? managers?.first {
        manager.connection.stopVPNTunnel()
      }
      invoke.resolve(BoolActionResponse(ok: true))
    }
  }

  @objc public func getVpnStatus(_ invoke: Invoke) {
    let groupPath = sharedContainerDirectory()?.path
    let activeNode = UserDefaults(suiteName: resolvedAppGroupId())?.string(forKey: Self.activeNodeDefaultsKey)
    let lastError = readLastTunnelError()
    let tunnelId = resolvedTunnelBundleId()

    NETunnelProviderManager.loadAllFromPreferences { managers, error in
      if let error {
        invoke.resolve(
          IosVpnStatusResponse(
            running: false,
            state: "stopped",
            prepared: false,
            appGroupDir: groupPath,
            activeNodeName: activeNode,
            lastError: error.localizedDescription
          )
        )
        return
      }
      let manager = managers?.first(where: { mgr in
        (mgr.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == tunnelId
      }) ?? managers?.first
      let status = manager?.connection.status ?? .disconnected
      let running = status == .connected || status == .reasserting
      invoke.resolve(
        IosVpnStatusResponse(
          running: running,
          state: Self.statusString(status),
          prepared: manager != nil,
          appGroupDir: groupPath,
          activeNodeName: activeNode,
          lastError: running ? nil : lastError
        )
      )
    }
  }

  @objc public func getAppGroupDir(_ invoke: Invoke) {
    invoke.resolve(AppGroupDirResponse(path: sharedContainerDirectory()?.path))
  }

  @objc public func getOrCreateMasterKey(_ invoke: Invoke) {
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: Self.keychainService,
      kSecAttrAccount as String: Self.keychainAccount,
      kSecReturnData as String: true,
      kSecMatchLimit as String: kSecMatchLimitOne,
    ]

    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    if status == errSecSuccess, let data = item as? Data, data.count == 32 {
      invoke.resolve(MasterKeyResponse(keyBase64: data.base64EncodedString()))
      return
    }
    if status != errSecItemNotFound && status != errSecSuccess {
      invoke.reject("读取 iOS Keychain 主密钥失败 (OSStatus=\(status))")
      return
    }

    var keyBytes = [UInt8](repeating: 0, count: 32)
    let rndStatus = SecRandomCopyBytes(kSecRandomDefault, keyBytes.count, &keyBytes)
    guard rndStatus == errSecSuccess else {
      invoke.reject("生成 iOS 安全随机主密钥失败 (OSStatus=\(rndStatus))")
      return
    }
    let keyData = Data(keyBytes)
    let addQuery: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: Self.keychainService,
      kSecAttrAccount as String: Self.keychainAccount,
      kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
      kSecValueData as String: keyData,
    ]
    let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
    if addStatus == errSecDuplicateItem {
      // Handle rare concurrent launch race by re-reading the persisted key.
      var retryItem: CFTypeRef?
      let retryStatus = SecItemCopyMatching(query as CFDictionary, &retryItem)
      if retryStatus == errSecSuccess, let existing = retryItem as? Data, existing.count == 32 {
        invoke.resolve(MasterKeyResponse(keyBase64: existing.base64EncodedString()))
        return
      }
    }
    guard addStatus == errSecSuccess else {
      invoke.reject("写入 iOS Keychain 主密钥失败 (OSStatus=\(addStatus))")
      return
    }
    invoke.resolve(MasterKeyResponse(keyBase64: keyData.base64EncodedString()))
  }

  @objc public func readClipboardText(_ invoke: Invoke) {
    DispatchQueue.main.async {
      invoke.resolve(ClipboardTextResponse(text: UIPasteboard.general.string ?? ""))
    }
  }

  @objc public func writeClipboardText(_ invoke: Invoke) {
    do {
      let args = try invoke.parseArgs(WriteClipboardArgs.self)
      DispatchQueue.main.async {
        UIPasteboard.general.setItems(
          [["public.utf8-plain-text": args.text]],
          options: [.localOnly: true]
        )
        invoke.resolve(BoolActionResponse(ok: true))
      }
    } catch {
      invoke.reject(error.localizedDescription)
    }
  }

  @objc public func takePendingDeepLinks(_ invoke: Invoke) {
    deepLinkLock.lock()
    let links = pendingDeepLinks
    pendingDeepLinks.removeAll()
    deepLinkLock.unlock()
    invoke.resolve(PendingDeepLinksResponse(urls: links))
  }
}

@_cdecl("init_plugin_ios_vpn")
public func initPlugin() -> Plugin {
  return IosVpnPlugin()
}
