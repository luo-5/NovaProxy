import Darwin
import Foundation
import Libbox
import Network
import NetworkExtension
import os

/// NovaProxy iOS Packet Tunnel Provider embedding sing-box 1.14 (`Libbox.xcframework`).
/// Runs inside Apple's 50 MiB Network Extension memory budget with automatic Libbox OOM
/// guard enabled and App Group shared config/cache exchange with the main Tauri app.
final class PacketTunnelProvider: NEPacketTunnelProvider {
  private static let logger = Logger(subsystem: "com.novaproxy.app.PacketTunnel", category: "Tunnel")
  private static let runtimeConfigFileName = "runtime_sing-box.json"
  private static let lastErrorFileName = "last-tunnel-error.txt"

  private let serviceQueue = DispatchQueue(label: "com.novaproxy.app.packet-tunnel.service")
  private var commandServer: LibboxCommandServer?
  private var platformInterface: NovaProxyPlatformInterface?
  private var activeAppGroupId: String = "group.com.novaproxy.app"

  private func resolveAppGroupId(from options: [String: NSObject]?) -> String {
    if let opt = options?["appGroup"] as? String, !opt.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
      return opt
    }
    if let proto = protocolConfiguration as? NETunnelProviderProtocol,
       let cfg = proto.providerConfiguration?["appGroup"] as? String,
       !cfg.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    {
      return cfg
    }
    if let configured = Bundle.main.object(forInfoDictionaryKey: "NovaProxyAppGroup") as? String,
       !configured.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    {
      return configured
    }
    return "group.com.novaproxy.app"
  }

  private func runtimeDirectory(appGroupId: String) throws -> URL {
    guard let groupRoot = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroupId) else {
      throw NSError(
        domain: "NovaProxyPacketTunnel",
        code: 2001,
        userInfo: [NSLocalizedDescriptionKey: "App Group container unavailable: \(appGroupId)"]
      )
    }
    let dir = groupRoot.appendingPathComponent("runtime", isDirectory: true)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    return dir
  }

  private func writeLastError(_ message: String) {
    guard let dir = try? runtimeDirectory(appGroupId: activeAppGroupId) else { return }
    let url = dir.appendingPathComponent(Self.lastErrorFileName)
    try? message.data(using: .utf8)?.write(to: url, options: [.atomic])
  }

  private func clearLastError() {
    guard let dir = try? runtimeDirectory(appGroupId: activeAppGroupId) else { return }
    let url = dir.appendingPathComponent(Self.lastErrorFileName)
    try? FileManager.default.removeItem(at: url)
  }

  private func readConfigJson(appGroupId: String) throws -> String {
    let dir = try runtimeDirectory(appGroupId: appGroupId)
    let cfgUrl = dir.appendingPathComponent(Self.runtimeConfigFileName)
    return try String(contentsOf: cfgUrl, encoding: .utf8)
  }

  override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
    serviceQueue.async { [weak self] in
      guard let self else {
        completionHandler(nil)
        return
      }
      self.activeAppGroupId = self.resolveAppGroupId(from: options)
      self.clearLastError()

      do {
        let runtimeDir = try self.runtimeDirectory(appGroupId: self.activeAppGroupId)
        let tempDir = runtimeDir.appendingPathComponent("tmp", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)

        let setupOptions = LibboxSetupOptions()
        setupOptions.basePath = runtimeDir.path
        setupOptions.workingPath = runtimeDir.path
        setupOptions.tempPath = tempDir.path
        setupOptions.logMaxLines = 300
        setupOptions.oomKillerEnabled = true
        setupOptions.crashReportSource = "NovaProxyPacketTunnel"
        var setupError: NSError?
        LibboxSetup(setupOptions, &setupError)
        if let setupError {
          throw setupError
        }

        let configJson = try self.readConfigJson(appGroupId: self.activeAppGroupId)
        let platform = NovaProxyPlatformInterface(tunnel: self)
        var serverError: NSError?
        guard let server = LibboxNewCommandServer(platform, platform, &serverError) else {
          throw serverError ?? NSError(
            domain: "NovaProxyPacketTunnel",
            code: 2002,
            userInfo: [NSLocalizedDescriptionKey: "Failed to create Libbox command server"]
          )
        }
        try server.start()
        try server.startOrReloadService(configJson, options: LibboxOverrideOptions())

        self.platformInterface = platform
        self.commandServer = server
        Self.logger.info("NovaProxy PacketTunnel started successfully")
        completionHandler(nil)
      } catch {
        let msg = error.localizedDescription
        Self.logger.error("NovaProxy PacketTunnel failed to start: \(msg, privacy: .public)")
        self.writeLastError(msg)
        self.teardownLocked()
        completionHandler(error)
      }
    }
  }

  override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
    serviceQueue.async { [weak self] in
      Self.logger.info("NovaProxy PacketTunnel stopping (reason=\(reason.rawValue))")
      self?.teardownLocked()
      completionHandler()
    }
  }

  override func sleep(completionHandler: @escaping () -> Void) {
    serviceQueue.async { [weak self] in
      self?.commandServer?.pause()
      completionHandler()
    }
  }

  override func wake() {
    serviceQueue.async { [weak self] in
      self?.commandServer?.wake()
    }
  }

  override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
    guard let command = String(data: messageData, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) else {
      completionHandler?(Data("error:empty message".utf8))
      return
    }
    if command == "reload" {
      serviceQueue.async { [weak self] in
        guard let self else {
          completionHandler?(Data("error:provider released".utf8))
          return
        }
        do {
          try self.reloadServiceLocked()
          completionHandler?(Data("ok".utf8))
        } catch {
          let msg = error.localizedDescription
          self.writeLastError(msg)
          completionHandler?(Data("error:\(msg)".utf8))
        }
      }
    } else {
      completionHandler?(Data("ok".utf8))
    }
  }

  func reloadServiceLocked() throws {
    guard let server = commandServer else {
      throw NSError(
        domain: "NovaProxyPacketTunnel",
        code: 2003,
        userInfo: [NSLocalizedDescriptionKey: "Libbox command server is not running"]
      )
    }
    let configJson = try readConfigJson(appGroupId: activeAppGroupId)
    try server.startOrReloadService(configJson, options: LibboxOverrideOptions())
    clearLastError()
  }

  func stopFromCommandServer() {
    serviceQueue.async { [weak self] in
      self?.teardownLocked()
      self?.cancelTunnelWithError(nil)
    }
  }

  private func teardownLocked() {
    if let server = commandServer {
      try? server.closeService()
      server.close()
      commandServer = nil
    }
    platformInterface?.reset()
    platformInterface = nil
  }
}

private final class NovaProxyStringIterator: NSObject, LibboxStringIteratorProtocol {
  private let values: [String]
  private var index = 0

  init(_ values: [String]) {
    self.values = values
  }

  func len() -> Int32 {
    Int32(values.count)
  }

  func hasNext() -> Bool {
    index < values.count
  }

  func next() -> String {
    guard index < values.count else { return "" }
    let value = values[index]
    index += 1
    return value
  }
}

private final class NovaProxyNetworkInterfaceIterator: NSObject, LibboxNetworkInterfaceIteratorProtocol {
  private let values: [LibboxNetworkInterface]
  private var index = 0

  init(_ values: [LibboxNetworkInterface]) {
    self.values = values
  }

  func hasNext() -> Bool {
    index < values.count
  }

  func next() -> LibboxNetworkInterface? {
    guard index < values.count else { return nil }
    let value = values[index]
    index += 1
    return value
  }
}

private final class NovaProxyPlatformInterface: NSObject, LibboxPlatformInterfaceProtocol, LibboxCommandServerHandlerProtocol {
  private static let logger = Logger(subsystem: "com.novaproxy.app.PacketTunnel", category: "Platform")
  private weak var tunnel: PacketTunnelProvider?
  private var pathMonitor: NWPathMonitor?
  private let monitorQueue = DispatchQueue(label: "com.novaproxy.app.packet-tunnel.netmon")
  private var currentNetworkSettings: NEPacketTunnelNetworkSettings?

  init(tunnel: PacketTunnelProvider) {
    self.tunnel = tunnel
  }

  func reset() {
    pathMonitor?.cancel()
    pathMonitor = nil
    currentNetworkSettings = nil
  }

  // MARK: - LibboxPlatformInterfaceProtocol

  func localDNSTransport() -> (any LibboxLocalDNSTransportProtocol)? {
    nil
  }

  func usePlatformAutoDetectInterfaceControl() -> Bool {
    false
  }

  func autoDetectInterfaceControl(_ fd: Int32) throws {}

  func openTun(_ options: (any LibboxTunOptionsProtocol)?, ret0_: UnsafeMutablePointer<Int32>?) throws {
    guard let tunnel else {
      throw NSError(domain: "NovaProxyPacketTunnel", code: 2100, userInfo: [NSLocalizedDescriptionKey: "Tunnel provider released"])
    }
    guard let options else {
      throw NSError(domain: "NovaProxyPacketTunnel", code: 2101, userInfo: [NSLocalizedDescriptionKey: "Nil Libbox TunOptions"])
    }
    guard let ret0_ else {
      throw NSError(domain: "NovaProxyPacketTunnel", code: 2102, userInfo: [NSLocalizedDescriptionKey: "Nil fd return pointer"])
    }

    let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
    settings.mtu = NSNumber(value: max(1280, min(1500, options.getMTU())))

    var ipv4Addresses: [String] = []
    var ipv4Masks: [String] = []
    if let iter = options.getInet4Address() {
      while iter.hasNext() {
        if let prefix = iter.next() {
          ipv4Addresses.append(prefix.address())
          ipv4Masks.append(prefix.mask())
        }
      }
    }

    var ipv6Addresses: [String] = []
    var ipv6Prefixes: [NSNumber] = []
    if let iter = options.getInet6Address() {
      while iter.hasNext() {
        if let prefix = iter.next() {
          ipv6Addresses.append(prefix.address())
          ipv6Prefixes.append(NSNumber(value: prefix.prefix()))
        }
      }
    }

    if !ipv4Addresses.isEmpty {
      let v4 = NEIPv4Settings(addresses: ipv4Addresses, subnetMasks: ipv4Masks)
      if options.getAutoRoute() {
        var included: [NEIPv4Route] = []
        if let routeIter = options.getInet4RouteAddress(), routeIter.hasNext() {
          while routeIter.hasNext() {
            if let r = routeIter.next() {
              included.append(NEIPv4Route(destinationAddress: r.address(), subnetMask: r.mask()))
            }
          }
        } else {
          included.append(NEIPv4Route.default())
        }
        var excluded: [NEIPv4Route] = []
        if let exIter = options.getInet4RouteExcludeAddress() {
          while exIter.hasNext() {
            if let r = exIter.next() {
              excluded.append(NEIPv4Route(destinationAddress: r.address(), subnetMask: r.mask()))
            }
          }
        }
        v4.includedRoutes = included
        v4.excludedRoutes = excluded
      }
      settings.ipv4Settings = v4
    }

    if !ipv6Addresses.isEmpty {
      let v6 = NEIPv6Settings(addresses: ipv6Addresses, networkPrefixLengths: ipv6Prefixes)
      if options.getAutoRoute() {
        var included: [NEIPv6Route] = []
        if let routeIter = options.getInet6RouteAddress(), routeIter.hasNext() {
          while routeIter.hasNext() {
            if let r = routeIter.next() {
              included.append(NEIPv6Route(destinationAddress: r.address(), networkPrefixLength: NSNumber(value: r.prefix())))
            }
          }
        } else {
          included.append(NEIPv6Route.default())
        }
        var excluded: [NEIPv6Route] = []
        if let exIter = options.getInet6RouteExcludeAddress() {
          while exIter.hasNext() {
            if let r = exIter.next() {
              excluded.append(NEIPv6Route(destinationAddress: r.address(), networkPrefixLength: NSNumber(value: r.prefix())))
            }
          }
        }
        v6.includedRoutes = included
        v6.excludedRoutes = excluded
      }
      settings.ipv6Settings = v6
    }

    if options.getAutoRoute() {
      let dnsMode = options.getDNSMode()?.value ?? ""
      if dnsMode != LibboxDNSModeDisabled {
        if let dnsIter = try? options.getDNSServerAddress() {
          var servers: [String] = []
          while dnsIter.hasNext() {
            let server = dnsIter.next()
            if !server.isEmpty {
              servers.append(server)
            }
          }
          if !servers.isEmpty {
            let dns = NEDNSSettings(servers: servers)
            dns.matchDomains = [""]
            dns.matchDomainsNoSearch = true
            settings.dnsSettings = dns
          }
        }
      }
    }

    currentNetworkSettings = settings
    let semaphore = DispatchSemaphore(value: 0)
    var applyError: Error?
    tunnel.setTunnelNetworkSettings(settings) { err in
      applyError = err
      semaphore.signal()
    }
    semaphore.wait()
    if let applyError {
      throw applyError
    }

    if let tunFd = tunnel.packetFlow.value(forKeyPath: "socket.fileDescriptor") as? Int32, tunFd >= 0 {
      ret0_.pointee = tunFd
      return
    }
    let scannedFd = LibboxGetTunnelFileDescriptor()
    if scannedFd >= 0 {
      ret0_.pointee = scannedFd
      return
    }
    throw NSError(
      domain: "NovaProxyPacketTunnel",
      code: 2103,
      userInfo: [NSLocalizedDescriptionKey: "Unable to resolve utun file descriptor from NEPacketTunnelFlow"]
    )
  }

  func findConnectionOwner(
    _ ipProtocol: Int32,
    sourceAddress: String?,
    sourcePort: Int32,
    destinationAddress: String?,
    destinationPort: Int32
  ) throws -> LibboxConnectionOwner {
    throw NSError(domain: "NovaProxyPacketTunnel", code: 2104, userInfo: [NSLocalizedDescriptionKey: "Not supported on iOS"])
  }

  func startDefaultInterfaceMonitor(_ listener: (any LibboxInterfaceUpdateListenerProtocol)?) throws {
    guard let listener else { return }
    pathMonitor?.cancel()
    let monitor = NWPathMonitor()
    monitor.pathUpdateHandler = { path in
      if path.status == .satisfied, let iface = path.availableInterfaces.first {
        listener.updateDefaultInterface(
          iface.name,
          interfaceIndex: Int32(iface.index),
          isExpensive: path.isExpensive,
          isConstrained: path.isConstrained
        )
      } else {
        listener.updateDefaultInterface("", interfaceIndex: -1, isExpensive: false, isConstrained: false)
      }
    }
    monitor.start(queue: monitorQueue)
    pathMonitor = monitor
  }

  func closeDefaultInterfaceMonitor(_ listener: (any LibboxInterfaceUpdateListenerProtocol)?) throws {
    pathMonitor?.cancel()
    pathMonitor = nil
  }

  func getInterfaces() throws -> any LibboxNetworkInterfaceIteratorProtocol {
    var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&ifaddrPtr) == 0, let firstAddr = ifaddrPtr else {
      return NovaProxyNetworkInterfaceIterator([])
    }
    defer { freeifaddrs(ifaddrPtr) }

    var grouped: [String: (index: Int32, flags: Int32, addresses: [String])] = [:]
    var cursor: UnsafeMutablePointer<ifaddrs>? = firstAddr
    while let current = cursor {
      let name = String(cString: current.pointee.ifa_name)
      let flags = Int32(current.pointee.ifa_flags)
      let index = Int32(if_nametoindex(name))
      var entry = grouped[name] ?? (index: index, flags: flags, addresses: [])

      if let sa = current.pointee.ifa_addr {
        let family = Int32(sa.pointee.sa_family)
        if family == AF_INET || family == AF_INET6 {
          var hostBuf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
          let saLen = socklen_t(sa.pointee.sa_len)
          if getnameinfo(sa, saLen, &hostBuf, socklen_t(hostBuf.count), nil, 0, NI_NUMERICHOST) == 0 {
            let ip = String(cString: hostBuf).split(separator: "%").first.map(String.init) ?? ""
            if !ip.isEmpty {
              let prefixLen = family == AF_INET ? 32 : 128
              entry.addresses.append("\(ip)/\(prefixLen)")
            }
          }
        }
      }
      grouped[name] = entry
      cursor = current.pointee.ifa_next
    }

    var results: [LibboxNetworkInterface] = []
    for (name, info) in grouped where !info.addresses.isEmpty {
      let item = LibboxNetworkInterface()
      item.name = name
      item.index = info.index
      item.flags = info.flags
      item.mtu = 1500
      item.type = name.hasPrefix("pdp_ip") ? LibboxInterfaceTypeCellular : (name.hasPrefix("en") ? LibboxInterfaceTypeWIFI : LibboxInterfaceTypeOther)
      item.addresses = NovaProxyStringIterator(info.addresses)
      results.append(item)
    }
    return NovaProxyNetworkInterfaceIterator(results)
  }

  func underNetworkExtension() -> Bool {
    true
  }

  func underAppStore() -> Bool {
    false
  }

  func includeAllNetworks() -> Bool {
    false
  }

  func readWIFIState() -> LibboxWIFIState? {
    nil
  }

  func clearDNSCache() {
    guard let tunnel, let settings = currentNetworkSettings else { return }
    tunnel.reasserting = true
    tunnel.setTunnelNetworkSettings(nil) { _ in
      tunnel.setTunnelNetworkSettings(settings) { _ in
        tunnel.reasserting = false
      }
    }
  }

  func send(_ notification: LibboxNotification?) throws {}

  func cancelNotification(_ identifier: String?, typeID: Int32) throws {}

  func startNeighborMonitor(_ listener: (any LibboxNeighborUpdateListenerProtocol)?) throws {}

  func closeNeighborMonitor(_ listener: (any LibboxNeighborUpdateListenerProtocol)?) throws {}

  func registerMyInterface(_ name: String?) {}

  func usePlatformShell() -> Bool {
    false
  }

  func checkPlatformShell() throws {
    throw NSError(domain: "NovaProxyPacketTunnel", code: 2105, userInfo: [NSLocalizedDescriptionKey: "Shell unsupported on iOS"])
  }

  func openShellSession(
    _ user: LibboxPlatformUser?,
    command: String?,
    environ: (any LibboxStringIteratorProtocol)?,
    term: String?,
    rows: Int32,
    cols: Int32
  ) throws -> any LibboxShellSessionProtocol {
    throw NSError(domain: "NovaProxyPacketTunnel", code: 2105, userInfo: [NSLocalizedDescriptionKey: "Shell unsupported on iOS"])
  }

  func lookupUser(_ username: String?) throws -> LibboxPlatformUser {
    throw NSError(domain: "NovaProxyPacketTunnel", code: 2106, userInfo: [NSLocalizedDescriptionKey: "User lookup unsupported on iOS"])
  }

  func lookupSFTPServer(_ error: NSErrorPointer) -> String {
    ""
  }

  func readSystemSSHHostKey(_ error: NSErrorPointer) -> String {
    ""
  }

  func tailscaleHostname() -> String {
    "novaproxy-ios"
  }

  func usePlatformBridge() -> Bool {
    false
  }

  func createBridge(_ options: LibboxBridgeOptions?) throws -> any LibboxBridgeSessionProtocol {
    throw NSError(domain: "NovaProxyPacketTunnel", code: 2107, userInfo: [NSLocalizedDescriptionKey: "Bridge unsupported on iOS"])
  }

  // MARK: - LibboxCommandServerHandlerProtocol

  func serviceStop() throws {
    tunnel?.stopFromCommandServer()
  }

  func serviceReload() throws {
    try tunnel?.reloadServiceLocked()
  }

  func getSystemProxyStatus() throws -> LibboxSystemProxyStatus {
    let status = LibboxSystemProxyStatus()
    status.available = false
    status.enabled = false
    return status
  }

  func setSystemProxyEnabled(_ isEnabled: Bool) throws {}

  func triggerNativeCrash() throws {}

  func writeDebugMessage(_ message: String?) {
    guard let message, !message.isEmpty else { return }
    Self.logger.debug("\(message, privacy: .public)")
  }

  func connectSSHAgent(_ ret0_: UnsafeMutablePointer<Int32>?) throws {
    throw NSError(domain: "NovaProxyPacketTunnel", code: 2108, userInfo: [NSLocalizedDescriptionKey: "SSH agent unsupported on iOS"])
  }
}
