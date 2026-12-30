// swift-tools-version:5.7
import PackageDescription

let package = Package(
  name: "tauri-plugin-ios-vpn",
  platforms: [
    .iOS(.v15),
  ],
  products: [
    .library(
      name: "tauri-plugin-ios-vpn",
      type: .static,
      targets: ["tauri-plugin-ios-vpn"]
    )
  ],
  dependencies: [
    .package(name: "Tauri", path: "../.tauri/tauri-api")
  ],
  targets: [
    .target(
      name: "tauri-plugin-ios-vpn",
      dependencies: [
        .byName(name: "Tauri")
      ],
      path: "Sources"
    )
  ]
)
