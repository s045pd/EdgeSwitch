// swift-tools-version: 5.9
import PackageDescription
let package = Package(name: "EdgeSwitch", platforms: [.macOS(.v14)], products: [.library(name: "EdgeSwitchCore", targets: ["EdgeSwitchCore"])], targets: [.target(name: "EdgeSwitchCore"), .testTarget(name: "EdgeSwitchCoreTests", dependencies: ["EdgeSwitchCore"])])
