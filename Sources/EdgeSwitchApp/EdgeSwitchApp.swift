import SwiftUI
import AppKit
@main struct EdgeSwitchApp: App {
    @StateObject private var model = AppModel()
    private var menuVisualPreview:Bool { model.testing && CommandLine.arguments.contains("--visual-menu-preview") }
    var body: some Scene {
        WindowGroup("EdgeSwitch",id:menuVisualPreview ? "visual-menu-preview" : "main") {
            Group {
                if menuVisualPreview {
                    // Exact menu component in its own isolated preview host; no alternate layout.
                    EdgeSwitchQuickPanel().fixedSize()
                } else { ContentView() }
            }.environmentObject(model).background(CompactWindowSize(menuPreview:menuVisualPreview)).ignoresSafeArea(.container,edges:.top)
        }
            .windowStyle(.hiddenTitleBar)
            .defaultSize(width:menuVisualPreview ? GraphiteMetrics.menuWidth : GraphiteMetrics.mainWidth,height:menuVisualPreview ? 1 : GraphiteMetrics.mainHeight)
            .windowResizability(.contentSize)
            .commands {
                CommandGroup(replacing:.newItem) { Button("添加域名…") { model.showAddDomain = true }.keyboardShortcut("n") }
                CommandGroup(replacing:.appSettings) { Button("设置与辅助服务…") { model.showSettings = true }.keyboardShortcut(",") }
                CommandMenu("解析覆盖") {
                    Button("寻找可用线路") { model.findAvailableRoutes() }.keyboardShortcut("r",modifiers:[.command,.shift]).disabled(model.busy || model.selectedDomain == nil || model.snapshot.pending != nil)
                    Button("恢复系统解析…") { model.prepareRestore() }.disabled(model.busy || model.selectedDomain == nil)
                    Button("撤销最近一次规则变更…") { model.prepareUndo() }.keyboardShortcut("z").disabled(model.busy || model.snapshot.undo == nil)
                }
            }
        MenuBarExtra { EdgeSwitchQuickPanel().environmentObject(model).preferredColorScheme(.dark) } label: {
            Label("\(model.overrideCount)\(model.hasUncertainty ? " !" : "")",systemImage:"network")
        }.menuBarExtraStyle(.window)
    }
}

struct CompactWindowSize:NSViewRepresentable {
    var menuPreview = false
    func makeNSView(context:Context) -> NSView { let view = CompactSizingView(); view.menuPreview = menuPreview; return view }
    func updateNSView(_ nsView:NSView,context:Context) {}
}
final class CompactSizingView:NSView {
    var menuPreview = false
    private var applied = false
    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        guard !applied,let window else { return }; applied = true
        window.appearance = NSAppearance(named:.darkAqua)
        window.backgroundColor = NSColor(red:0.125,green:0.145,blue:0.165,alpha:1)
        window.titlebarAppearsTransparent = true
        window.isMovableByWindowBackground = true
        if menuPreview {
            // Hide only native window chrome in the explicit UI-testing preview host.
            for button in [NSWindow.ButtonType.closeButton,.miniaturizeButton,.zoomButton] { window.standardWindowButton(button)?.isHidden = true }
        } else {
            DispatchQueue.main.async { window.setContentSize(NSSize(width:GraphiteMetrics.mainWidth,height:GraphiteMetrics.mainHeight)) }
        }
    }
}
