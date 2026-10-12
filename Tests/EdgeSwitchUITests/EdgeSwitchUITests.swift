import XCTest
final class EdgeSwitchUITests:XCTestCase {
    var app:XCUIApplication!
    override func setUpWithError() throws {
        continueAfterFailure = false
        app = XCUIApplication(); app.launchArguments = ["--ui-testing"]
        // Select the transport fixture before a single launch. Focused A observed missing /
        // disappearing controls across two launches; C verifies this simpler startup boundary.
        if name.contains("testDNSChoiceAndCancellation") { app.launchArguments.append("--discovery-slow-fixture") }
        if name.contains("testAllFailedDiscovery") { app.launchArguments.append("--discovery-all-failed-fixture") }
        if name.contains("testDisappearedAppliedAddress") { app.launchArguments.append("--discovery-applied-fixture") }
        app.launch(); app.activate()
        XCTAssertTrue(app.windows["main-AppWindow-1"].waitForExistence(timeout:10))
    }
    override func tearDownWithError() throws { app.terminate() }
    func testCompactWindow() throws {
        XCTAssertTrue(app.windows.firstMatch.waitForExistence(timeout:10))
        XCTAssertEqual(app.windows.count,1)
        XCTAssertLessThanOrEqual(app.windows.firstMatch.frame.width,900)
        XCTAssertLessThanOrEqual(app.windows.firstMatch.frame.height,680)
    }
    func testDomainOnlyAutoDiscoveryRecommendsWithoutManualIP() throws {
        let before = try Data(contentsOf:URL(fileURLWithPath:"/private/etc/hosts"))
        let addButton = app.buttons["emptyAddDomain"]; XCTAssertTrue(addButton.waitForExistence(timeout:10)); addButton.click()
        let input = app.textFields["domainInput"]; XCTAssertTrue(input.waitForExistence(timeout:5)); input.click(); input.typeText("wss://edgeswitch-check.example:8443/ws")
        XCTAssertTrue(app.popUpButtons["discoveryDNSPicker"].exists)
        XCTAssertEqual(app.buttons["confirmDomain"].label,"添加并检测")
        app.buttons["confirmDomain"].click()
        let recommended = app.buttons["applyRecommended"]
        XCTAssertTrue(recommended.waitForExistence(timeout:15))
        waitEnabled(recommended)
        assertVisibleText("测试数据 · 非真实网络 · 禁止系统写入")
        XCTAssertFalse(app.textViews["ipInput"].exists)
        XCTAssertFalse(app.checkBoxes["candidate-104.16.1.1"].exists,"原始 IP 勾选仅在高级区")
        recommended.click()
        XCTAssertTrue(app.scrollViews["mappingDiff"].waitForExistence(timeout:5))
        app.buttons["取消"].click()
        XCTAssertEqual(before,try Data(contentsOf:URL(fileURLWithPath:"/private/etc/hosts")))
        let shot = XCTAttachment(screenshot:app.windows["main-AppWindow-1"].screenshot()); shot.name = "Automatic discovery and recommended route (isolated UI test)"; shot.lifetime = .keepAlways; self.add(shot)
    }
    func testEmptyAddURLCandidateAndSafePreview() throws {
        let add = app.buttons["emptyAddDomain"]; XCTAssertTrue(add.waitForExistence(timeout:10)); add.click()
        let input = app.textFields["domainInput"]; XCTAssertTrue(input.waitForExistence(timeout:5)); input.click(); input.typeText("https://Example.com:8443/health")
        app.buttons["addDomainOnly"].click()
        assertSelectedHostname("example.com")
        XCTAssertTrue(app.staticTexts.containing(NSPredicate(format:"label CONTAINS %@ OR value CONTAINS %@","8443","8443")).firstMatch.waitForExistence(timeout:5))
        expandAdvanced()
        app.buttons["addIPs"].click(); let ips = app.textViews["ipInput"]; XCTAssertTrue(ips.waitForExistence(timeout:5)); ips.click(); ips.typeText("1.1.1.1")
        app.buttons["confirmIPs"].click()
        let candidate = app.checkBoxes["candidate-1.1.1.1"]; XCTAssertTrue(candidate.waitForExistence(timeout:5)); candidate.click()
        app.buttons["applySelected"].click(); let diff = app.scrollViews["mappingDiff"]; XCTAssertTrue(diff.waitForExistence(timeout:5))
        app.buttons["confirmWrite"].click(); XCTAssertTrue(app.buttons["知道了"].waitForExistence(timeout:10))
        XCTAssertTrue(app.staticTexts.containing(NSPredicate(format:"label CONTAINS %@ OR value CONTAINS %@","没有写入","没有写入")).firstMatch.exists)
        app.typeKey(.escape,modifierFlags:[])
        let screenshot = XCTAttachment(screenshot:app.windows["main-AppWindow-1"].screenshot()); screenshot.name = "Compact domain and IP controls"; screenshot.lifetime = .keepAlways; self.add(screenshot)
    }
    func testRejectsCredentialsWithoutAddingDomain() throws {
        app.buttons["emptyAddDomain"].click(); app.textFields["domainInput"].click(); app.textFields["domainInput"].typeText("https://user:pass@example.com")
        app.buttons["confirmDomain"].click(); XCTAssertTrue(app.staticTexts["domainValidationError"].waitForExistence(timeout:5))
        XCTAssertTrue(app.textFields["domainInput"].exists)
    }
    func testMenuBarPreviewCancelAndUnapprovedWriteCannotChangeHosts() throws {
        let before = try Data(contentsOf:URL(fileURLWithPath:"/private/etc/hosts"))
        addDomain("wss://edgeswitch-check.example:8443/ws",find:true)
        waitEnabled(app.buttons["applyRecommended"])
        openMenuPanel()
        let candidate = app.buttons["quickApply-104.16.1.1"]
        let candidateVisible = candidate.waitForExistence(timeout:5)
        if !candidateVisible {
            let dialogButtons = app.dialogs.allElementsBoundByIndex.map { $0.buttons.allElementsBoundByIndex.map(\.identifier) }
            let windowIdentifiers = app.windows.allElementsBoundByIndex.map(\.identifier)
            print("DIAGNOSTIC own-app menu dialog button identifiers: \(dialogButtons)")
            print("DIAGNOSTIC own-app window identifiers: \(windowIdentifiers)")
        }
        XCTAssertTrue(candidateVisible); XCTAssertFalse(app.buttons["quickApply-104.18.1.1"].exists); candidate.click()
        let confirmation = app.buttons["quickConfirm"]
        XCTAssertTrue(confirmation.waitForExistence(timeout:5))
        XCTAssertEqual(before,try Data(contentsOf:URL(fileURLWithPath:"/private/etc/hosts")))
        app.buttons["quickCancel"].click(); XCTAssertTrue(candidate.waitForExistence(timeout:5))
        candidate.click(); XCTAssertTrue(app.buttons["quickConfirm"].waitForExistence(timeout:5)); app.buttons["quickConfirm"].click()
        XCTAssertTrue(app.staticTexts["quickError"].waitForExistence(timeout:10))
        XCTAssertEqual(before,try Data(contentsOf:URL(fileURLWithPath:"/private/etc/hosts")))
        app.buttons["quickDismissError"].click()
        let panel = app.dialogs.containing(.button,identifier:"quickDetect").firstMatch
        XCTAssertTrue(panel.exists)
        let shot = XCTAttachment(screenshot:panel.screenshot()); shot.name = "Menu bar quick switch panel (isolated UI test)"; shot.lifetime = .keepAlways; add(shot)
    }
    func testWSSURLAndEditableProbeSettings() throws {
        addDomain("wss://Example.com:8443/socket",find:true)
        waitEnabled(app.buttons["applyRecommended"])
        XCTAssertTrue(app.staticTexts.containing(NSPredicate(format:"label CONTAINS %@ OR value CONTAINS %@","WSS","WSS")).firstMatch.waitForExistence(timeout:5))
        app.typeKey(",",modifierFlags:.command)
        let port = app.textFields["probePort"]; XCTAssertTrue(port.waitForExistence(timeout:5))
        port.click(); port.typeKey("a",modifierFlags:.command); port.typeText("9443")
        let path = app.textFields["probePath"]; path.click(); path.typeKey("a",modifierFlags:.command); path.typeText("/node-check")
        app.buttons["saveProbeSettings"].click()
        XCTAssertTrue(app.staticTexts.containing(NSPredicate(format:"label CONTAINS %@ OR value CONTAINS %@","9443","9443")).firstMatch.waitForExistence(timeout:5))
        XCTAssertTrue(app.staticTexts.containing(NSPredicate(format:"label CONTAINS %@ OR value CONTAINS %@","/node-check","/node-check")).firstMatch.exists)
        XCTAssertFalse(app.buttons["applyRecommended"].isEnabled,"设置改变后旧健康证据不可再推荐")
        XCTAssertFalse(app.buttons["route-104.16.1.1"].exists)
        assertVisibleText("检测设置已更新；旧结果已过期")
    }
    func testOldMenuPreviewCannotDiscardNewDomainEvenWhenHostsDiffIsEmpty() throws {
        let before = try Data(contentsOf:URL(fileURLWithPath:"/private/etc/hosts"))
        addDomain("a.example"); addIP("1.1.1.1")
        let item = app.statusItems.firstMatch; openMenuPanel()
        XCTAssertTrue(app.buttons["quickRestore"].waitForExistence(timeout:5)); app.buttons["quickRestore"].click()
        XCTAssertTrue(app.buttons["quickConfirm"].waitForExistence(timeout:5)); item.click()
        app.buttons["addDomain"].click(); let input = app.textFields["domainInput"]
        XCTAssertTrue(input.waitForExistence(timeout:5)); input.click(); input.typeText("b.example"); app.buttons["addDomainOnly"].click()
        assertSelectedHostname("b.example")
        item.click(); XCTAssertTrue(app.buttons["quickConfirm"].waitForExistence(timeout:5)); app.buttons["quickConfirm"].click()
        XCTAssertTrue(app.staticTexts["quickError"].waitForExistence(timeout:5))
        let detail = (app.staticTexts["quickError"].value as? String) ?? app.staticTexts["quickError"].label
        XCTAssertTrue(detail.contains("预览后发生变化"))
        XCTAssertEqual(before,try Data(contentsOf:URL(fileURLWithPath:"/private/etc/hosts")))
        app.buttons["quickDismissError"].click(); item.click()
        assertSelectedHostname("b.example")
    }
    func testMalformedHTTPStatusIsNotSilentlyIgnored() throws {
        addDomain("https://example.com")
        app.typeKey(",",modifierFlags:.command)
        let codes = app.textFields["healthStatusCodes"]; XCTAssertTrue(codes.waitForExistence(timeout:5))
        codes.click(); codes.typeKey("a",modifierFlags:.command); codes.typeText("200,invalid")
        app.buttons["saveProbeSettings"].click()
        XCTAssertTrue(app.staticTexts["settingsError"].waitForExistence(timeout:5))
        XCTAssertTrue(app.textFields["healthStatusCodes"].exists)
    }
    func testDNSChoiceAndCancellationDoNotCreateAvailableRoutes() throws {
        let before = try Data(contentsOf:URL(fileURLWithPath:"/private/etc/hosts"))
        let addButton = app.buttons["emptyAddDomain"]; XCTAssertTrue(addButton.waitForExistence(timeout:10)); addButton.click()
        let input = app.textFields["domainInput"]; input.click(); input.typeText("edgeswitch-check.example")
        let picker = app.popUpButtons["discoveryDNSPicker"]; XCTAssertTrue(picker.exists); picker.click()
        let google = app.menuItems["Google"]; XCTAssertTrue(google.waitForExistence(timeout:5)); google.click()
        app.buttons["confirmDomain"].click()
        let cancel = app.buttons["cancelRouteSearch"]; XCTAssertTrue(cancel.waitForExistence(timeout:5)); cancel.click()
        waitEnabled(app.buttons["findRoutes"])
        XCTAssertEqual(app.popUpButtons["discoveryDNSPicker"].value as? String,"Google")
        XCTAssertFalse(app.buttons["applyRecommended"].isEnabled)
        XCTAssertFalse(app.buttons["route-104.16.1.1"].exists)
        XCTAssertTrue(app.staticTexts.containing(NSPredicate(format:"label CONTAINS %@ OR value CONTAINS %@","WSS","WSS")).firstMatch.exists)
        XCTAssertEqual(before,try Data(contentsOf:URL(fileURLWithPath:"/private/etc/hosts")))
    }
    func testHealthyManualIPStaysInAdvancedNotMenuRecommendations() throws {
        addDomain("wss://edgeswitch-check.example/ws")
        addIP("8.8.8.8"); app.buttons["detectAll"].click(); waitEnabled(app.buttons["detectAll"])
        XCTAssertFalse(app.buttons["applyRecommended"].isEnabled)
        XCTAssertFalse(app.buttons["route-8.8.8.8"].exists)
        openMenuPanel()
        XCTAssertTrue(app.buttons["quickApplyRecommended"].waitForExistence(timeout:5))
        XCTAssertFalse(app.buttons["quickApplyRecommended"].isEnabled)
        XCTAssertFalse(app.buttons["quickApply-8.8.8.8"].exists)
    }
    func testRepeatFindingDoesNotAccumulateCandidates() throws {
        addDomain("wss://edgeswitch-check.example/ws",find:true); waitEnabled(app.buttons["applyRecommended"])
        app.buttons["findRoutes"].click(); waitEnabled(app.buttons["findRoutes"])
        expandAdvanced()
        XCTAssertEqual(app.checkBoxes.matching(NSPredicate(format:"identifier BEGINSWITH %@","candidate-")).count,3)
    }
    func testAllFailedDiscoveryReportsMeasuredFailuresWithoutRecommendations() throws {
        let before = try Data(contentsOf:URL(fileURLWithPath:"/private/etc/hosts"))
        addDomain("wss://edgeswitch-check.example/ws",find:true); waitEnabled(app.buttons["findRoutes"])
        XCTAssertFalse(app.buttons["applyRecommended"].isEnabled)
        XCTAssertFalse(app.buttons["route-104.16.1.1"].exists)
        assertVisibleText("3 个候选实测未通过")
        openMenuPanel()
        XCTAssertTrue(app.buttons["quickApplyRecommended"].waitForExistence(timeout:5))
        XCTAssertFalse(app.buttons["quickApplyRecommended"].isEnabled)
        let panel = app.dialogs.containing(.button,identifier:"quickDetect").firstMatch
        XCTAssertTrue(panel.exists); assertVisibleText("3 个候选实测未通过",scope:panel)
        XCTAssertEqual(before,try Data(contentsOf:URL(fileURLWithPath:"/private/etc/hosts")))
    }
    func testDisappearedAppliedAddressRemainsVisibleAndRestorable() throws {
        let before = try Data(contentsOf:URL(fileURLWithPath:"/private/etc/hosts"))
        assertSelectedHostname("edgeswitch-check.example")
        assertVisibleText("当前规则：104.19.1.1")
        app.buttons["findRoutes"].click(); waitEnabled(app.buttons["findRoutes"])
        assertVisibleText("当前规则：104.19.1.1")
        expandAdvanced(); XCTAssertFalse(app.checkBoxes["candidate-104.19.1.1"].exists)
        app.buttons["restoreSelected"].click()
        XCTAssertTrue(app.scrollViews["mappingDiff"].waitForExistence(timeout:5))
        XCTAssertTrue(app.staticTexts.containing(NSPredicate(format:"label CONTAINS %@ OR value CONTAINS %@","- 104.19.1.1","- 104.19.1.1")).firstMatch.exists)
        app.buttons["取消"].click(); assertVisibleText("当前规则：104.19.1.1")
        XCTAssertEqual(before,try Data(contentsOf:URL(fileURLWithPath:"/private/etc/hosts")))
    }
    private func addDomain(_ value:String,find:Bool = false) {
        let add = app.buttons["emptyAddDomain"]
        let emptyReady = add.waitForExistence(timeout:10)
        if !emptyReady { saveOwnWindowDiagnostic("empty-state") }
        XCTAssertTrue(emptyReady); add.click()
        let input = app.textFields["domainInput"]; XCTAssertTrue(input.waitForExistence(timeout:5)); input.click(); input.typeText(value)
        XCTAssertEqual(input.value as? String,value,"输入必须完整保留")
        app.buttons[find ? "confirmDomain" : "addDomainOnly"].click()
        let found = app.buttons["findRoutes"].waitForExistence(timeout:5)
        if !found {
            // Scoped diagnostic only: identifiers of this isolated app's controls, not a global UI dump.
            let identifiers = app.windows["main-AppWindow-1"].buttons.allElementsBoundByIndex.map(\.identifier)
            let sheetPresent = app.textFields["domainInput"].exists
            let validationPresent = app.staticTexts["domainValidationError"].exists
            print("DIAGNOSTIC own-app button identifiers: \(identifiers)")
            print("DIAGNOSTIC own-app add sheet present: \(sheetPresent); validation error present: \(validationPresent)")
        }
        XCTAssertTrue(found)
    }
    private func addIP(_ value:String) {
        expandAdvanced()
        app.buttons["addIPs"].click(); let input = app.textViews["ipInput"]; XCTAssertTrue(input.waitForExistence(timeout:5)); input.click(); input.typeText(value)
        app.buttons["confirmIPs"].click()
        XCTAssertTrue(app.checkBoxes["candidate-\(value)"].waitForExistence(timeout:5))
    }
    private func expandAdvanced() {
        if app.buttons["addIPs"].exists { return }
        // A dedicated full-row button avoids native disclosure title/chevron coordinate assumptions.
        let advanced = app.windows["main-AppWindow-1"].buttons["toggleAdvanced"]
        XCTAssertTrue(advanced.waitForExistence(timeout:5))
        advanced.click()
        let expanded = app.buttons["addIPs"].waitForExistence(timeout:5)
        if !expanded {
            let buttons = app.windows["main-AppWindow-1"].buttons.allElementsBoundByIndex.map(\.identifier)
            print("DIAGNOSTIC own-app advanced button after: value=\(String(describing:advanced.value)); button identifiers=\(buttons)")
            saveOwnWindowDiagnostic("advanced-arrow")
        }
        XCTAssertTrue(expanded)
        XCTAssertEqual(advanced.value as? String,"已展开","必须实际展开高级区")
    }
    private func openMenuPanel(file:StaticString = #filePath,line:UInt = #line) {
        let item = app.statusItems.firstMatch
        XCTAssertTrue(item.waitForExistence(timeout:5),file:file,line:line)
        print("DIAGNOSTIC own-app status item: count=\(app.statusItems.count) frame=\(item.frame) hittable=\(item.isHittable) foreground=\(app.state == .runningForeground)")
        item.click()
        let visible = app.buttons["quickDetect"].waitForExistence(timeout:5)
        print("DIAGNOSTIC own-app menu opened=\(visible) dialog count=\(app.dialogs.count)")
        XCTAssertTrue(visible,"必须从真实菜单栏入口打开面板",file:file,line:line)
    }
    private func saveOwnWindowDiagnostic(_ reason:String) {
        let window = app.windows["main-AppWindow-1"]
        guard window.exists else { return }
        print("DIAGNOSTIC own-app main window: frame=\(window.frame)")
        // Only this isolated app's window; never an application / screen / system snapshot.
        let notice = window.staticTexts["discoveryTestingNotice"]
        guard notice.exists else { return }
        let workspace = URL(fileURLWithPath:#filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let folder = workspace.appendingPathComponent("build/UIDiagnostics",isDirectory:true)
        do {
            try FileManager.default.createDirectory(at:folder,withIntermediateDirectories:true)
            let path = folder.appendingPathComponent("\(reason)-\(UUID().uuidString).png")
            try window.screenshot().pngRepresentation.write(to:path)
            print("DIAGNOSTIC own isolated window screenshot: \(path.path)")
        } catch { print("DIAGNOSTIC own-window image save failed") }
    }
    private func waitEnabled(_ element:XCUIElement,file:StaticString = #filePath,line:UInt = #line) {
        XCTAssertTrue(element.waitForExistence(timeout:15),file:file,line:line)
        let predicate = NSPredicate(format:"enabled == true")
        XCTAssertEqual(XCTWaiter.wait(for:[XCTNSPredicateExpectation(predicate:predicate,object:element)],timeout:15),.completed,file:file,line:line)
    }
    private func assertSelectedHostname(_ expected:String,file:StaticString = #filePath,line:UInt = #line) {
        // Selectable SwiftUI text on macOS exposes its content as AXValue, not AXLabel.
        // Use the explicit identifier instead of relying on incidental sidebar text matches.
        let title = app.staticTexts["selectedHostname"]
        XCTAssertTrue(title.waitForExistence(timeout:5),file:file,line:line)
        guard title.exists else { return }
        XCTAssertEqual((title.value as? String) ?? title.label,expected,file:file,line:line)
    }
    private func assertVisibleText(_ value:String,scope:XCUIElement? = nil,file:StaticString = #filePath,line:UInt = #line) {
        // macOS coalesces adjacent SwiftUI Text and drops individual child identifiers.
        // Match the exact semantic phrase within our own window/panel, not a global AX tree.
        let container = scope ?? app.windows["main-AppWindow-1"]
        let text = container.staticTexts.containing(NSPredicate(format:"label CONTAINS %@ OR value CONTAINS %@",value,value)).firstMatch
        XCTAssertTrue(text.waitForExistence(timeout:5),file:file,line:line)
    }
}
