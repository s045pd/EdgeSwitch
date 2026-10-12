import Foundation
import SystemConfiguration
final class SystemNetworkObserver: @unchecked Sendable {
    private var store:SCDynamicStore?
    private let queue = DispatchQueue(label:"EdgeSwitch.system-network-changes")
    private let changed:@Sendable ()->Void
    init(changed:@escaping @Sendable ()->Void) {
        self.changed = changed
        var context = SCDynamicStoreContext(version:0,info:Unmanaged.passUnretained(self).toOpaque(),retain:nil,release:nil,copyDescription:nil)
        store = SCDynamicStoreCreate(nil,"EdgeSwitch.network-observer" as CFString,{ _,_,info in
            guard let info else { return }; let observer = Unmanaged<SystemNetworkObserver>.fromOpaque(info).takeUnretainedValue(); observer.changed()
        },&context)
        if let store {
            let keys = ["State:/Network/Global/IPv4","State:/Network/Global/IPv6","State:/Network/Global/DNS"] as CFArray
            let patterns = ["State:/Network/Service/.*/IPv4","State:/Network/Service/.*/IPv6","State:/Network/Service/.*/DNS","State:/Network/Interface/.*/Link"] as CFArray
            if SCDynamicStoreSetNotificationKeys(store,keys,patterns) { SCDynamicStoreSetDispatchQueue(store,queue) }
        }
    }
    deinit { if let store { SCDynamicStoreSetDispatchQueue(store,nil) } }
}
