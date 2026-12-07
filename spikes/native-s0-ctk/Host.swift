// Spike S0: the container app. Registers the token configuration, then stays
// alive (SignPath documents that the registering app must be running).
import CryptoTokenKit
import Foundation
import Security

let extID = "dev.ryro.sinete.s0.token"
let tokenID = "s0-token"
let work = "/private/tmp/sinete-s0"

func cert(_ file: String) -> SecCertificate? {
    guard let d = FileManager.default.contents(atPath: work + "/" + file) else { return nil }
    return SecCertificateCreateWithData(nil, d as CFData)
}

setbuf(stdout, nil)
guard let leaf = cert("leaf.der"), let inter = cert("inter.der") else {
    print("HOST cannot read certificates")
    exit(2)
}

var registered = false
for attempt in 1...60 where !registered {
    print("HOST attempt \(attempt) calling driverConfigurations")
    let drivers = TKTokenDriver.Configuration.driverConfigurations
    print("HOST attempt \(attempt) drivers=\(Array(drivers.keys))")
    if let drv = drivers[extID] {
        print("HOST existing token configs: \(Array(drv.tokenConfigurations.keys))")
        let tc = drv.addTokenConfiguration(for: tokenID)
        var items: [TKTokenKeychainItem] = []
        if let c = TKTokenKeychainCertificate(certificate: leaf, objectID: "leaf-cert") { items.append(c) }
        if let k = TKTokenKeychainKey(certificate: leaf, objectID: "leaf-key") {
            k.canSign = true
            k.canDecrypt = false
            k.isSuitableForLogin = true
            items.append(k)
        }
        if let c = TKTokenKeychainCertificate(certificate: inter, objectID: "inter-cert") { items.append(c) }
        tc.keychainItems = items
        print("HOST registered \(items.count) items")
        registered = true
    } else {
        Thread.sleep(forTimeInterval: 2)
    }
}
print("HOST registered=\(registered)")
// Stay alive for the CI steps that follow.
RunLoop.main.run(until: Date(timeIntervalSinceNow: 900))
