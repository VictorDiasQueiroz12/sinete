import CryptoTokenKit
import Darwin
import Foundation
import Security

private let extensionID = "com.ryro.sinete.preview.token"
private let installerLabel = "Sinete managed intermediate"
private let notEnabled: Int32 = 3
private let adHocSignatureFlag: UInt32 = 0x0002 // kSecCodeSignatureAdhoc in Security/CSCommon.h

private enum HostError: Error {
    case invalid, extensionDisabled
    case keychain(OSStatus)
}

private struct Configuration: Codable {
    let id: String
    let label: String
    // The leaf comes first. JSON encodes Data as standard base64.
    let chain: [Data]
}

private struct Installed: Encodable {
    let id: String
    let label: String
}

private struct Location: Encodable {
    let container: String
    let user: uid_t
    let team: String?
    let ad_hoc_development: Bool
}

private struct Peer: Encodable {
    let bundle_id: String
    let team_id: String?
}

private func emit(_ value: some Encodable) throws {
    try FileHandle.standardOutput.write(contentsOf: JSONEncoder().encode(value))
}

private func signingInfo(_ code: SecStaticCode) throws -> [String: Any] {
    var result: CFDictionary?
    guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &result) == 0,
          let info = result as? [String: Any] else { throw HostError.invalid }
    return info
}

private func staticCode(_ code: SecCode) throws -> SecStaticCode {
    var result: SecStaticCode?
    guard SecCodeCopyStaticCode(code, [], &result) == 0, let result
    else { throw HostError.invalid }
    return result
}

private func hostSigningMode() throws -> (team: String?, adHocDevelopment: Bool) {
    var code: SecCode?
    guard SecCodeCopySelf([], &code) == 0, let code, SecCodeCheckValidity(code, [], nil) == 0
    else { throw HostError.invalid }
    let info = try signingInfo(staticCode(code))
    let team = info[kSecCodeInfoTeamIdentifier as String] as? String
    guard let flags = info[kSecCodeInfoFlags as String] as? NSNumber,
          let development = Bundle.main.object(forInfoDictionaryKey: "SineteAdHocDevelopment") as? Bool
    else { throw HostError.invalid }
    let adHoc = flags.uint32Value & adHocSignatureFlag != 0
    if development {
        guard adHoc && team == nil else { throw HostError.invalid }
    } else {
        guard !adHoc, let team, team.range(of: "^[A-Z0-9]{10}$", options: .regularExpression) != nil
        else { throw HostError.invalid }
    }
    return (team, development)
}

private func identifyPeer() throws -> Peer {
    // Rust passed a duplicate of the accepted socket as stdin. Get the
    // audit token from the kernel before reading any bytes from the peer.
    var audit = [UInt32](repeating: 0, count: 8)
    var size = socklen_t(audit.count * MemoryLayout<UInt32>.size)
    let status = audit.withUnsafeMutableBytes {
        getsockopt(STDIN_FILENO, SOL_LOCAL, LOCAL_PEERTOKEN, $0.baseAddress, &size)
    }
    guard status == 0, size == 32 else { throw HostError.invalid }
    var guest: SecCode?
    let attributes = [kSecGuestAttributeAudit: audit.withUnsafeBytes { Data($0) }] as CFDictionary
    guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &guest) == 0, let guest
    else { throw HostError.invalid }

    let (team, _) = try hostSigningMode()
    var expression = "identifier \"\(extensionID)\""
    if let team {
        expression += " and anchor apple generic and certificate leaf[subject.OU] = \"\(team)\""
        expression += " and certificate leaf[field.1.2.840.113635.100.6.1.13] exists"
    } else {
        // An ad hoc signature can claim any identifier. Pin the signed
        // code directory of the extension this host actually ships.
        let url = Bundle.main.bundleURL.appendingPathComponent("Contents/PlugIns/SineteToken.appex")
        var bundled: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &bundled) == 0, let bundled,
              SecStaticCodeCheckValidity(bundled, [], nil) == 0,
              let hash = try signingInfo(bundled)[kSecCodeInfoUnique as String] as? Data
        else { throw HostError.invalid }
        let hex = hash.map { String(format: "%02x", $0) }.joined()
        expression += " and cdhash H\"\(hex)\""
    }
    var requirement: SecRequirement?
    guard SecRequirementCreateWithString(expression as CFString, [], &requirement) == 0,
          let requirement, SecCodeCheckValidity(guest, [], requirement) == 0
    else { throw HostError.invalid }
    let info = try signingInfo(staticCode(guest))
    guard let id = info[kSecCodeInfoIdentifier as String] as? String,
          id == extensionID, info[kSecCodeInfoTeamIdentifier as String] as? String == team
    else { throw HostError.invalid }
    return Peer(bundle_id: id, team_id: team)
}

private func driver() throws -> TKTokenDriver.Configuration {
    // Fetch anew for every operation. ctkd may have exited under memory pressure.
    guard let driver = TKTokenDriver.Configuration.driverConfigurations[extensionID]
    else { throw HostError.extensionDisabled }
    return driver
}

private struct LoginKeychain {
    private let keychain: SecKeychain

    init() throws {
        let path = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Keychains/login.keychain-db").path
        var keychain: SecKeychain?
        let status = SecKeychainOpen(path, &keychain)
        guard status == errSecSuccess, let keychain else { throw HostError.keychain(status) }
        self.keychain = keychain
    }

    func add(_ certificate: SecCertificate) throws {
        let fields: [CFString: Any] = [
            kSecClass: kSecClassCertificate, kSecValueRef: certificate,
            kSecAttrLabel: installerLabel, kSecUseKeychain: keychain,
        ]
        let status = SecItemAdd(fields as CFDictionary, nil)
        if status != errSecSuccess && status != errSecDuplicateItem { throw HostError.keychain(status) }
    }

    func removeUnused(keeping wanted: Set<Data>) throws {
        let fields: [CFString: Any] = [
            kSecClass: kSecClassCertificate, kSecAttrLabel: installerLabel,
            kSecMatchSearchList: [keychain], kSecMatchLimit: kSecMatchLimitAll, kSecReturnRef: true,
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(fields as CFDictionary, &result)
        if status == errSecItemNotFound { return }
        guard status == errSecSuccess, let certificates = result as? [SecCertificate]
        else { throw HostError.keychain(status) }
        for certificate in certificates where !wanted.contains(SecCertificateCopyData(certificate) as Data) {
            let query: [CFString: Any] = [
                kSecClass: kSecClassCertificate, kSecMatchItemList: [certificate],
                kSecMatchSearchList: [keychain], kSecAttrLabel: installerLabel,
            ]
            let status = SecItemDelete(query as CFDictionary)
            if status != errSecSuccess && status != errSecItemNotFound { throw HostError.keychain(status) }
        }
    }
}

private func intermediates(_ driver: TKTokenDriver.Configuration) throws -> Set<Data> {
    var result = Set<Data>()
    for token in driver.tokenConfigurations.values {
        guard let data = token.configurationData else { continue }
        let stored = try JSONDecoder().decode(Configuration.self, from: data)
        result.formUnion(stored.chain.dropFirst())
    }
    return result
}

private func install(_ driver: TKTokenDriver.Configuration) throws {
    let bytes = FileHandle.standardInput.readDataToEndOfFile()
    let input = try JSONDecoder().decode(Configuration.self, from: bytes)
    guard let leafDER = input.chain.first, let leaf = SecCertificateCreateWithData(nil, leafDER as CFData),
          let certificate = TKTokenKeychainCertificate(certificate: leaf, objectID: "leaf"),
          let key = TKTokenKeychainKey(certificate: leaf, objectID: input.id),
          key.keyType == (kSecAttrKeyTypeRSA as String) else { throw HostError.invalid }
    let login = try LoginKeychain()
    var chain = [leafDER]
    for der in input.chain.dropFirst() {
        guard let intermediate = SecCertificateCreateWithData(nil, der as CFData),
              let issuer = SecCertificateCopyNormalizedIssuerSequence(intermediate) as Data?,
              let subject = SecCertificateCopyNormalizedSubjectSequence(intermediate) as Data?
        else { throw HostError.invalid }
        // The Vault sends intermediates only. Never install a self-issued CA.
        if issuer != subject {
            try login.add(intermediate)
            chain.append(der)
        }
    }
    certificate.label = input.label
    key.label = input.label
    key.canSign = true
    key.canDecrypt = false
    key.isSuitableForLogin = false
    let token = driver.addTokenConfiguration(for: input.id)
    token.configurationData = try JSONEncoder().encode(Configuration(id: input.id, label: input.label, chain: chain))
    token.keychainItems = [certificate, key]
}

private func hostCommand(_ args: [String]) throws {
    switch args.first {
    case "location":
        guard let group = Bundle.main.object(forInfoDictionaryKey: "SineteAppGroup") as? String,
              let container = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group)
        else { throw HostError.invalid }
        let (team, development) = try hostSigningMode()
        try emit(Location(container: container.path, user: geteuid(), team: team,
                          ad_hoc_development: development))
    case "peer":
        try emit(identifyPeer())
    case "installed":
        let driver = try driver()
        try LoginKeychain().removeUnused(keeping: intermediates(driver))
        try emit(driver.tokenConfigurations.compactMap { id, token -> Installed? in
            guard token.keychainItems.count == 2, let data = token.configurationData else { return nil }
            let item = try JSONDecoder().decode(Configuration.self, from: data)
            return Installed(id: id, label: item.label)
        })
    case "install":
        try install(driver())
    case "remove":
        guard args.count == 2 else { throw HostError.invalid }
        let driver = try driver()
        driver.removeTokenConfiguration(for: args[1])
        try LoginKeychain().removeUnused(keeping: intermediates(driver))
    default:
        throw HostError.invalid
    }
}

@main
struct Host {
    static func main() {
        let args = Array(CommandLine.arguments.dropFirst())
        if args.first == "--ctk-host" {
            // Isolate synchronous framework calls from the desktop process.
            DispatchQueue.global().asyncAfter(deadline: .now() + 5) { _exit(124) }
            do {
                try hostCommand(Array(args.dropFirst()))
            } catch HostError.extensionDisabled {
                exit(notEnabled)
            } catch HostError.keychain(let status) {
                FileHandle.standardError.write(Data("Login keychain operation failed (\(status)).\n".utf8))
                exit(1)
            } catch {
                exit(1)
            }
            return
        }
        let script = Bundle.main.bundleURL.appendingPathComponent("Contents/Resources/launch.sh").path
        var argv = (["/bin/bash", script] + args).map { strdup($0) }
        guard argv.allSatisfy({ $0 != nil }) else { exit(1) }
        argv.append(nil)
        _ = execv("/bin/bash", &argv)
        exit(1)
    }
}
