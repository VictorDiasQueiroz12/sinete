// Spike S0 (plan 0006): a persistent CryptoTokenKit token that serves one RSA
// key generated at run time. Throwaway code, never shipped.
import CryptoTokenKit
import Foundation
import Security
import os

private let logger = Logger(subsystem: "dev.ryro.sinete.s0", category: "token")
private let work = "/private/tmp/sinete-s0"

private func note(_ s: String) {
    logger.notice("\(s, privacy: .public)")
    NSLog("S0 %@", s)
}

/// Loads the private key the CI script generated for this run.
private func loadKey() -> SecKey? {
    guard let der = FileManager.default.contents(atPath: work + "/leaf.key.der") else {
        note("cannot read leaf.key.der (sandbox or missing)")
        return nil
    }
    let attrs: [CFString: Any] = [
        kSecAttrKeyType: kSecAttrKeyTypeRSA,
        kSecAttrKeyClass: kSecAttrKeyClassPrivate,
    ]
    var err: Unmanaged<CFError>?
    let key = SecKeyCreateWithData(der as CFData, attrs as CFDictionary, &err)
    if key == nil { note("SecKeyCreateWithData failed: \(String(describing: err?.takeRetainedValue()))") }
    return key
}

private let candidates: [(String, SecKeyAlgorithm)] = [
    ("PKCS1-SHA1", .rsaSignatureDigestPKCS1v15SHA1),
    ("PKCS1-SHA256", .rsaSignatureDigestPKCS1v15SHA256),
    ("PKCS1-SHA384", .rsaSignatureDigestPKCS1v15SHA384),
    ("PKCS1-SHA512", .rsaSignatureDigestPKCS1v15SHA512),
    ("PSS-SHA256", .rsaSignatureDigestPSSSHA256),
    ("PSS-SHA384", .rsaSignatureDigestPSSSHA384),
    ("PSS-SHA512", .rsaSignatureDigestPSSSHA512),
    ("RAW", .rsaSignatureRaw),
    ("MSG-PKCS1-SHA256", .rsaSignatureMessagePKCS1v15SHA256),
    ("MSG-PSS-SHA256", .rsaSignatureMessagePSSSHA256),
]

private func name(of algorithm: TKTokenKeyAlgorithm) -> String {
    for (n, a) in candidates where algorithm.isAlgorithm(a) { return n }
    return "unknown"
}

/// Connects to the probe sockets (one in /private/tmp, one in the app group
/// container) so the probe can read LOCAL_PEERTOKEN.
private func pingProbe(_ tag: String) {
    var paths = [work + "/peer.sock"]
    if let g = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: "group.dev.ryro.sinete.s0") {
        paths.append(g.path + "/peer.sock")
    } else {
        note("no app group container URL")
    }
    for path in paths { ping(path, tag) }
}

private func ping(_ path: String, _ tag: String) {
    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    if fd < 0 { note("socket errno \(errno)"); return }
    defer { close(fd) }
    var addr = sockaddr_un()
    addr.sun_family = sa_family_t(AF_UNIX)
    withUnsafeMutableBytes(of: &addr.sun_path) { buf in
        for (i, b) in path.utf8.enumerated() where i < buf.count - 1 { buf[i] = b }
    }
    let rc = withUnsafePointer(to: &addr) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
        }
    }
    if rc != 0 { note("probe connect \(path) errno \(errno)"); return }
    _ = tag.withCString { write(fd, $0, strlen($0)) }
    var reply = [UInt8](repeating: 0, count: 8)
    _ = read(fd, &reply, 8)
    note("probe socket ok \(path) (\(tag))")
}

final class TokenDriver: TKTokenDriver, TKTokenDriverDelegate {
    override init() {
        super.init()
        delegate = self
        note("TokenDriver init pid=\(getpid())")
    }

    func tokenDriver(_ driver: TKTokenDriver, tokenFor configuration: TKToken.Configuration) throws -> TKToken {
        note("tokenFor instance=\(configuration.instanceID) items=\(configuration.keychainItems.count)")
        return Token(driver: driver, configuration: configuration)
    }

    func terminate(_ driver: TKTokenDriver) { note("driver terminate") }
}

final class Token: TKToken, TKTokenDelegate {
    init(driver: TKTokenDriver, configuration: TKToken.Configuration) {
        super.init(tokenDriver: driver, instanceID: configuration.instanceID)
        delegate = self
        keychainContents?.fill(with: configuration.keychainItems)
    }

    func createSession(_ token: TKToken) throws -> TKTokenSession {
        note("createSession")
        pingProbe("createSession")
        return Session(token: token)
    }
}

final class Session: TKTokenSession, TKTokenSessionDelegate {
    private let key = loadKey()

    override init(token: TKToken) {
        super.init(token: token)
        delegate = self
    }

    func tokenSession(_ session: TKTokenSession, beginAuthFor operation: TKTokenOperation, constraint: Any) throws -> TKTokenAuthOperation {
        throw NSError(domain: TKErrorDomain, code: TKError.Code.authenticationNeeded.rawValue)
    }

    func tokenSession(_ session: TKTokenSession, supports operation: TKTokenOperation, keyObjectID: Any, algorithm: TKTokenKeyAlgorithm) -> Bool {
        let n = name(of: algorithm)
        var ok = false
        if operation == .signData {
            ok = ["PKCS1-SHA256", "PKCS1-SHA384", "PKCS1-SHA512", "PSS-SHA256", "PSS-SHA384", "PSS-SHA512"].contains(n)
        }
        note("supports op=\(operation.rawValue) key=\(keyObjectID) alg=\(n) -> \(ok)")
        return ok
    }

    func tokenSession(_ session: TKTokenSession, sign dataToSign: Data, keyObjectID: Any, algorithm: TKTokenKeyAlgorithm) throws -> Data {
        let n = name(of: algorithm)
        note("sign key=\(keyObjectID) alg=\(n) bytes=\(dataToSign.count) pid=\(getpid())")
        // Everything the delegate can see about the caller, for the S0 question.
        note("caller probe: session=\(String(describing: session)) token=\(String(describing: session.token)) xpc=\(String(describing: NSXPCConnection.current()))")
        pingProbe("sign-\(n)")
        guard let key, let sa = candidates.first(where: { $0.0 == n })?.1 else {
            throw NSError(domain: TKErrorDomain, code: TKError.Code.badParameter.rawValue)
        }
        var err: Unmanaged<CFError>?
        guard let sig = SecKeyCreateSignature(key, sa, dataToSign as CFData, &err) else {
            note("SecKeyCreateSignature failed: \(String(describing: err?.takeRetainedValue()))")
            throw NSError(domain: TKErrorDomain, code: TKError.Code.corruptedData.rawValue)
        }
        return sig as Data
    }
}
