// Spike S0: enumerates identities and signs with every algorithm Chrome uses.
import CryptoKit
import Foundation
import Security

setbuf(stdout, nil)
let out = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "/private/tmp/sinete-s0/probe"
try? FileManager.default.createDirectory(atPath: out, withIntermediateDirectories: true)

let q: [CFString: Any] = [
    kSecClass: kSecClassIdentity,
    kSecMatchLimit: kSecMatchLimitAll,
    kSecReturnRef: true,
    kSecReturnAttributes: true,
    kSecAttrCanSign: true,
]
var res: CFTypeRef?
let st = SecItemCopyMatching(q as CFDictionary, &res)
print("PROBE SecItemCopyMatching status=\(st) (\(SecCopyErrorMessageString(st, nil) as String? ?? ""))")
let items = (res as? [[String: Any]]) ?? []
print("PROBE identities=\(items.count)")
var ours: SecIdentity?
for it in items {
    let id = it[kSecValueRef as String] as! SecIdentity
    var c: SecCertificate?
    SecIdentityCopyCertificate(id, &c)
    let cn = c.flatMap { SecCertificateCopySubjectSummary($0) as String? } ?? "?"
    print("PROBE identity cn=\(cn) label=\(it[kSecAttrLabel as String] ?? "?") token=\(it[kSecAttrTokenID as String] ?? "-") group=\(it[kSecAttrAccessGroup as String] ?? "-")")
    if cn == "Sinete S0 Leaf" { ours = id }
}
guard let id = ours else { print("PROBE our identity NOT FOUND"); exit(3) }
var key: SecKey?
SecIdentityCopyPrivateKey(id, &key)
var cert: SecCertificate?
SecIdentityCopyCertificate(id, &cert)
guard let key, let cert, let pub = SecCertificateCopyKey(cert) else { print("PROBE no key"); exit(4) }
print("PROBE private key attrs: \(SecKeyCopyAttributes(key) as? [String: Any] ?? [:])")

let algs: [(String, SecKeyAlgorithm, Int)] = [
    ("pkcs1-sha256", .rsaSignatureDigestPKCS1v15SHA256, 32),
    ("pkcs1-sha384", .rsaSignatureDigestPKCS1v15SHA384, 48),
    ("pkcs1-sha512", .rsaSignatureDigestPKCS1v15SHA512, 64),
    ("pss-sha256", .rsaSignatureDigestPSSSHA256, 32),
    ("pss-sha384", .rsaSignatureDigestPSSSHA384, 48),
    ("pss-sha512", .rsaSignatureDigestPSSSHA512, 64),
    ("raw", .rsaSignatureRaw, 256),
    ("msg-pss-sha256", .rsaSignatureMessagePSSSHA256, 0),
]
let msg = Data("sinete s0 \(UUID().uuidString)".utf8)
for (n, a, len) in algs {
    let supported = SecKeyIsAlgorithmSupported(key, .sign, a)
    print("PROBE \(n) supported=\(supported)")
    guard supported else { continue }
    var data = msg
    switch len {
    case 32: data = Data(SHA256.hash(data: msg))
    case 48: data = Data(SHA384.hash(data: msg))
    case 64: data = Data(SHA512.hash(data: msg))
    default: break
    }
    var err: Unmanaged<CFError>?
    guard let sig = SecKeyCreateSignature(key, a, data as CFData, &err) as Data? else {
        print("PROBE \(n) sign FAILED \(String(describing: err?.takeRetainedValue()))")
        continue
    }
    var verr: Unmanaged<CFError>?
    let ok = SecKeyVerifySignature(pub, a, data as CFData, sig as CFData, &verr)
    print("PROBE \(n) sign ok sig=\(sig.count) verify=\(ok)")
    try? data.write(to: URL(fileURLWithPath: "\(out)/\(n).digest"))
    try? sig.write(to: URL(fileURLWithPath: "\(out)/\(n).sig"))
}
