import CryptoKit
import Darwin
import Foundation
import Security

let query: [CFString: Any] = [
    kSecClass: kSecClassIdentity, kSecAttrCanSign: true, kSecMatchLimit: kSecMatchLimitAll,
    kSecReturnAttributes: true, kSecReturnRef: true,
]
var result: CFTypeRef?
let status = SecItemCopyMatching(query as CFDictionary, &result)
guard status == errSecSuccess || status == errSecItemNotFound else { exit(2) }
let identity = (result as? [[String: Any]])?.first {
    $0[kSecAttrTokenID as String] as? String == "com.ryro.sinete.preview.token:ctk-ci"
}
if CommandLine.arguments.dropFirst().first == "absent" {
    exit(identity == nil ? 0 : 1)
}
guard let identity, let reference = identity[kSecValueRef as String] else { exit(3) }
let ref = reference as! SecIdentity  // Security returns an identity for kSecClassIdentity.
var key: SecKey?
var certificate: SecCertificate?
guard SecIdentityCopyPrivateKey(ref, &key) == errSecSuccess, let key,
      SecIdentityCopyCertificate(ref, &certificate) == errSecSuccess, let certificate,
      let publicKey = SecCertificateCopyKey(certificate) else { exit(4) }

let challenge = Data(UUID().uuidString.utf8)
let sha256 = Data(SHA256.hash(data: challenge))
let sha384 = Data(SHA384.hash(data: challenge))
let sha512 = Data(SHA512.hash(data: challenge))
let cases: [(SecKeyAlgorithm, Data)] = [
    (.rsaSignatureDigestPKCS1v15SHA256, sha256), (.rsaSignatureDigestPKCS1v15SHA384, sha384),
    (.rsaSignatureDigestPKCS1v15SHA512, sha512), (.rsaSignatureDigestPSSSHA256, sha256),
    (.rsaSignatureDigestPSSSHA384, sha384), (.rsaSignatureDigestPSSSHA512, sha512),
]
guard !SecKeyIsAlgorithmSupported(key, .sign, .rsaSignatureRaw),
      !SecKeyIsAlgorithmSupported(key, .sign, .rsaSignatureDigestPKCS1v15SHA1)
else { exit(5) }
for (algorithm, digest) in cases {
    var failure: Unmanaged<CFError>?
    guard SecKeyIsAlgorithmSupported(key, .sign, algorithm),
          let signature = SecKeyCreateSignature(key, algorithm, digest as CFData, &failure),
          SecKeyVerifySignature(publicKey, algorithm, digest as CFData, signature, nil)
    else {
        print("CryptoTokenKit signature failed for \(algorithm): \(String(describing: failure?.takeRetainedValue()))")
        exit(6)
    }
}
print("Verified six CryptoTokenKit RSA signatures")
