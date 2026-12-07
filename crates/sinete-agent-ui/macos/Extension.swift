import CryptoTokenKit
import Foundation
import Security

struct DigestAlgorithm {
    let security: SecKeyAlgorithm
    let wire: String
    let size: Int

    static let supported: [Self] = [
        Self(security: .rsaSignatureDigestPKCS1v15SHA256, wire: "rsa-pkcs1-sha256", size: 32),
        Self(security: .rsaSignatureDigestPKCS1v15SHA384, wire: "rsa-pkcs1-sha384", size: 48),
        Self(security: .rsaSignatureDigestPKCS1v15SHA512, wire: "rsa-pkcs1-sha512", size: 64),
        Self(security: .rsaSignatureDigestPSSSHA256, wire: "rsa-pss-sha256", size: 32),
        Self(security: .rsaSignatureDigestPSSSHA384, wire: "rsa-pss-sha384", size: 48),
        Self(security: .rsaSignatureDigestPSSSHA512, wire: "rsa-pss-sha512", size: 64),
    ]

    static func find(_ algorithm: TKTokenKeyAlgorithm) -> Self? {
        supported.first { algorithm.isAlgorithm($0.security) }
    }
}

private func tokenError(_ code: TKError.Code) -> NSError {
    NSError(domain: TKErrorDomain, code: code.rawValue)
}

final class TokenDriver: TKTokenDriver, TKTokenDriverDelegate {
    override init() {
        super.init()
        delegate = self
    }

    func tokenDriver(_ driver: TKTokenDriver, tokenFor configuration: TKToken.Configuration) throws -> TKToken {
        guard let leaf = try? configuration.certificate(for: "leaf")
        else { throw tokenError(.objectNotFound) }
        return Token(driver: driver, configuration: configuration, leaf: leaf.data)
    }
}

final class Token: TKToken, TKTokenDelegate {
    private let certificateID: String
    private let leaf: Data

    init(driver: TKTokenDriver, configuration: TKToken.Configuration, leaf: Data) {
        certificateID = configuration.instanceID
        self.leaf = leaf
        super.init(tokenDriver: driver, instanceID: configuration.instanceID)
        delegate = self
        keychainContents?.fill(with: configuration.keychainItems)
    }

    func createSession(_ token: TKToken) throws -> TKTokenSession {
        Session(token: self, certificateID: certificateID, leaf: leaf)
    }
}

final class Session: TKTokenSession, TKTokenSessionDelegate {
    private let certificateID: String
    private let leaf: Data

    init(token: TKToken, certificateID: String, leaf: Data) {
        self.certificateID = certificateID
        self.leaf = leaf
        super.init(token: token)
        delegate = self
    }

    func tokenSession(_ session: TKTokenSession, supports operation: TKTokenOperation,
                      keyObjectID: Any, algorithm: TKTokenKeyAlgorithm) -> Bool {
        operation == .signData && keyObjectID as? String == certificateID
            && DigestAlgorithm.find(algorithm) != nil
    }

    func tokenSession(_ session: TKTokenSession, sign digest: Data,
                      keyObjectID: Any, algorithm: TKTokenKeyAlgorithm) throws -> Data {
        guard keyObjectID as? String == certificateID, let scheme = DigestAlgorithm.find(algorithm),
              digest.count == scheme.size else { throw tokenError(.badParameter) }
        do {
            // Wait for at most the agent's confirmation window for a response.
            let broker = try BrokerClient(timeout: 75)
            let list = try broker.request(["type": "list"])
            guard list.type == "certificates", list.certificates?.contains(where: { $0.id == certificateID }) == true
            else { throw tokenError(.objectNotFound) }

            let chain = try broker.request(["type": "chain", "certificate_id": certificateID])
            guard chain.type == "chain", chain.chain?.first == leaf.base64EncodedString()
            else { throw tokenError(.objectNotFound) }

            let reply = try broker.request([
                "type": "sign", "certificate_id": certificateID,
                "algorithm": scheme.wire, "digest": digest.base64URL,
            ])
            if reply.type == "error" {
                switch reply.code {
                case "not_ready", "session_ended": throw tokenError(.objectNotFound)
                case "denied", "declined", "budget": throw tokenError(.authenticationFailed)
                case "bad_request": throw tokenError(.badParameter)
                default: throw tokenError(.communicationError)
                }
            }
            guard reply.type == "signature", let encoded = reply.signature,
                  let signature = Data(base64URL: encoded), !signature.isEmpty
            else { throw tokenError(.corruptedData) }
            return signature
        } catch let error as NSError where error.domain == TKErrorDomain {
            throw error
        } catch {
            throw tokenError(.communicationError)
        }
    }
}
