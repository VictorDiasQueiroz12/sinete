import Darwin
import Foundation

enum BrokerFailure: Error {
    case unavailable, malformed
}

struct BrokerClient {
    private let socket: FileHandle
    private static let maxFrame = 64 * 1024

    init(timeout: Int) throws {
        guard let group = Bundle.main.object(forInfoDictionaryKey: "SineteAppGroup") as? String,
              let container = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group)
        else { throw BrokerFailure.unavailable }

        let path = container.appendingPathComponent("sinete-broker.sock").path
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let name = path.utf8CString
        let copied = withUnsafeMutableBytes(of: &address.sun_path) { buffer in
            guard name.count <= buffer.count else { return false }
            name.withUnsafeBytes { buffer.copyBytes(from: $0) }
            return true
        }
        guard copied else { throw BrokerFailure.unavailable }
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw BrokerFailure.unavailable }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        var noSignal: Int32 = 1
        var deadline = timeval(tv_sec: timeout, tv_usec: 0)
        guard setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSignal,
                         socklen_t(MemoryLayout.size(ofValue: noSignal))) == 0,
              setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &deadline,
                         socklen_t(MemoryLayout.size(ofValue: deadline))) == 0,
              setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &deadline,
                         socklen_t(MemoryLayout.size(ofValue: deadline))) == 0
        else { throw BrokerFailure.unavailable }
        let size = socklen_t(MemoryLayout<sockaddr_un>.size)
        address.sun_len = UInt8(size)
        let result = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, size) }
        }
        guard result == 0 else { throw BrokerFailure.unavailable }
        socket = handle
    }

    struct Reply: Decodable {
        struct Certificate: Decodable {
            let id: String
        }
        let type: String
        let certificates: [Certificate]?
        let chain: [String]?
        let signature: String?
        let code: String?
    }

    func request(_ fields: [String: String]) throws -> Reply {
        let body = try JSONEncoder().encode(fields)
        guard body.count <= Self.maxFrame else { throw BrokerFailure.malformed }
        var size = UInt32(body.count).bigEndian
        try socket.write(contentsOf: withUnsafeBytes(of: &size) { Data($0) } + body)

        let prefix = try readExact(4)
        let length = prefix.reduce(0) { ($0 << 8) | Int($1) }
        guard (1...Self.maxFrame).contains(length) else { throw BrokerFailure.malformed }
        return try JSONDecoder().decode(Reply.self, from: readExact(length))
    }

    private func readExact(_ size: Int) throws -> Data {
        var data = Data()
        while data.count < size {
            guard let chunk = try socket.read(upToCount: size - data.count), !chunk.isEmpty
            else { throw BrokerFailure.unavailable }
            data.append(chunk)
        }
        return data
    }
}

extension Data {
    var base64URL: String {
        base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }

    init?(base64URL encoded: String) {
        let standard = encoded.replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let padding = String(repeating: "=", count: (4 - standard.utf8.count % 4) % 4)
        guard let decoded = Data(base64Encoded: standard + padding), decoded.base64URL == encoded
        else { return nil }
        self = decoded
    }
}
