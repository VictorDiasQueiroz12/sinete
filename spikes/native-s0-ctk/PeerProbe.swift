// Spike S0: a Unix socket listener that reads LOCAL_PEERTOKEN of each client
// and asks Security.framework who the code behind it is.
import Foundation
import Security

setbuf(stdout, nil)
func serve(_ path: String) {
let fd = socket(AF_UNIX, SOCK_STREAM, 0)
unlink(path)
var addr = sockaddr_un()
addr.sun_family = sa_family_t(AF_UNIX)
withUnsafeMutableBytes(of: &addr.sun_path) { buf in
    for (i, b) in path.utf8.enumerated() where i < buf.count - 1 { buf[i] = b }
}
let b = withUnsafePointer(to: &addr) {
    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
}
chmod(path, 0o777)
listen(fd, 8)
print("PEER listening \(path) bind=\(b) errno=\(b == 0 ? 0 : errno)")
while true {
    let c = accept(fd, nil, nil)
    if c < 0 { continue }
    var tok = [UInt32](repeating: 0, count: 8)
    var len = socklen_t(32)
    let rc = getsockopt(c, 0 /* SOL_LOCAL */, 6 /* LOCAL_PEERTOKEN */, &tok, &len)
    var pid: pid_t = 0
    var plen = socklen_t(4)
    getsockopt(c, 0, 2 /* LOCAL_PEERPID */, &pid, &plen)
    var buf = [UInt8](repeating: 0, count: 64)
    let n = read(c, &buf, 64)
    let tag = String(decoding: buf.prefix(max(n, 0)), as: UTF8.self)
    var line = "PEER sock=\(path) tag=\(tag) token_rc=\(rc) errno=\(rc == 0 ? 0 : errno) pid(token)=\(tok[5]) pid(peerpid)=\(pid)"
    let data = Data(bytes: tok, count: 32)
    var code: SecCode?
    let g = SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributeAudit: data] as CFDictionary, [], &code)
    line += " guest_status=\(g)"
    if let code {
        var sc: SecStaticCode?
        SecCodeCopyStaticCode(code, [], &sc)
        var info: CFDictionary?
        if let sc, SecCodeCopySigningInformation(sc, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == 0,
           let d = info as? [String: Any] {
            line += " ident=\(d[kSecCodeInfoIdentifier as String] ?? "?") team=\(d[kSecCodeInfoTeamIdentifier as String] ?? "none") flags=\(d[kSecCodeInfoFlags as String] ?? "?")"
        }
        var req: SecRequirement?
        SecRequirementCreateWithString("identifier \"dev.ryro.sinete.s0.token\"" as CFString, [], &req)
        if let req { line += " reqcheck=\(SecCodeCheckValidity(code, [], req))" }
    }
    print(line)
    _ = write(c, "ok", 2)
    close(c)
}
}
for p in CommandLine.arguments.dropFirst() {
    Thread.detachNewThread { serve(p) }
}
while true { sleep(1000) }
