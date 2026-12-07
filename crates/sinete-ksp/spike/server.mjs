// TLS server of the S0w spike: asks for a client certificate, logs what it
// receives and answers after a delay so a test can inspect the browser.
//
// usage: node server.mjs <port> <TLSv1.2|TLSv1.3> <server cert> <server key> <ca cert> <log file> <hold ms>
import fs from "node:fs";
import https from "node:https";

const [port, maxVersion, certFile, keyFile, caFile, logFile, holdMs] = process.argv.slice(2);

function log(entry) {
  fs.appendFileSync(logFile, `${JSON.stringify({ at: new Date().toISOString(), port, ...entry })}\n`);
}

function chainOf(cert) {
  const out = [];
  const seen = new Set();
  let current = cert;
  while (current && current.fingerprint256 && !seen.has(current.fingerprint256)) {
    seen.add(current.fingerprint256);
    out.push({ subject: current.subject?.CN, issuer: current.issuer?.CN, sigalg: current.sigalg ?? null });
    current = current.issuerCertificate;
  }
  return out;
}

const server = https.createServer(
  {
    key: fs.readFileSync(keyFile),
    cert: fs.readFileSync(certFile),
    ca: fs.readFileSync(caFile),
    requestCert: true,
    rejectUnauthorized: false,
    minVersion: maxVersion,
    maxVersion,
  },
  (req, res) => {
    const socket = req.socket;
    const peer = socket.getPeerCertificate(true);
    const has = peer && Object.keys(peer).length > 0;
    log({
      event: "request",
      url: req.url,
      userAgent: req.headers["user-agent"],
      protocol: socket.getProtocol(),
      cipher: socket.getCipher()?.name,
      clientCertificate: has,
      authorized: socket.authorized,
      authorizationError: socket.authorizationError ?? null,
      chain: has ? chainOf(peer) : [],
    });
    setTimeout(() => {
      res.writeHead(200, { "content-type": "text/plain" });
      res.end(`client certificate: ${has ? peer.subject?.CN : "none"}\n`);
    }, Number(holdMs));
  },
);

// 'secureConnection' fires after the handshake, so a client's CertificateVerify
// has been checked by then; a bad signature ends in 'tlsClientError'.
server.on("secureConnection", (socket) => {
  log({ event: "handshake-complete", protocol: socket.getProtocol(), authorized: socket.authorized });
});
server.on("tlsClientError", (err) => {
  log({ event: "tls-client-error", code: err.code, message: err.message });
});
server.listen(Number(port), "127.0.0.1", () => log({ event: "listening", maxVersion }));
