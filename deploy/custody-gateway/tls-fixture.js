// Private, synthetic upstreams for test-startup.py. No host ports are exposed.
"use strict";

const { readFileSync } = require("node:fs");
const https = require("node:https");
const tls = require("node:tls");

const pem = (name) => readFileSync("/fixtures/" + name);
const credentials = (name) => ({ cert: pem(name + ".crt"), key: pem(name + ".key") });

// One line per request, so the test can read which upstream a request reached.
const hit = (name, request) => console.log("hit " + name + " " + request.method + " " + request.url);

https.createServer(credentials("console"), (request, response) => {
  request.resume();
  hit("console", request);
  response.end("console fixture " + request.method + " " + request.url);
}).listen(7443, "0.0.0.0");

// Answers as the Vault's custody listener does for the gateway: it requires a
// client certificate signed by the test CA, accepts only the gateway's name,
// and returns the request line, the peer and every header exactly as received.
// It always sets a cookie, so the test can see where the gateway lets it out.
https.createServer({
  ...credentials("vault"),
  ca: pem("issuer.crt"),
  requestCert: true,
  rejectUnauthorized: true,
}, (request, response) => {
  request.resume();
  hit("vault", request);
  const peer = request.socket.getPeerCertificate().subjectaltname;
  if (!request.socket.authorized || peer !== "DNS:sinete-custody-gateway") {
    response.writeHead(403).end();
    return;
  }
  response.writeHead(200, {
    "Content-Type": "application/json",
    "Set-Cookie": "__Host-fixture=1; Path=/; Secure; HttpOnly; SameSite=Strict",
  });
  response.end(JSON.stringify({
    fixture: "vault",
    method: request.method,
    url: request.url,
    peer,
    rawHeaders: request.rawHeaders,
  }));
}).listen(7445, "0.0.0.0");

tls.createServer({
  ...credentials("edge"),
  ca: pem("issuer.crt"),
  requestCert: true,
  rejectUnauthorized: true,
  ALPNProtocols: ["sinete-edge/1"],
}, (connection) => {
  if (!connection.authorized ||
      connection.getPeerCertificate().subjectaltname !== "URI:urn:sinete:device:test-pc" ||
      connection.alpnProtocol !== "sinete-edge/1") {
    connection.destroy();
    return;
  }
  let received = Buffer.alloc(0);
  connection.on("data", (chunk) => {
    received = Buffer.concat([received, chunk]);
    if (received.length >= 512) {
      connection.end(Buffer.concat([Buffer.from("edge fixture "), received]));
    }
  });
  connection.on("error", () => connection.destroy());
}).listen(7404, "0.0.0.0");
