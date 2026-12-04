// Private, synthetic upstreams for test-startup.py. No host ports are exposed.
"use strict";

const { readFileSync } = require("node:fs");
const https = require("node:https");
const tls = require("node:tls");

const pem = (name) => readFileSync("/fixtures/" + name);
const credentials = (name) => ({ cert: pem(name + ".crt"), key: pem(name + ".key") });

https.createServer(credentials("console"), (request, response) => {
  request.resume();
  response.end("console fixture " + request.method + " " + request.url);
}).listen(7443, "0.0.0.0");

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
