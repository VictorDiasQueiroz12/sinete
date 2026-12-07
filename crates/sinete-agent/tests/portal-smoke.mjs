// End-to-end smoke test of the single-origin gateway layout, run by CI (job
// `smoke` in .github/workflows/ci.yml) and runnable by hand.
//
// It starts, on loopback and from nothing:
//   - a disposable PostgreSQL database, migrated by `sinete database migrate`;
//   - an OIDC provider fixture (the identity provider) on its own origin;
//   - `sinete vault` (custody profile): the login, passkey and device-pairing
//     routes and the A1 upload, with the OIDC policy file named by `[login]`,
//     and, once the organization exists, the gRPC listener;
//   - `sinete console` with `[console.custody_gateway]` and no login code: it
//     asks the Vault who the person is over mutual TLS;
//   - `sinete edge`, behind the gateway on TLS ALPN `sinete-edge`;
//   - a real NGINX built from the repository's own templates
//     (deploy/custody-gateway/*.template and nginx.conf, the image of
//     gateway.compose.yaml), in a container on the host network: the one
//     public origin `https://console.localhost:8443`;
//   - the real `sinete-agent` binary, which is given nothing but the address of
//     the Sinete (`portal --sinete <address> --data-dir <folder>`, plus the
//     lab-only `--extra-ca`), and a synthetic portal that checks the A1
//     client certificate.
//
// The agent learns everything else the way a person's agent does: it reads
// `/.well-known/sinete` (the Edge address and the two CAs), makes its own
// device key, pairs with the public key, and receives a device certificate
// that the Vault signs with the device CA. Its Edge address is a loopback relay
// in front of the gateway so that the script can hold a connection to the Edge.
//
// The "browser" is this script. It sends what a browser sends to the gateway
// (Origin, Sec-Fetch-Site, the Strict session cookie, the Lax sign-in cookie
// alone on the cross-site callback) and pairs a device the way a person does:
// it types the code the agent shows and confirms on a POST, because there is no
// one-click approval link. A paired computer is useless until an administrator
// releases it (`POST /devices`, `action=release`), so the script does that as
// the administrator, and asks the Vault's portal list through the agent.
//
// What it needs on the machine (CI provides all of it):
//   - the two binaries built from the same checkout:
//       node portal-smoke.mjs <sinete> <sinete-agent> <disposable Postgres port>
//   - a PostgreSQL 18 server on loopback with the dedicated database
//     `a3_agent_fixture` (the script refuses any other), user `postgres`, no
//     password (a throwaway server), and `psql` on the PATH;
//   - Node.js 20 or later, OpenSSL 3 (`req -addext`) and Docker, for the
//     gateway image pinned in deploy/custody-gateway/gateway.compose.yaml;
//   - `console.localhost` and `idp.localhost` resolving to 127.0.0.1. CI adds
//     them to /etc/hosts. By hand, add the line
//     `127.0.0.1 console.localhost idp.localhost`: the agent and the Vault
//     resolve names with the system resolver;
//   - TCP 8443 and 8444 on loopback free: the gateway template fixes them.
//
// Nothing secret is kept in the repository: the CA, every key, the A1 password,
// the wrapping key and the passkeys are generated for each run, and the failure
// output redacts anything that looks like a token or a cookie.
import { execFile, execFileSync, spawn } from 'node:child_process';
import { promisify } from 'node:util';
import assert from 'node:assert/strict';
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, randomUUID, sign } from 'node:crypto';
import { lookup as dnsLookup } from 'node:dns/promises';
import { createServer, request as httpsRequest } from 'node:https';
import { request as httpRequest } from 'node:http';
import { connect as tcpConnect, createServer as tcpServer } from 'node:net';
import { once } from 'node:events';
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { tmpdir } from 'node:os';
import { setTimeout as sleep } from 'node:timers/promises';

const [binArg, agentArg, portArg] = process.argv.slice(2);
const port = Number(portArg);
if (!binArg || !agentArg || !/^\d+$/.test(portArg ?? '') || port < 1024 || port > 65535 || port === 5432) {
  throw new Error('Usage: node portal-smoke.mjs <sinete> <sinete-agent> <disposable Postgres port>');
}
const bin = resolve(binArg);
const agent = resolve(agentArg);
const repository = resolve(fileURLToPath(new URL('../../..', import.meta.url)));
const gatewayFiles = join(repository, 'deploy', 'custody-gateway');
const scratch = mkdtempSync(join(tmpdir(), 'sinete-smoke-'));
const psql = 'psql';
const openssl = 'openssl';
const fixtureDatabase = 'a3_agent_fixture';
const suffix = process.pid + '_' + randomBytes(3).toString('hex');
const database = 'a3_smoke_' + suffix;
const ownerUrl = 'postgres://postgres@127.0.0.1:' + port + '/';
const managerUrl = ownerUrl + fixtureDatabase;
const databaseUrl = ownerUrl + database;
const pgEnv = {
  PATH: process.env.PATH, PGCONNECT_TIMEOUT: '3', PGSSLMODE: 'disable',
  PGPASSFILE: join(scratch, 'missing-pgpass'), PGAPPNAME: 'sinete-smoke',
};

// The one public origin. The gateway template fixes its listeners (8443 on the
// public side, 8444 behind it), so the port is fixed too.
const publicHost = 'console.localhost';
const gatewayPort = 8443;
const gatewayInnerPort = 8444;
const origin = 'https://' + publicHost + ':' + gatewayPort;
const idpHost = 'idp.localhost';
const portalHost = 'portal.example.test';
// The id of the main computer, which the Vault derives from the agent's key:
// known once the agent has made the key.
let mainDevice;
const appId = 'br/ecac';
const operator = 'synthetic-smoke';
const gatewayName = 'sinete-smoke-gateway-' + suffix;

const certificate = name => join(scratch, name);
const out = message => console.log(message);
let assertions = 0;
// Anything that looks like a token, a cookie or a digest never reaches a log.
function redact(text) {
  return String(text)
    .replace(/sat\.[A-Za-z0-9_-]+/g, 'sat.[redacted]')
    .replace(/__Host-[A-Za-z-]+=[^;\s]+/g, '__Host-[redacted]')
    .replace(/[A-Za-z0-9_-]{40,}/g, '[redacted]');
}
function check(condition, label) {
  assert.ok(condition, label);
  assertions++;
}
function same(actual, expected, label) {
  assert.deepEqual(actual, expected, label + ' (got ' + redact(JSON.stringify(actual)) + ')');
  assertions++;
}
function status(response, expected, label) {
  assert.equal(response.code, expected,
    label + ' (HTTP ' + response.code + ' ' + redact(response.body.slice(0, 160).replace(/\s+/g, ' ')) + ')');
  assertions++;
}
function run(file, args, options = {}) {
  return execFileSync(file, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 30000, ...options });
}
function sql(statement, target = databaseUrl) {
  return run(psql, ['-X', '-w', '-qAt', '-v', 'ON_ERROR_STOP=1', '-d', target, '-c', statement], { env: pgEnv }).trim();
}
function shellFile(name, contents) {
  const path = certificate(name);
  writeFileSync(path, contents, { mode: 0o600 });
  return path;
}
async function listen(server, host = '127.0.0.1', where = 0) {
  server.listen(where, host);
  await once(server, 'listening');
  return server.address().port;
}
async function reservePort() {
  const server = tcpServer();
  const reserved = await listen(server);
  await new Promise(done => server.close(done));
  return reserved;
}
async function assertFree(where, host) {
  const server = tcpServer();
  server.listen(where, host);
  try {
    await once(server, 'listening');
  } catch (error) {
    throw new Error('TCP ' + host + ':' + where + ' is in use (' + error.code + '); the gateway template needs it');
  }
  await new Promise(done => server.close(done));
}
function pinLocal(_host, options, receive) {
  if (options.all) {
    receive(null, [{ address: '127.0.0.1', family: 4 }]);
  } else {
    receive(null, '127.0.0.1', 4);
  }
}
async function stop(child) {
  if (child && child.exitCode === null && child.signalCode === null) {
    child.kill('SIGTERM');
    await Promise.race([once(child, 'exit'), sleep(2500)]);
    if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
  }
}
// One HTTPS request with every name pinned to loopback: the way a browser at
// the public origin reaches the gateway, and the way the script reaches the
// fixtures. `body` is a string or a Buffer; an empty POST says so.
function fetchLocal(url, ca, { method = 'GET', headers = {}, body, servername } = {}) {
  return new Promise((resolveRequest, reject) => {
    const sent = { ...headers };
    if (body !== undefined) sent['Content-Length'] = Buffer.byteLength(body);
    else if (method === 'POST') sent['Content-Length'] = '0';
    const options = { method, headers: sent, ca, lookup: pinLocal, agent: false, timeout: 20000 };
    if (servername) options.servername = servername;
    lastRequest = method + ' ' + new URL(url).pathname;
    const req = httpsRequest(url, options, response => {
      const chunks = [];
      response.on('data', chunk => chunks.push(chunk));
      response.on('end', () => resolveRequest({
        code: response.statusCode, headers: response.headers, body: Buffer.concat(chunks).toString('utf8'),
      }));
      response.on('error', reject);
    });
    req.on('error', reject);
    req.on('timeout', () => req.destroy(new Error('HTTP deadline exceeded')));
    req.end(body);
  });
}
let lastRequest = 'none';
const sessionCookie = '__Host-sinete-session';
const challengeCookie = '__Host-sinete-oidc';
function decodeEntities(text) {
  return text.replaceAll('&amp;', '&').replaceAll('&#38;', '&').replaceAll('&quot;', '"')
    .replaceAll('&#39;', "'").replaceAll('&lt;', '<').replaceAll('&gt;', '>');
}
// The hidden fields of every form of a page, one object per form.
function forms(html) {
  return html.split(/<form\b/).slice(1).map(form => {
    const fields = {};
    for (const tag of form.split('</form>')[0].matchAll(/<input\b[^>]*>/g)) {
      if (!/type="hidden"/.test(tag[0])) continue;
      const name = tag[0].match(/\bname="([^"]*)"/)?.[1];
      const value = tag[0].match(/\bvalue="([^"]*)"/)?.[1];
      if (name) fields[name] = decodeEntities(value ?? '');
    }
    return fields;
  });
}
const material = {};
// The browser at the public origin. It keeps cookies like a browser does: the
// Strict session cookie goes only with same-site requests, the Lax sign-in
// cookie also with the cross-site navigation back from the provider.
class Browser {
  constructor() {
    this.cookies = new Map();
  }
  async send(path, { method = 'GET', sameSite = true, headers = {}, json, form, accept = 'text/html' } = {}) {
    const request = new URL(path, origin);
    check(request.origin === origin, 'a browser request stays on the public origin');
    const sent = { Accept: accept, ...headers };
    if (method === 'POST') {
      sent.Origin = origin;
      sent['Sec-Fetch-Site'] = 'same-origin';
    }
    const cookies = Array.from(this.cookies.entries())
      .filter(([name]) => sameSite || name === challengeCookie)
      .map(([name, value]) => name + '=' + value);
    if (cookies.length) sent.Cookie = cookies.join('; ');
    let body;
    if (json !== undefined) {
      sent['Content-Type'] = 'application/json';
      body = JSON.stringify(json);
    }
    if (form !== undefined) {
      sent['Content-Type'] = 'application/x-www-form-urlencoded';
      body = new URLSearchParams(form).toString();
    }
    const response = await fetchLocal(request, material.ca, { method, headers: sent, body });
    for (const cookie of [response.headers['set-cookie'] ?? []].flat()) {
      const [pair, ...attributes] = cookie.split(';').map(value => value.trim());
      const delimiter = pair.indexOf('=');
      const name = pair.slice(0, delimiter);
      const value = pair.slice(delimiter + 1);
      if (!value || attributes.includes('Max-Age=0')) this.cookies.delete(name);
      else this.cookies.set(name, value);
    }
    return response;
  }
  // Starts a sign-in (or a confirmation), follows the provider as a browser
  // does and returns the answer of the callback. `stepUp` says the provider is
  // asked for fresh MFA: the first sign-in of an installation and every
  // confirmation do.
  async authenticate(identity, { reauth = false, stepUp = false } = {}) {
    const start = await this.send(reauth ? '/auth/oidc/reauth' : '/auth/oidc/login', { method: 'POST' });
    status(start, 200, 'the Vault starts the OIDC flow behind the gateway');
    const encoded = start.body.match(/<a class="primary-action" href="([^"]+)"/)?.[1];
    check(encoded, 'the Vault answers with the provider continuation link');
    const params = new URL(decodeEntities(encoded));
    check(params.origin === issuer.origin, 'the authorization request goes to the pinned provider');
    check(params.searchParams.get('code_challenge_method') === 'S256', 'the authorization request sends PKCE S256');
    check(params.searchParams.get('redirect_uri') === origin + '/auth/oidc/callback', 'the registered callback is the public origin');
    if (stepUp) {
      check(params.searchParams.get('max_age') === '0' && params.searchParams.get('acr_values') === 'fixture-mfa',
        'the request asks the provider for fresh MFA');
    } else {
      check(!params.searchParams.has('max_age') && !params.searchParams.has('acr_values'),
        'an ordinary sign-in keeps the provider session');
    }
    const reply = await fetchLocal(params, material.ca, { headers: { 'x-fixture-identity': identity } });
    assert.equal(reply.code, 302, 'the provider returns a redirect (HTTP ' + reply.code + ')');
    const callback = new URL(reply.headers.location);
    check(callback.origin === origin, 'the provider returns to the public origin');
    // A cross-site top-level GET: the Lax sign-in cookie travels, the Strict
    // session cookie stays in the jar.
    return this.send(callback.pathname + callback.search, { sameSite: false, headers: { 'Sec-Fetch-Site': 'cross-site' } });
  }
  async status() {
    const result = await this.send('/auth/session-status', { accept: 'application/json' });
    status(result, 200, 'the Console reads the session from the Vault');
    return JSON.parse(result.body);
  }
}

// The run's certificate authority and its leaves.
run(openssl, ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-sha256', '-days', '1', '-subj', '/CN=Sinete smoke CA',
  '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
  '-keyout', certificate('ca.key'), '-out', certificate('ca.pem')]);
material.ca = readFileSync(certificate('ca.pem'));
// One leaf of the run's CA. `sans` is an OpenSSL subjectAltName value.
function issue(name, sans, eku) {
  run(openssl, ['req', '-new', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=' + name,
    '-out', certificate(name + '.csr'), '-keyout', certificate(name + '.key')]);
  const ext = shellFile(name + '.ext', 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage='
    + eku + '\nsubjectAltName=' + sans + '\n');
  run(openssl, ['x509', '-req', '-in', certificate(name + '.csr'), '-CA', certificate('ca.pem'), '-CAkey', certificate('ca.key'),
    '-CAcreateserial', '-days', '1', '-sha256', '-extfile', ext, '-out', certificate(name + '.pem')]);
}
issue('idp', 'DNS:' + idpHost, 'serverAuth');
// The private listeners the gateway and the Console verify by name.
issue('console-server', 'DNS:console,IP:127.0.0.1', 'serverAuth');
issue('vault-custody', 'DNS:vault,IP:127.0.0.1', 'serverAuth');
// The client identities the Vault tells apart by their DNS SAN.
issue('gateway-client', 'DNS:sinete-custody-gateway', 'clientAuth');
issue('console-client', 'DNS:sinete-custody-console', 'clientAuth');
// The public name: what browsers and the agent's Edge connection verify.
issue('public', 'DNS:' + publicHost, 'serverAuth');
// The internal PKI of the gRPC channel: one Sinete identity URI each.
issue('vault-rpc', 'DNS:vault.sinete.internal,URI:spiffe://sinete/vault', 'serverAuth,clientAuth');
issue('console-rpc', 'DNS:console.sinete.internal,URI:spiffe://sinete/console', 'serverAuth,clientAuth');
issue('edge-rpc', 'DNS:edge.sinete.internal,URI:spiffe://sinete/edge', 'serverAuth,clientAuth');
issue('edge-listener', 'DNS:' + publicHost, 'serverAuth');
// The device CA: the Vault signs one certificate per paired computer with its
// key, and the Edge trusts its certificate for devices. Its key is an EC P-256
// PKCS#8 file, as the Vault requires; no agent gets a certificate from here.
run(openssl, ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-sha256', '-days', '1',
  '-subj', '/CN=Sinete smoke device CA', '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0',
  '-addext', 'keyUsage=critical,keyCertSign', '-keyout', certificate('device-ca.key'), '-out', certificate('device-ca.pem')]);
issue('portal-server', 'DNS:' + portalHost, 'serverAuth');
issue('a1', 'URI:urn:sinete:test:a1', 'clientAuth');
issue('a1-replacement', 'URI:urn:sinete:test:a1-replacement', 'clientAuth');
function pem(name) { return readFileSync(certificate(name + '.pem')); }
function key(name) { return readFileSync(certificate(name + '.key')); }
function hash(bytes) { return createHash('sha256').update(bytes).digest(); }
function quote(value) { return "'" + value.replaceAll("'", "''") + "'"; }

// The gateway reads one directory with exactly these files (see
// deploy/custody-gateway/README.md): the public certificate, the CAs it
// verifies the Console and the Vault with, and its own client certificate.
const gatewayDirectory = join(scratch, 'gateway');
mkdirSync(gatewayDirectory, { mode: 0o755 });
for (const [source, target] of [
  ['public.pem', 'public.crt'], ['public.key', 'public.key'], ['ca.pem', 'console-ca.crt'], ['ca.pem', 'vault-ca.crt'],
  ['gateway-client.pem', 'vault-client.crt'], ['gateway-client.key', 'vault-client.key'],
]) {
  writeFileSync(join(gatewayDirectory, target), readFileSync(certificate(source)), { mode: 0o444 });
}
const releases = join(scratch, 'releases');
mkdirSync(releases, { mode: 0o755 });

// The identity provider fixture.
const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwk = { ...publicKey.export({ format: 'jwk' }), alg: 'RS256', use: 'sig', kid: 'fixture-1', key_ops: ['verify'] };
const mintFixture = new Map();
const clientId = 'smoke-console';
const identities = new Map([
  ['reviewer1', { sub: 'reviewer1', roles: ['workspace-access', 'workspace-admin'], mfa: true }],
  ['reviewer2', { sub: 'reviewer2', roles: ['workspace-access', 'workspace-admin'], mfa: true }],
  ['admin-mfa', { sub: 'admin', roles: ['workspace-access', 'workspace-admin'], mfa: true }],
  ['admin-basic', { sub: 'admin-basic', roles: ['workspace-access', 'workspace-admin'], mfa: false }],
  ['member-mfa', { sub: 'member', roles: ['workspace-access'], mfa: true }],
  ['member-basic', { sub: 'member', roles: ['workspace-access'], mfa: false }],
  ['member-disabled', { sub: 'disabled-member', roles: ['workspace-access'], mfa: false }],
  ['member-logout', { sub: 'logout-member', roles: ['workspace-access'], mfa: false }],
  ['admin-unadmitted', { sub: 'unadmitted-admin', roles: ['workspace-admin'], mfa: true }],
]);
const idp = createServer({ cert: pem('idp'), key: key('idp') }, (req, res) => {
  function endJson(code, body) {
    res.writeHead(code, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
    res.end(JSON.stringify(body));
  }
  const url = new URL(req.url, issuer);
  if (req.method === 'GET' && url.pathname === '/test/.well-known/openid-configuration') {
    return endJson(200, {
      issuer: issuer.href, authorization_endpoint: issuer.origin + '/authorize', token_endpoint: issuer.origin + '/token', jwks_uri: issuer.origin + '/jwks',
      authorization_response_iss_parameter_supported: true, id_token_signing_alg_values_supported: ['RS256'], code_challenge_methods_supported: ['S256'],
    });
  }
  if (req.method === 'GET' && url.pathname === '/jwks') return endJson(200, { keys: [jwk] });
  if (req.method === 'GET' && url.pathname === '/authorize') {
    const query = url.searchParams;
    const identity = identities.get(req.headers['x-fixture-identity']);
    if (!identity || query.get('client_id') !== clientId || query.get('response_type') !== 'code'
        || query.get('redirect_uri') !== origin + '/auth/oidc/callback' || query.get('code_challenge_method') !== 'S256'
        || !query.has('nonce') || !query.has('state') || !query.has('code_challenge')) {
      return endJson(400, { error: 'invalid_fixture_request' });
    }
    const code = randomBytes(32).toString('base64url');
    mintFixture.set(code, { identity, nonce: query.get('nonce'), challenge: query.get('code_challenge') });
    const callback = new URL('/auth/oidc/callback', origin);
    callback.searchParams.set('code', code);
    callback.searchParams.set('state', query.get('state'));
    callback.searchParams.set('iss', issuer.href);
    res.writeHead(302, { Location: callback.href, 'Cache-Control': 'no-store' });
    return res.end();
  }
  if (req.method === 'POST' && url.pathname === '/token') {
    let body = '';
    req.setEncoding('utf8');
    req.on('data', chunk => { body += chunk; if (body.length > 8192) req.destroy(); });
    req.on('end', () => {
      const params = new URLSearchParams(body);
      const code = params.get('code');
      const fixture = mintFixture.get(code);
      mintFixture.delete(code);
      if (!fixture || params.get('client_id') !== clientId || params.get('grant_type') !== 'authorization_code'
          || params.get('redirect_uri') !== origin + '/auth/oidc/callback'
          || createHash('sha256').update(params.get('code_verifier') ?? '').digest('base64url') !== fixture.challenge) {
        return endJson(400, { error: 'invalid_grant' });
      }
      const now = Math.floor(Date.now() / 1000);
      const claims = {
        iss: issuer.href, sub: fixture.identity.sub, aud: clientId, iat: now, exp: now + 300, nonce: fixture.nonce,
        name: fixture.identity.sub === 'admin' ? 'Smoke Admin' : 'Smoke Member', sinete_roles: fixture.identity.roles,
      };
      if (fixture.identity.mfa) {
        claims.acr = 'fixture-mfa';
        claims.auth_time = now;
      }
      const encoded = value => Buffer.from(JSON.stringify(value)).toString('base64url');
      const data = encoded({ alg: 'RS256', typ: 'JWT', kid: jwk.kid }) + '.' + encoded(claims);
      const token = data + '.' + sign('RSA-SHA256', Buffer.from(data), privateKey).toString('base64url');
      return endJson(200, { id_token: token });
    });
    return;
  }
  return endJson(404, { error: 'unknown_fixture_endpoint' });
});
const idpPort = await listen(idp);
const issuer = new URL('https://' + idpHost + ':' + idpPort + '/test');

const children = new Map();
const diagnosticStreams = new Map();
const roles = new Set();
const consolePort = await reservePort();
const custodyPort = await reservePort();
const vaultHealth = await reservePort();
const vaultListen = await reservePort();
const grpcPort = await reservePort();
const proxyPort = await reservePort();
const edgeHealth = await reservePort();
// The Edge address the discovery document names: a loopback relay that
// forwards to the gateway and can hold connections (see `startRelay`).
let relay;
let created = false;
let gatewayStarted = false;
let phase = 'initialization';
let portalServer;
let hits = 0;
let spoofedDenials = 0;
// The portal answers the next request with a 403 that carries the Edge's own
// marker, as a hostile portal might.
let denyNext = false;
const scriptLog = [];
const dbArgs = ['--database-url-file', shellFile('owner.url', databaseUrl + '\n'), '--disable-tls-for-local-dev'];
const environment = { PATH: process.env.PATH, RUST_LOG: 'warn' };

function loginRole(type) {
  const name = database + '_' + type;
  sql('CREATE ROLE ' + name + ' LOGIN IN ROLE sinete_' + type, managerUrl);
  roles.add(name);
  sql('GRANT CONNECT ON DATABASE ' + database + ' TO ' + name);
  return shellFile(type + '.url', 'postgres://' + name + '@127.0.0.1:' + port + '/' + database + '\n');
}
async function cmd(config, ...args) {
  return promisify(execFile)(bin, ['--config', config, ...args], { env: environment, timeout: 60000 }).then(output => output.stdout);
}
function child(binary, args, label) {
  const instance = spawn(binary, args, { env: environment, stdio: ['ignore', 'pipe', 'pipe'] });
  children.set(label, instance);
  let stderr = '';
  for (const stream of [instance.stdout, instance.stderr]) {
    stream.on('data', chunk => { stderr = (stderr + chunk.toString()).slice(-16000).replace(/\x1b\[[0-9;]*m/g, ''); });
  }
  diagnosticStreams.set(label, () => stderr);
  instance.on('error', () => { scriptLog.push(label + ': spawn error'); });
  instance.once('exit', (code, signal) => { scriptLog.push(label + ' exited ' + (code ?? signal)); });
  return { instance, stderr: () => stderr };
}
async function poll(condition, maxMs = 20000) {
  const until = Date.now() + maxMs;
  while (Date.now() < until) {
    try {
      const value = await condition();
      if (value) return value;
    } catch (error) {
      if (!['ECONNREFUSED', 'ECONNRESET', 'EPIPE'].includes(error.code) && !/deadline/.test(error.message)) throw error;
    }
    await sleep(100);
  }
  throw new Error('fixture deadline exceeded');
}
function probe(target) {
  return new Promise((resolveProbe, reject) => {
    const req = httpRequest({ host: '127.0.0.1', port: target, path: '/livez', timeout: 500 }, res => {
      res.resume();
      res.once('end', () => resolveProbe(res.statusCode === 200));
    });
    req.on('error', reject);
    req.on('timeout', () => req.destroy());
    req.end();
  });
}
const pack = shellFile('pack.toml', `
id = "fixture"
name = "Synthetic portal fixture"
[[application]]
id = "${appId}"
name = "Synthetic portal"
hosts = ["${portalHost}"]
status = "active"
`);
const oidcPolicy = shellFile('oidc.toml', `
[oidc]
issuer = "${issuer.href}"
client_id = "${clientId}"
organization = "Smoke Organization"
[admission]
claim = "sinete_roles"
any_of = ["workspace-access"]
[roles]
claim = "sinete_roles"
admin = ["workspace-admin"]
[assurance]
login = "provider_session"
privileged = "verified_mfa"
accepted_acr = ["fixture-mfa"]
max_age_seconds = 300
`);
const kekFile = shellFile('a1-kek', randomBytes(32));
const kekId = randomUUID();
// The top level the Vault and the Console share: the one origin, the policy
// files (the Vault's alone) and the switches a disposable lab needs.
function topLevel({ login }) {
  return `
public_origin = "${origin}"
${login ? `[login]
policy_file = "${oidcPolicy}"
ca_file = "${certificate('ca.pem')}"
` : ''}
[unsafe]
database_tls_disabled = true
${login ? 'private_idp_addresses = true' : ''}
`;
}
// The Vault: the custody listener behind the gateway (login, passkeys,
// pairing, A1 upload) and, from the second phase, gRPC for the Edge and the
// Console's rule publication.
function vaultConfig(file, { organization, vaultUrl }) {
  const grpc = organization ? `
[vault]
listen = "127.0.0.1:${vaultListen}"
grpc_listen = "127.0.0.1:${grpcPort}"
organization = "${organization}"
custody_rpc_only = true
[vault.database]
url_file = "${vaultUrl}"
[vault.tls]
ca_cert = "${certificate('ca.pem')}"
cert = "${certificate('vault-rpc.pem')}"
key = "${certificate('vault-rpc.key')}"
[vault.approvals]
required = 2
` : '';
  return shellFile(file, topLevel({ login: true }) + grpc + `
[vault.custody]
listen = "127.0.0.1:${custodyPort}"
health_listen = "127.0.0.1:${vaultHealth}"
database_url_file = "${vaultUrl}"
kek_path = "${kekFile}"
kek_id = "${kekId}"
cert_path = "${certificate('vault-custody.pem')}"
key_path = "${certificate('vault-custody.key')}"
gateway_client_ca = "${certificate('ca.pem')}"
application_pack = "${pack}"
[vault.agent]
edge_address = "${publicHost}:${relay.port}"
edge_ca = "${certificate('ca.pem')}"
portal_ca = "${certificate('ca.pem')}"
portal_url = "https://${portalHost}/"
device_ca_cert = "${certificate('device-ca.pem')}"
device_ca_key = "${certificate('device-ca.key')}"
`);
}
// The Console holds no login code and no policy file: it asks the Vault who
// the person is, over mutual TLS (`[console.custody_gateway]`).
function consoleConfig(file, consoleUrl, { approvals }) {
  return shellFile(file, topLevel({ login: false }) + `
[console]
listen = "127.0.0.1:${consolePort}"
release_cache_dir = "${releases}"
application_pack = "${pack}"
${approvals ? `usage_approval_quorum = 2
approval_vault_endpoint = "https://127.0.0.1:${grpcPort}"` : ''}
[console.tls]
cert_path = "${certificate('console-server.pem')}"
key_path = "${certificate('console-server.key')}"
[console.custody_gateway]
delete_url = "https://127.0.0.1:${custodyPort}/a1/delete"
session_url = "https://127.0.0.1:${custodyPort}/internal/login/session"
ca_path = "${certificate('ca.pem')}"
cert_path = "${certificate('console-client.pem')}"
key_path = "${certificate('console-client.key')}"
[database]
console_url_file = "${consoleUrl}"
${approvals ? `[console_services]
ca_file = "${certificate('ca.pem')}"
certificate_file = "${certificate('console-rpc.pem')}"
private_key_file = "${certificate('console-rpc.key')}"` : ''}
`);
}
function edgeConfig(edgeUrl, portalPort) {
  return shellFile('edge.toml', `
[unsafe]
database_tls_disabled = true
[database]
edge_url_file = "${edgeUrl}"
[edge_services]
vault_endpoint = "https://127.0.0.1:${grpcPort}"
[edge_services.identity]
ca_file = "${certificate('ca.pem')}"
certificate_file = "${certificate('edge-rpc.pem')}"
private_key_file = "${certificate('edge-rpc.key')}"
[edge]
listen = "127.0.0.1:${edgeHealth}"
application_pack = "${pack}"
[edge.proxy]
listen = "127.0.0.1:${proxyPort}"
ca = { cert = "${certificate('ca.pem')}", key = "${certificate('ca.key')}" }
upstream_roots = { kind = "pem", path = "${certificate('ca.pem')}" }
client_auth = { kind = "mtls", device_ca = "${certificate('device-ca.pem')}", server_cert = "${certificate('edge-listener.pem')}", server_key = "${certificate('edge-listener.key')}" }
[[edge.proxy.apps]]
host = "${portalHost}"
id = "${appId}"
connect_to = "127.0.0.1:${portalPort}"
`);
}
// The gateway: the image, the templates and the NGINX configuration of
// deploy/custody-gateway, unchanged, on the host network so that its
// upstreams are the loopback listeners of this run.
function gatewayImage() {
  const image = readFileSync(join(gatewayFiles, 'gateway.compose.yaml'), 'utf8').match(/^\s*image:\s*(\S+)\s*$/m)?.[1];
  check(image, 'the gateway image is named in gateway.compose.yaml');
  return image;
}
function startGateway() {
  const variables = {
    PUBLIC_HOST: publicHost, PUBLIC_AUTHORITY: publicHost + ':' + gatewayPort,
    CONSOLE_UPSTREAM: '127.0.0.1:' + consolePort, CONSOLE_TLS_NAME: 'console',
    VAULT_UPSTREAM: '127.0.0.1:' + custodyPort, VAULT_TLS_NAME: 'vault',
    EDGE_UPSTREAM: '127.0.0.1:' + proxyPort,
    NGINX_ENTRYPOINT_LOCAL_RESOLVERS: '1',
    NGINX_ENVSUBST_FILTER: '^(PUBLIC_HOST|PUBLIC_AUTHORITY|CONSOLE_UPSTREAM|CONSOLE_TLS_NAME|VAULT_UPSTREAM|VAULT_TLS_NAME|EDGE_UPSTREAM|NGINX_LOCAL_RESOLVERS)$',
  };
  const flags = ['run', '--detach', '--name', gatewayName, '--network', 'host', '--user', '101:101', '--read-only',
    '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true',
    '--tmpfs', '/etc/nginx/conf.d:uid=101,gid=101,mode=0750,size=1m', '--tmpfs', '/tmp:uid=101,gid=101,mode=0750,size=8m'];
  for (const [name, value] of Object.entries(variables)) flags.push('--env', name + '=' + value);
  flags.push('--volume', gatewayDirectory + ':/etc/nginx/tls:ro',
    '--volume', join(gatewayFiles, 'nginx.conf') + ':/etc/nginx/nginx.conf:ro',
    '--volume', join(gatewayFiles, 'default.conf.template') + ':/etc/nginx/templates/default.conf.template:ro',
    '--volume', join(gatewayFiles, 'agent-routing.conf.template') + ':/etc/nginx/templates/agent-routing.conf.template:ro',
    gatewayImage());
  run('docker', flags, { timeout: 180000 });
  gatewayStarted = true;
}
function gatewayLog() {
  try {
    return execFileSync('docker', ['logs', '--tail', '40', gatewayName], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  } catch {
    return '';
  }
}

// The agent and its pairing. The agent is given the address of the Sinete and a
// folder, nothing else; the person types the code the agent shows and confirms
// on a POST, in the browser that holds the company session.
const typedAddress = publicHost + ':' + gatewayPort;
function agentFolder(name) {
  const dir = join(scratch, 'agent-' + name);
  mkdirSync(dir, { mode: 0o700 });
  return dir;
}
function startAgent(dir, label, file) {
  const args = ['portal', '--sinete', typedAddress, '--data-dir', dir, '--extra-ca', certificate('ca.pem'), '--manual-pairing'];
  if (file) args.push('--output', file);
  return child(agent, args, label);
}
// RFC 4648 base32, lower case, no padding.
function base32(bytes) {
  const alphabet = 'abcdefghijklmnopqrstuvwxyz234567';
  let bits = 0;
  let value = 0;
  let text = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      text += alphabet[(value >>> (bits - 5)) & 31];
      bits -= 5;
      value &= (1 << bits) - 1;
    }
  }
  return bits > 0 ? text + alphabet[(value << (5 - bits)) & 31] : text;
}
// The Sinete's own folder inside an agent's data folder: the only entry.
function sineteFolder(dir) {
  const names = readdirSync(dir);
  same(names.length, 1, 'the agent keeps one folder per Sinete in its data folder');
  return join(dir, names[0]);
}
// The device id the Vault derives from the agent's key: the first 16 bytes of
// the SHA-256 of the public key, in lower case base32.
function deviceIdOf(dir) {
  const key = createPrivateKey(readFileSync(join(sineteFolder(dir), 'device-key.pem')));
  const spki = createPublicKey(key).export({ type: 'spki', format: 'der' });
  return base32(createHash('sha256').update(spki).digest().subarray(0, 16));
}
// A loopback TCP relay in front of the gateway: the Edge address the discovery
// document names. It forwards bytes untouched, and while it holds it keeps each
// new connection unanswered, so that the test changes the person, the rule or
// the device between the agent's portal list and its first request to the Edge.
async function startRelay(target) {
  let holding = false;
  const waiting = [];
  const sockets = new Set();
  function forward(socket) {
    const upstream = tcpConnect(target, '127.0.0.1', () => {
      socket.pipe(upstream);
      upstream.pipe(socket);
      socket.resume();
    });
    sockets.add(upstream);
    upstream.on('error', () => socket.destroy());
    upstream.on('close', () => socket.destroy());
    socket.on('close', () => upstream.destroy());
  }
  const server = tcpServer(socket => {
    sockets.add(socket);
    socket.pause();
    socket.on('error', () => socket.destroy());
    if (holding) waiting.push(socket);
    else forward(socket);
  });
  const relayPort = await listen(server);
  return {
    port: relayPort,
    hold() { holding = true; },
    held: () => waiting.length,
    release() {
      holding = false;
      for (const socket of waiting.splice(0)) forward(socket);
    },
    close() {
      for (const socket of sockets) socket.destroy();
      server.close();
    },
  };
}
async function agentSays(process, text, label, maxMs = 60000) {
  await poll(() => {
    if (process.stderr().includes(text)) return true;
    if (process.instance.exitCode !== null) throw new Error('Agent exited before: ' + label);
    return false;
  }, maxMs);
  check(true, label);
}
async function pairAgent(dir, member, label, file) {
  const process = startAgent(dir, label, file);
  const shown = await poll(() => {
    if (process.instance.exitCode !== null) throw new Error('Agent exited before requesting pairing');
    return process.stderr().match(/Compare this code in Sinete: ([A-Z0-9-]{11})\s+(\S+)/);
  });
  const [, code, uri] = shown;
  same(uri, origin + '/devices', label + ': the agent shows the pairing page with no code or pairing in the address');
  const device = deviceIdOf(dir);
  const page = await member.send('/devices');
  status(page, 200, label + ': the person opens the pairing page through the gateway');
  const review = forms(page.body).find(fields => fields.action === 'review');
  check(review?.session_id, label + ': the pairing form is bound to the current session');
  // A link cannot carry the code: no GET answers with a confirmation.
  const link = await member.send('/devices?code=' + code);
  check(!link.body.includes('name="pair_id"') && link.code !== 303, label + ': a GET that carries the code shows no confirmation');
  // A code that names no live pairing is refused without touching the real one.
  const unknown = await member.send('/devices', { method: 'POST', form: { action: 'review', session_id: review.session_id, code: 'AAAAA-AAAAA' } });
  status(unknown, 303, label + ': a code that names no pairing is refused with a redirect');
  same(unknown.headers.location, '/devices?notice=invalid', label + ': an unknown code is reported as invalid');
  const typed = await member.send('/devices', { method: 'POST', form: { action: 'review', session_id: review.session_id, code } });
  status(typed, 200, label + ': the Vault answers the typed code with a confirmation page');
  check(typed.body.includes('<code>' + device + '</code>'), label + ': the confirmation shows the device the Vault derived from the agent key');
  const confirmation = forms(typed.body).find(fields => fields.action === 'approve');
  check(confirmation?.pair_id && confirmation.code && confirmation.session_id, label + ': the confirmation form carries the pairing, the code and the session');
  const approved = await member.send('/devices', { method: 'POST', form: confirmation });
  status(approved, 303, label + ': the confirming POST approves the pairing');
  same(approved.headers.location, '/devices?notice=approved', label + ': the approval redirects to the page with a fixed notice');
  const back = await member.send(approved.headers.location);
  status(back, 200, label + ': the browser follows the redirect to the pairing page');
  check(back.body.includes('Pareamento autorizado'), label + ': the page words the approval');
  process.device = device;
  return process;
}
// One administrator releases a computer: the Vault checks the lease, the
// computer changes state and the ledger records it in the same transaction.
async function releaseDevice(admin, adminIdentity, device, label) {
  await confirm(admin, adminIdentity);
  const page = await admin.send('/devices');
  status(page, 200, label + ': the administrator opens the pairing page');
  const session = forms(page.body).find(fields => fields.action === 'review')?.session_id;
  check(session, label + ': the administrator page carries a session form');
  const released = await admin.send('/devices', { method: 'POST', form: { action: 'release', session_id: session, device_id: device } });
  status(released, 303, label + ': one administrator releases the computer');
  same(released.headers.location, '/devices?notice=released', label + ': the release redirects with a fixed notice');
  status(await admin.send(released.headers.location), 200, label + ': the gateway routes the page the release redirects to');
  same(sql('SELECT released_at IS NOT NULL AND revoked_at IS NULL FROM custody.devices WHERE device_id = ' + quote(device)), 't',
    label + ': the computer is released');
  const events = ledgerEvents('console.device.released').filter(event => event.attributes.device_id === device);
  same(events.length, 1, label + ': the release is in the ledger');
}
async function agentExit(process, label, maxMs = 120000) {
  const timeout = sleep(maxMs).then(() => { throw new Error('Agent did not end: ' + label); });
  const exit = process.instance.exitCode ?? (await Promise.race([once(process.instance, 'exit'), timeout]))[0];
  const match = process.stderr().match(/agent service stopped error=([^\r\n]+)/);
  if (match) scriptLog.push(label + ' failed: ' + match[1]);
  return exit;
}
const notReleased = 'Waiting for an administrator to release this computer.';
const noPortals = 'Nothing is available for you on this computer yet.';
async function portalGet(dir, member, label, shouldAllow) {
  const file = certificate(label + '.body');
  const process = await pairAgent(dir, member, label, file);
  const exit = await agentExit(process, label);
  if (shouldAllow) {
    same(exit, 0, label + ': the real Sinete agent reached the mTLS portal');
    same(readFileSync(file, 'utf8'), 'synthetic portal accepted the A1', label + ': the portal answered the A1 handshake');
  } else {
    check(exit !== 0, label + ': the real Sinete agent was denied on a fresh connection');
    const failure = process.stderr();
    const isMfaGate = label === 'requires-mfa';
    same(failure.includes('Confirm your identity with SSO'), isMfaGate, label + ': the MFA prompt appears only for a rule requiring confirmation');
    if (!isMfaGate) check(/HTTP 403/.test(failure), label + ': policy or the upstream denied the request');
  }
}
// A released computer whose person has no usable rule gets an empty portal
// list: the agent says nothing is available and waits, and reaches no portal.
async function portalWaits(dir, member, label) {
  const process = await pairAgent(dir, member, label);
  await agentSays(process, noPortals, label + ': the agent is told that nothing is available for the person');
  check(process.instance.exitCode === null, label + ': the agent waits instead of opening a connection to the Edge');
  await stop(process.instance);
}

// WebAuthn, as a software authenticator.
async function adminCredential(reviewer) {
  const { privateKey: credentialKey, publicKey: credentialPublic } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const point = credentialPublic.export({ format: 'jwk' });
  const x = Buffer.from(point.x, 'base64url');
  const y = Buffer.from(point.y, 'base64url');
  const cose = Buffer.concat([Buffer.from('a5010203262001215820', 'hex'), x, Buffer.from('225820', 'hex'), y]);
  const id = randomBytes(32);
  const start = await reviewer.send('/account/passkeys/start', { method: 'POST', accept: 'application/json' });
  status(start, 200, 'the Vault gives the approver a registration challenge through the gateway');
  const options = JSON.parse(start.body);
  same(options.rp_id, publicHost, 'the relying party is the host of the public origin');
  const authData = Buffer.concat([hash(options.rp_id), Buffer.from([69]), Buffer.alloc(20), Buffer.from([0, 32]), id, cose]);
  assert.ok(authData.length < 256);
  const attestation = Buffer.concat([
    Buffer.from('a363666d74646e6f6e656761747453746d74a068617574684461746158', 'hex'),
    Buffer.from([authData.length]), authData,
  ]);
  const client = Buffer.from(JSON.stringify({ type: 'webauthn.create', challenge: options.challenge, origin, crossOrigin: false }));
  status(await reviewer.send('/account/passkeys', { method: 'POST', accept: 'application/json', json: {
    client_data_json: client.toString('base64url'), attestation_object: attestation.toString('base64url'),
  } }), 204, 'the Vault registered the approver public key from the WebAuthn attestation');
  return { privateKey: credentialKey, id, count: 0, reviewer };
}
function assertion(credential, payload) {
  credential.count++;
  const flags = Buffer.alloc(5);
  flags[0] = 5;
  flags.writeUInt32BE(credential.count, 1);
  const auth = Buffer.concat([hash(publicHost), flags]);
  const client = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge: hash(payload).toString('base64url'), origin, crossOrigin: false }));
  const signature = sign('sha256', Buffer.concat([auth, hash(client)]), credential.privateKey);
  return {
    credential_id: credential.id.toString('base64url'), authenticator_data: auth.toString('base64url'),
    client_data_json: client.toString('base64url'), signature: signature.toString('base64url'),
  };
}
// A fresh MFA confirmation, so that a privileged step never depends on how
// long the run has taken.
async function confirm(browser, identity) {
  status(await browser.authenticate(identity, { reauth: true, stepUp: true }), 200, identity + ' confirmed MFA through the Vault');
}
async function submit(admin, adminIdentity, approvers, rulePath, operation, draft) {
  await confirm(admin, adminIdentity);
  const response = await admin.send(rulePath, { method: 'POST', accept: 'application/json', json: { operation, draft_id: draft } });
  status(response, 204, 'the Console creates a certificate proposal');
  const proposal = JSON.parse(sql("SELECT to_jsonb(found)::text FROM (SELECT p.id,encode(p.change_plain,'hex') AS change FROM public.console_proposals p JOIN custody.a1_usage_proposals a ON a.proposal_id=p.id WHERE a.draft_id="
    + quote(draft) + " ORDER BY p.proposed_at DESC,p.id DESC LIMIT 1) found"));
  check(/^[0-9a-f]+$/.test(proposal.change), 'the proposal carries its change bytes');
  const payload = Buffer.from(proposal.change, 'hex');
  for (const [index, credential] of approvers.entries()) {
    await confirm(credential.reviewer, credential.identity);
    status(await credential.reviewer.send('/approvals/' + proposal.id + '/approve', {
      method: 'POST', accept: 'application/json', json: assertion(credential, payload),
    }), 204, 'the Console sends the assertion to the Vault, which verifies the passkey');
    same(sql('SELECT status FROM public.console_proposals WHERE id = ' + quote(proposal.id)), index === 0 ? 'pending' : 'applied',
      'the proposal applies only after the second approver');
  }
}
async function importA1(admin, adminIdentity, operation, name, existing) {
  await confirm(admin, adminIdentity);
  const result = await admin.send('/certificates/a1/grant', {
    method: 'POST', accept: 'application/json', json: { operation, label: 'A1 Synthetic', ...existing },
  });
  status(result, 201, 'the Console issues an A1 grant to an elevated administrator');
  const password = randomBytes(20).toString('base64url');
  run(openssl, ['pkcs12', '-export', '-inkey', certificate(name + '.key'), '-in', certificate(name + '.pem'),
    '-keypbe', 'AES-256-CBC', '-certpbe', 'AES-256-CBC', '-macalg', 'sha256', '-out', certificate(name + '.pfx'), '-passout', 'stdin'],
    { stdio: ['pipe', 'pipe', 'pipe'], input: password + '\n' });
  const size = Buffer.alloc(2);
  size.writeUInt16BE(Buffer.byteLength(password), 0);
  const content = Buffer.concat([size, Buffer.from(password), readFileSync(certificate(name + '.pfx'))]);
  // The upload reaches the Vault through the gateway, on the public origin.
  const response = await fetchLocal(new URL('/a1', origin), material.ca, { method: 'POST', headers: {
    Origin: origin, Authorization: 'Bearer ' + JSON.parse(result.body).grant, 'Content-Type': 'application/octet-stream',
  }, body: content });
  status(response, 204, 'the Vault imports the synthetic PKCS#12 sent through the gateway');
  check(!response.headers['set-cookie'], 'the gateway hides cookies on the upload route');
  return JSON.parse(sql('SELECT to_jsonb(c)::text FROM (SELECT id,version_id,fingerprint FROM custody.vault_a1_inventory) c'));
}
async function registerRule(admin, adminIdentity, certificateInfo, memberId, confirmation) {
  await confirm(admin, adminIdentity);
  const path = '/certificates/' + certificateInfo.id + '/usage';
  const response = await admin.send(path, { method: 'POST', accept: 'application/json', json: {
    operation: 'add', user_id: memberId, version_id: certificateInfo.version_id, application_id: appId, confirmation,
  } });
  status(response, 204, 'an elevated admin saved the scoped certificate proposal');
  const draft = sql('SELECT id FROM custody.console_a1_usage_drafts WHERE version_id = ' + quote(certificateInfo.version_id));
  check(/^[0-9a-f-]{36}$/.test(draft), 'the certificate usage draft is available');
  return [path, draft];
}

// sinete_core::audit canonical bytes: 16-byte id, then length-prefixed
// (u64 big endian) kind, actor, attribute count and key/value pairs.
function decodeEvent(hex) {
  const bytes = Buffer.from(hex, 'hex');
  let offset = 16;
  const length = () => { const value = Number(bytes.readBigUInt64BE(offset)); offset += 8; return value; };
  const take = () => { const size = length(); const value = bytes.subarray(offset, offset + size).toString('utf8'); offset += size; return value; };
  const kind = take();
  const actor = take();
  const attributes = {};
  for (let count = length(); count > 0; count--) attributes[take()] = take();
  assert.equal(offset, bytes.length, 'the ledger payload decodes exactly');
  return { kind, actor, attributes };
}
// The ledger entries whose payload names `text`, decoded, oldest first.
function ledgerEvents(text) {
  const rows = sql("SELECT encode(payload,'hex') FROM public.ledger_entries WHERE position(convert_to(" + quote(text) + ",'UTF8') in payload) > 0 ORDER BY seq");
  return rows ? rows.split('\n').map(decodeEvent) : [];
}
function certificateUses() {
  return ledgerEvents('sinete.certificate.used').filter(event => event.kind === 'sinete.certificate.used');
}
// Fields that say who used which A1 version, on which portal and device, under which rule revision.
const useFields = ['action', 'algorithm', 'application_id', 'certificate_id', 'device', 'host', 'organization_id', 'session_id', 'usage_revision', 'version_id'];
function assertUse(use, expected, label) {
  same(use.actor, 'user:' + expected.user, label + ': the use names the user');
  for (const field of useFields) check(use.attributes[field], label + ': the use records ' + field);
  same(use.attributes.action, 'tls_client_auth', label + ': portal TLS client authentication');
  same(use.attributes.organization_id, expected.organization, label + ': the use names the organization');
  same(use.attributes.certificate_id, expected.certificate, label + ': the use names the certificate');
  same(use.attributes.version_id, expected.version, label + ': the use names the A1 version');
  same(use.attributes.application_id, appId, label + ': the use names the portal application');
  same(use.attributes.host, portalHost, label + ': the use names the portal host');
  same(use.attributes.device, mainDevice, label + ': the use names the device');
  same(use.attributes.usage_revision, expected.revision, label + ': the use names the rule revision');
}
// Checks the newest certificate-use event right after a handshake, while
// the grant revision it was authorized under is still the current one.
function assertLatestUse(count, expected, label) {
  const uses = certificateUses();
  same(uses.length, count, label + ': one certificate-use event per portal handshake');
  const revision = sql('SELECT revision FROM custody.a1_usage_grants WHERE active AND user_id = ' + quote(expected.user)
    + ' AND certificate_id = ' + quote(expected.certificate) + ' AND version_id = ' + quote(expected.version)
    + ' AND application_id = ' + quote(appId));
  check(/^[1-9][0-9]*$/.test(revision), label + ': the used rule is published');
  assertUse(uses.at(-1), { ...expected, revision }, label);
}
function stopIfInterrupted() {
  for (const process of children.values()) {
    if (process.exitCode === null) process.kill('SIGTERM');
  }
}
process.on('SIGINT', stopIfInterrupted);
process.on('SIGTERM', stopIfInterrupted);

try {
  phase = 'preconditions';
  for (const name of [publicHost, idpHost]) {
    const found = await dnsLookup(name, { all: true }).catch(() => []);
    check(found.length > 0 && found.every(entry => entry.address === '127.0.0.1' || entry.address === '::1'),
      name + ' must resolve to loopback (add `127.0.0.1 ' + publicHost + ' ' + idpHost + '` to /etc/hosts)');
  }
  await assertFree(gatewayPort, '0.0.0.0');
  await assertFree(gatewayInnerPort, '127.0.0.1');
  relay = await startRelay(gatewayPort);

  phase = 'disposable database and policy';
  same(sql("SELECT current_database() WHERE current_user='postgres'", managerUrl), fixtureDatabase, 'the server is the disposable fixture');
  sql('CREATE DATABASE ' + database, managerUrl);
  created = true;
  await cmd(shellFile('migration.toml', ''), 'database', 'migrate', ...dbArgs);
  const consoleUrl = loginRole('console');
  const vaultUrl = loginRole('vault');
  const edgeUrl = loginRole('edge');
  const firstVault = vaultConfig('vault-first.toml', { vaultUrl });
  const firstConsole = consoleConfig('console-first.toml', consoleUrl, { approvals: false });
  check((await cmd(firstVault, 'check-policy')).includes('valid'), 'check-policy validates the policy file and the provider');
  same((await cmd(firstVault, 'policy-status', ...dbArgs)).trim(), '0', 'a migrated installation starts at policy revision 0');
  await cmd(firstVault, 'activate-policy', ...dbArgs, '--expected-revision', '0', '--operator', operator);
  check(/^[1-9][0-9]*$/.test((await cmd(firstVault, 'policy-status', ...dbArgs)).trim()), 'activation advances the policy revision');
  check((await cmd(firstVault, 'check-policy', ...dbArgs)).includes('is the active revision'), 'the mounted policy is the active revision');

  phase = 'vault, console and gateway';
  child(bin, ['--config', firstVault, 'vault'], 'vault');
  await poll(() => probe(vaultHealth));
  child(bin, ['--config', firstConsole, 'console'], 'console');
  const direct = new URL('https://127.0.0.1:' + consolePort + '/readyz');
  // The Console is ready only when the Vault answers /internal/login/ready.
  await poll(async () => (await fetchLocal(direct, material.ca, { servername: 'console' })).code === 200, 60000);
  startGateway();
  const admin = new Browser();
  const member = new Browser();
  await poll(async () => (await member.send('/login')).code === 200, 60000);
  check((await member.send('/login')).body.includes('Entrar com SSO'), 'the Console serves the sign-in page through the gateway');
  out('PASS vault, console and a real NGINX gateway started from the repository templates');

  phase = 'gateway boundary';
  for (const [method, path] of [['GET', '/readyz'], ['GET', '/livez'], ['POST', '/auth/login/start'], ['POST', '/auth/enroll/finish'],
    ['GET', '/claim'], ['POST', '/admin/invites'], ['GET', '/vault/'], ['POST', '/vault/auth/oidc/login'], ['GET', '/devices/'],
    ['POST', '/auth/oidc/login?x=1'], ['GET', '/auth/oidc/callback/']]) {
    status(await member.send(path, { method, json: method === 'POST' ? {} : undefined }), 404, method + ' ' + path + ' reaches no upstream');
  }
  // The TLS name stays the public one (the Host header would otherwise set it).
  status(await fetchLocal(new URL('/login', origin), material.ca, { headers: { Host: 'evil.example.test' }, servername: publicHost }), 421,
    'a Host that is not the public authority is refused');
  status(await member.send('/auth/oidc/login', { method: 'POST', headers: { 'Content-Type': 'text/plain' } }), 415,
    'a sign-in with a media type no browser form sends is refused');
  // The machine routes: the gateway never forwards Cookie, it refuses it.
  for (const path of ['/agent/pair/start', '/agent/pair/token', '/agent/portals']) {
    const url = new URL(path, origin);
    const json = { 'Content-Type': 'application/json' };
    status(await fetchLocal(url, material.ca, { method: 'POST', headers: { ...json, Cookie: sessionCookie + '=anything' }, body: '{}' }), 403,
      path + ' with the session cookie is refused (403)');
    status(await fetchLocal(url, material.ca, { method: 'POST', headers: { ...json, Cookie: 'a=b; c=d' }, body: '{}' }), 403,
      path + ' with any Cookie is refused (403)');
    status(await fetchLocal(url, material.ca, { method: 'POST', headers: { ...json, Origin: origin }, body: '{}' }), 403,
      path + ' from a browser (Origin) reaches the Vault and is refused (403)');
    status(await fetchLocal(url, material.ca, { method: 'POST', headers: { 'Content-Type': 'text/plain' }, body: '{}' }), 415,
      path + ' accepts JSON only');
    status(await fetchLocal(url, material.ca, { method: 'POST', headers: json, body: '{}' }), 400,
      path + ' reaches the Vault, which refuses an incomplete request (400)');
  }
  // A token the Vault never issued gets no portal list, and no reason why.
  status(await fetchLocal(new URL('/agent/portals', origin), material.ca, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ device_id: base32(randomBytes(16)), token: 'sat.' + randomBytes(32).toString('base64url') }),
  }), 401, '/agent/portals refuses a token the Vault never issued (401)');
  // The discovery document: public, static, cacheable, six fields and no key.
  const discovery = await fetchLocal(new URL('/.well-known/sinete', origin), material.ca);
  status(discovery, 200, 'the gateway serves the discovery document');
  check(discovery.headers['content-type']?.startsWith('application/json'), 'the discovery document is JSON');
  same(discovery.headers['cache-control'], 'max-age=300', 'the discovery document is cacheable for five minutes');
  check(!discovery.headers['set-cookie'], 'the discovery document sets no cookie');
  const document = JSON.parse(discovery.body);
  same(Object.keys(document).sort(), ['edge_address', 'edge_ca', 'pairing_start', 'pairing_token', 'portal_ca', 'portal_url'],
    'the discovery document has exactly the six fields');
  same(document.edge_address, publicHost + ':' + relay.port, 'the discovery document names the Edge address of [vault.agent]');
  same([document.pairing_start, document.pairing_token, document.portal_url],
    ['/agent/pair/start', '/agent/pair/token', 'https://' + portalHost + '/'], 'the discovery document names the pairing routes and the portal');
  check(document.edge_ca.includes('BEGIN CERTIFICATE') && document.portal_ca.includes('BEGIN CERTIFICATE'), 'the discovery document carries the two public CAs');
  check(!discovery.body.includes('PRIVATE KEY'), 'the discovery document holds no private key');
  status(await fetchLocal(new URL('/.well-known/sinete', origin), material.ca, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' }), 404,
    'nothing but GET reaches the discovery route');
  out('PASS the gateway fences removed routes, the Host, media types and machine routes with a Cookie, and serves discovery');

  phase = 'sign-in through the gateway';
  // The first sign-in of an installation asks the provider for fresh MFA.
  const unadmitted = new Browser();
  const denied = await unadmitted.authenticate('admin-unadmitted', { stepUp: true });
  status(denied, 403, 'an identity the policy does not admit is refused at the callback');
  check(denied.body.includes('Acesso ao Sinete recusado'), 'the refusal page names the admission denial');
  check(!unadmitted.cookies.has(sessionCookie), 'a refused sign-in sets no session');
  const basicAdmin = new Browser();
  status(await basicAdmin.authenticate('admin-basic', { stepUp: true }), 403, 'the first administrator without verified MFA is refused');
  check(!basicAdmin.cookies.has(sessionCookie), 'a sign-in without the required MFA sets no session');
  const early = new Browser();
  status(await early.authenticate('member-basic', { stepUp: true }), 403, 'the first sign-in of an installation must be an administrator');
  check(!early.cookies.has(sessionCookie), 'a member cannot be the first sign-in');
  status(await admin.authenticate('admin-mfa', { stepUp: true }), 200, 'OIDC bootstrap with administrator MFA');
  check(admin.cookies.has(sessionCookie), 'the Vault set the Strict session cookie');
  status(await admin.send('/auth/oidc/login', { method: 'POST' }), 403, 'a signed-in browser cannot start another sign-in');
  const reviewers = [];
  for (const subject of ['reviewer1', 'reviewer2']) {
    const reviewer = new Browser();
    status(await reviewer.authenticate(subject), 200, 'OIDC admission for quorum reviewer');
    reviewers.push({ reviewer, identity: subject });
  }
  status(await member.authenticate('member-basic'), 200, 'OIDC admission for the operator needs no MFA');
  const user = await member.status();
  same(user.role, 'member', 'the operator is a member');
  same(user.privileged_until, null, 'the operator holds no privileged lease');
  const loggingOut = new Browser();
  status(await loggingOut.authenticate('member-logout'), 200, 'a member signs in to test sign-out');
  same((await loggingOut.status()).role, 'member', 'the session is read through the Console');
  const kept = loggingOut.cookies.get(sessionCookie);
  status(await loggingOut.send('/auth/logout', { method: 'POST' }), 204, 'the Vault ends the session on logout');
  check(!loggingOut.cookies.has(sessionCookie), 'logout clears the session cookie');
  loggingOut.cookies.set(sessionCookie, kept);
  status(await loggingOut.send('/auth/session-status', { accept: 'application/json' }), 401, 'a logged-out session is refused by the Console');
  const memberId = sql("SELECT user_id FROM custody.console_oidc_links WHERE subject = 'member'");
  const org = sql('SELECT primary_id FROM custody.primary_organizations');
  check(/^[0-9a-f-]{36}$/.test(org), 'the first sign-in created the primary organization');
  check(/^[0-9a-f-]{36}$/.test(memberId), 'the operator has a stable user id');
  for (const subject of ['admin', 'reviewer1', 'reviewer2']) {
    await cmd(firstVault, 'quorum-member', ...dbArgs, '--issuer', issuer.href, '--subject', subject, '--operator', operator);
  }
  out('PASS sign-in through the gateway to the Vault: bootstrap MFA, admission, roles, logout and distinct approvers');

  phase = 'Vault gRPC, Edge and fixture portal';
  const approvedFingerprints = new Set(['a1', 'a1-replacement'].map(name => hash(run(openssl, ['x509', '-in', certificate(name + '.pem'), '-outform', 'DER'], { encoding: null })).toString('hex')));
  portalServer = createServer({
    key: key('portal-server'), cert: pem('portal-server'), ca: material.ca, requestCert: true, rejectUnauthorized: true,
  }, (req, res) => {
    const peer = req.socket.getPeerCertificate();
    if (req.socket.authorized && peer.raw && approvedFingerprints.has(hash(peer.raw).toString('hex'))) {
      if (denyNext) {
        denyNext = false;
        spoofedDenials++;
        res.writeHead(403, { 'x-sinete-auth-result': 'assurance-required' }).end();
        return;
      }
      hits++;
      res.end('synthetic portal accepted the A1');
    } else {
      res.writeHead(403).end();
    }
  });
  const upstream = await listen(portalServer);
  // Restart the Vault with gRPC for this organization, and the Console with
  // rule publication. Sessions and the policy live in the database.
  await stop(children.get('vault'));
  await stop(children.get('console'));
  const secondVault = vaultConfig('vault.toml', { organization: org, vaultUrl });
  child(bin, ['--config', secondVault, 'vault'], 'vault');
  await poll(() => probe(vaultHealth));
  child(bin, ['--config', edgeConfig(edgeUrl, upstream), 'edge'], 'edge');
  await poll(() => probe(edgeHealth));
  child(bin, ['--config', consoleConfig('console.toml', consoleUrl, { approvals: true }), 'console'], 'console');
  await poll(async () => (await fetchLocal(direct, material.ca, { servername: 'console' })).code === 200, 60000);
  const approvers = [];
  for (const { reviewer, identity } of reviewers) {
    await confirm(reviewer, identity);
    approvers.push({ ...(await adminCredential(reviewer)), identity });
  }
  // A passkey registered through a session does not count toward the quorum
  // until the owner marks it. Each reviewer registered exactly one passkey, so
  // the explicit flag for "everything this account holds" is enough.
  for (const subject of ['reviewer1', 'reviewer2']) {
    await cmd(secondVault, 'quorum-member', ...dbArgs, '--issuer', issuer.href, '--subject', subject, '--all-passkeys', '--operator', operator);
  }
  await confirm(admin, 'admin-mfa');
  same((await admin.status()).role, 'admin', 'the administrator approval lease is active');
  out('PASS Vault gRPC, Edge behind the gateway on ALPN sinete-edge, and two software authenticators');

  phase = 'Custody upload and access under an active rule';
  const adminIdentity = 'admin-mfa';
  const a1 = await importA1(admin, adminIdentity, 'create', 'a1');
  check(approvedFingerprints.has(a1.fingerprint), 'the persisted A1 fingerprint matches the independently generated leaf');
  const [rule, draft] = await registerRule(admin, adminIdentity, a1, memberId, 'provider_session');
  // The first computer: paired by the person, useless until one administrator
  // releases it, and with only a draft it is offered no portal.
  const mainDir = agentFolder('main');
  const firstRun = await pairAgent(mainDir, member, 'draft-only');
  mainDevice = firstRun.device;
  const folder = sineteFolder(mainDir);
  same(readdirSync(folder).sort(), ['device-cert.pem', 'device-key.pem', 'site.json'], 'the agent keeps its settings, key and certificate and no other file');
  same(statSync(join(folder, 'device-key.pem')).mode & 0o777, 0o600, 'the device key file is closed to other users');
  same(statSync(folder).mode & 0o777, 0o700, 'the Sinete folder is closed to other users');
  check(readFileSync(join(folder, 'device-key.pem'), 'utf8').includes('PRIVATE KEY'), 'the key lives on the computer');
  same(sql('SELECT count(*) FROM custody.devices WHERE device_id = ' + quote(mainDevice) + ' AND released_at IS NULL'), '1',
    'the Vault knows the computer by the id it derived, and it waits for release');
  await agentSays(firstRun, notReleased, 'draft-only: the agent says the computer waits for an administrator');
  same(relay.held() + hits, 0, 'a computer nobody released reaches no Edge and no portal');
  const certificatePem = shellFile('main-device.pem', readFileSync(join(folder, 'device-cert.pem')));
  check(run(openssl, ['x509', '-in', certificatePem, '-noout', '-ext', 'subjectAltName,extendedKeyUsage']).includes('URI:urn:sinete:device:' + mainDevice),
    'the device certificate names the device the Vault derived');
  check(run(openssl, ['verify', '-CAfile', certificate('device-ca.pem'), certificatePem]).includes('OK'), 'the device certificate chains to the device CA');
  check(!run(openssl, ['x509', '-in', certificatePem, '-noout', '-text']).includes('CA:TRUE'), 'the device certificate is not a CA');
  // A member cannot release, and the refusal changes nothing.
  const memberForm = forms((await member.send('/devices')).body).find(fields => fields.action === 'review');
  status(await member.send('/devices', { method: 'POST', form: { action: 'release', session_id: memberForm.session_id, device_id: mainDevice } }), 403,
    'a member cannot release a computer');
  same(sql('SELECT count(*) FROM custody.devices WHERE device_id = ' + quote(mainDevice) + ' AND released_at IS NULL'), '1',
    'a refused release leaves the computer waiting');
  await releaseDevice(admin, adminIdentity, mainDevice, 'release');
  await agentSays(firstRun, noPortals, 'draft-only: once released the agent is told that no portal is available for the person');
  same(hits, 0, 'a draft does not connect to the portal');
  await stop(firstRun.instance);
  await submit(admin, adminIdentity, approvers, rule, 'publish', draft);
  await portalGet(mainDir, member, 'authorized', true);
  same(hits, 1, 'the published rule lets the portal see the A1');
  const firstVersion = { user: memberId, organization: org, certificate: a1.id, version: a1.version_id };
  assertLatestUse(1, firstVersion, 'authorized');
  denyNext = true;
  await portalGet(mainDir, member, 'upstream-denial', false);
  same(spoofedDenials, 1, 'a valid upstream 403 cannot urge the agent to prompt for MFA');
  assertLatestUse(2, firstVersion, 'upstream-denial');
  out('PASS import through the gateway, publication by Vault quorum, use by a paired SSO member without MFA');

  phase = 'revocation, optional MFA and version change';
  // The computer holds its portal list and waits at the Edge while the rule is
  // withdrawn: the Edge refuses on the next use, whatever the agent was told.
  relay.hold();
  const holding = await pairAgent(mainDir, member, 'withdrawn');
  await poll(() => {
    if (holding.instance.exitCode !== null) throw new Error('Agent exited before reaching the Edge');
    return relay.held() > 0;
  }, 60000);
  await submit(admin, adminIdentity, approvers, rule, 'withdraw', draft);
  relay.release();
  const withdrawnExit = await agentExit(holding, 'withdrawn');
  check(withdrawnExit !== 0, 'withdrawn: the real Sinete agent was denied on a fresh connection');
  check(/HTTP 403/.test(holding.stderr()) && !holding.stderr().includes('Confirm your identity with SSO'),
    'withdrawn: the Edge denied the request and asked for no confirmation');
  same(hits, 1, 'revocation takes effect on the next use');
  await portalWaits(mainDir, member, 'withdrawn-list');
  same(hits, 1, 'a withdrawn rule is no longer offered');
  await confirm(admin, adminIdentity);
  status(await admin.send(rule, { method: 'POST', accept: 'application/json', json: {
    operation: 'set_confirmation', draft_id: draft, current_confirmation: 'provider_session', confirmation: 'verified_mfa',
  } }), 204, 'the administrator selects recent MFA for this rule only');
  await submit(admin, adminIdentity, approvers, rule, 'publish', draft);
  await portalGet(mainDir, member, 'requires-mfa', false);
  same(hits, 1, 'an MFA-gated rule rejects the same SSO session before confirmation');
  await confirm(member, 'member-mfa');
  const confirmed = await member.status();
  same(confirmed.role, 'member', 'the member stays a member after confirming');
  same(confirmed.privileged_until, null, 'the confirmation grants use, not a privileged lease');
  await portalGet(mainDir, member, 'confirmed', true);
  same(hits, 2, 'a recent user confirmation authorizes the selected rule');
  assertLatestUse(3, firstVersion, 'confirmed');
  const replacement = await importA1(admin, adminIdentity, 'update', 'a1-replacement', { id: a1.id, version_id: a1.version_id });
  same(replacement.id, a1.id, 'the replacement keeps the certificate id');
  check(replacement.version_id !== a1.version_id, 'the replacement is a new version');
  await portalWaits(mainDir, member, 'replaced');
  same(hits, 2, 'replacing the certificate version does not transfer the old permission');
  same(certificateUses().length, 3, 'the stale A1 version records no use');
  out('PASS revoked rule, MFA only where specified, and stale A1 version denied');

  phase = 'rule republished for the new A1 version';
  const [replacementRule, replacementDraft] = await registerRule(admin, adminIdentity, replacement, memberId, 'provider_session');
  await submit(admin, adminIdentity, approvers, replacementRule, 'publish', replacementDraft);
  await portalGet(mainDir, member, 'republished', true);
  same(hits, 3, 'the rule published for the new version authorizes the replacement A1');
  assertLatestUse(4, { ...firstVersion, version: replacement.version_id }, 'republished');
  out('PASS rule republished for the new A1 version by Vault quorum, and use resumes on that version');

  phase = 'device revocation';
  // A second computer, released, with the person's rule behind it: it holds its
  // portal list and waits at the Edge while the person revokes it.
  const revokedDir = agentFolder('revoked');
  relay.hold();
  const revokedAgent = await pairAgent(revokedDir, member, 'revoked', certificate('revoked.body'));
  const revokedDevice = revokedAgent.device;
  await agentSays(revokedAgent, notReleased, 'revoked: the second computer waits for an administrator');
  same(relay.held(), 0, 'revoked: the second computer reaches no Edge before its release');
  await releaseDevice(admin, adminIdentity, revokedDevice, 'release of the second computer');
  await poll(() => {
    if (revokedAgent.instance.exitCode !== null) throw new Error('Agent exited before reaching the Edge');
    return relay.held() > 0;
  }, 60000);
  const devices = await member.send('/devices');
  status(devices, 200, 'the operator opens the devices page');
  const revoking = forms(devices.body).find(fields => fields.action === 'revoke' && fields.device_id === revokedDevice);
  check(revoking?.session_id, 'the paired computer is listed with a revoke form');
  const revocation = await member.send('/devices', { method: 'POST', form: revoking });
  status(revocation, 303, 'the operator revokes the computer');
  same(revocation.headers.location, '/devices?notice=revoked', 'the revocation redirects with a fixed notice');
  check((await member.send(revocation.headers.location)).body.includes('Acesso do dispositivo revogado.'), 'the page words the revocation');
  same(sql('SELECT count(*) FROM custody.agent_sessions WHERE device_id = ' + quote(revokedDevice) + ' AND revoked_at IS NULL'), '0',
    'no session of the computer remains active');
  relay.release();
  const revokedExit = await agentExit(revokedAgent, 'revoked');
  check(revokedExit !== 0, 'the agent is refused with the revoked session');
  const revokedFailure = revokedAgent.stderr();
  check(revokedFailure.includes('Sinete no longer accepts this device session. Pair this device again.'),
    'the agent reports the invalid session and asks to pair again');
  check(revokedFailure.includes('the Sinete device session is no longer valid'), 'the agent ends with the invalid-session error');
  check(!/HTTP 403/.test(revokedFailure) && !revokedFailure.includes('Confirm your identity with SSO'),
    'an invalid session is reported apart from a policy denial or an MFA prompt');
  same(hits, 3, 'the revoked session reaches no portal');
  same(certificateUses().length, 4, 'the revoked session records no certificate use');
  out('PASS released computer refused at the Edge once revoked, reported as an invalid session, with no new use');

  phase = 'disabled user';
  const disabled = new Browser();
  status(await disabled.authenticate('member-disabled'), 200, 'a second member signs in');
  const disabledId = sql("SELECT user_id FROM custody.console_oidc_links WHERE subject = 'disabled-member'");
  check(/^[0-9a-f-]{36}$/.test(disabledId), 'the second member has a user id');
  // The second member has no rule, so the computer is released but offered
  // nothing and keeps asking the Vault; disabling the person ends that.
  const disabledAgent = await pairAgent(agentFolder('disabled'), disabled, 'disabled');
  await agentSays(disabledAgent, notReleased, 'disabled: the computer of the second member waits for an administrator');
  await releaseDevice(admin, adminIdentity, disabledAgent.device, 'release of the disabled member computer');
  await agentSays(disabledAgent, noPortals, 'disabled: the second member is offered no portal');
  same(sql('SELECT count(*) FROM custody.agent_sessions WHERE device_id = ' + quote(disabledAgent.device) + ' AND revoked_at IS NULL'), '1',
    'the second member holds one active device session');
  status(await member.send('/admin/users/' + disabledId + '/disable', { method: 'POST' }), 403, 'a member cannot disable a user');
  await confirm(admin, adminIdentity);
  const disabling = await admin.send('/admin/users/' + disabledId + '/disable', { method: 'POST' });
  status(disabling, 303, 'the Vault disables the user for an elevated administrator');
  same(disabling.headers.location, '/admin/users', 'disabling returns to the users page');
  status(await disabled.send('/auth/session-status', { accept: 'application/json' }), 401, 'a disabled user session is refused by the Console');
  const disabledExit = await agentExit(disabledAgent, 'disabled');
  check(disabledExit !== 0, 'the agent of a disabled user is refused');
  const disabledFailure = disabledAgent.stderr();
  check(disabledFailure.includes('Sinete no longer accepts this device session. Pair this device again.'),
    'a disabled user device session is reported as invalid');
  check(!/HTTP 403/.test(disabledFailure), 'a disabled user is not a policy denial');
  same(hits, 3, 'the disabled user reaches no portal');
  same(certificateUses().length, 4, 'the disabled user records no certificate use');
  out('PASS a disabled user is refused by the Console and by the Vault portal list, with no new use');

  phase = 'ledger verification';
  await cmd(firstVault, 'ledger', 'verify', '--database-url-file', consoleUrl, '--disable-tls-for-local-dev');
  same(sql("SELECT count(*) FROM public.ledger_entries WHERE position(convert_to('sinete.certificate.used','UTF8') in payload) > 0"), '4',
    'the ledger contains one certificate-use event for each portal handshake');
  const decoded = certificateUses();
  same(decoded.length, 4, 'every certificate-use payload decodes');
  same(decoded.map(use => use.attributes.version_id), [a1.version_id, a1.version_id, a1.version_id, replacement.version_id],
    'uses name the A1 version in force at each handshake');
  for (const [index, use] of decoded.entries()) {
    for (const field of useFields) check(use.attributes[field], 'use ' + (index + 1) + ' records ' + field);
    same(use.actor, 'user:' + memberId, 'use ' + (index + 1) + ' names the user');
    same(use.attributes.host, portalHost, 'use ' + (index + 1) + ' names the portal host');
    same(use.attributes.device, mainDevice, 'use ' + (index + 1) + ' names the device');
    same(use.attributes.certificate_id, a1.id, 'use ' + (index + 1) + ' names the certificate');
  }
  out('PASS four signed portal sessions naming user, certificate, A1 version, portal, device and rule revision, and verified audit chain');

  phase = 'history page';
  await confirm(admin, adminIdentity);
  const history = await admin.send('/history');
  status(history, 200, 'the administrator opens the history through the gateway');
  check(history.body.includes('Certificado utilizado'), 'the history lists the certificate use');
  check(history.body.includes(portalHost), 'the history names the synthetic portal host');
  check(history.body.includes('title="' + replacement.version_id + '"'), 'the history names the A1 version of the latest use');
  check(history.body.includes('<code>' + mainDevice + '</code>'), 'the history names the computer');
  out('PASS administrator history names the portal host, A1 version and computer of the latest use');
  out('smoke: ' + assertions + ' assertions passed');
} catch (error) {
  const message = error instanceof assert.AssertionError ? error.message.split('\n')[0]
    : [error.code, error.message.split('\n')[0]].filter(Boolean).join(' ');
  console.error('Smoke failed at ' + phase + ': ' + redact(message) + ' (last request: ' + lastRequest + ')');
  console.error(redact(scriptLog.join(', ')));
  for (const [name, text] of diagnosticStreams) {
    const lines = text().split('\n').filter(line => /warn|error|fail|denied|refus|unavailable|invalid/i.test(line)).slice(-12);
    console.error('--- ' + name + ' (redacted, last warnings and errors)');
    for (const line of lines) console.error(redact(line).slice(0, 300));
  }
  if (gatewayStarted) console.error('--- gateway container\n' + redact(gatewayLog()));
  process.exitCode = 1;
} finally {
  await Promise.allSettled(Array.from(children.values(), stop));
  if (gatewayStarted) {
    try { run('docker', ['rm', '--force', gatewayName], { timeout: 60000 }); } catch { /* nothing left to remove */ }
  }
  if (relay) relay.close();
  if (portalServer) await new Promise(done => portalServer.close(done));
  await new Promise(done => idp.close(done));
  if (created) sql('DROP DATABASE ' + database + ' WITH (FORCE)', managerUrl);
  for (const name of roles) sql('DROP ROLE ' + name, managerUrl);
  rmSync(scratch, { recursive: true, force: true });
}
