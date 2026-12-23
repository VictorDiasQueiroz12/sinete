// End-to-end smoke test of the single-origin gateway layout, run by CI (job
// `test` in .github/workflows/ci.yml).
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
//     the Sinete (`pair --sinete <address> --data-dir <folder>`, plus the
//     lab-only `--extra-ca`).
//
// The agent learns everything else the way a person's agent does: it reads
// `/.well-known/sinete` (the Edge address and the two CAs), makes its own
// device key, pairs with the public key, and receives a device certificate
// that the Vault signs with the device CA. Its Edge address is a loopback relay
// in front of the gateway; the agent opens no portal, so the script checks that
// nothing ever connects to it.
//
// The "browser" is this script. It sends what a browser sends to the gateway
// (Origin, Sec-Fetch-Site, the Strict session cookie, the Lax sign-in cookie
// alone on the cross-site callback) and pairs a device the way a person does:
// it types the code the agent shows and confirms on a POST, because there is no
// one-click approval link. A paired computer is useless until an administrator
// releases it (`POST /devices`, `action=release`), so the script does that as
// the administrator. A separate protocol client pairs through the same flow
// and keeps its bearer session in memory for the native list and sign calls.
//
// What it needs on the machine (CI provides all of it):
//   - the two binaries built from the same checkout:
//       node portal-smoke.mjs <sinete> <sinete-agent>
//   - a disposable PostgreSQL 18 on loopback, with DATABASE_URL pointing to
//     the `sinete` database as its bootstrap role, and `psql` on the PATH;
//   - Node.js 20 or later, OpenSSL 3 (`req -addext`) and Docker, for the
//     gateway image pinned in deploy/custody-gateway/gateway.compose.yaml;
//   - `console.localhost` and `idp.localhost` resolving to 127.0.0.1. CI adds
//     them to /etc/hosts. By hand, add the line
//     `127.0.0.1 console.localhost idp.localhost`: the agent and the Vault
//     resolve names with the system resolver;
//   - TCP 8443, 8444 and 8445 on loopback free: the gateway template fixes them.
//
// Nothing secret is kept in the repository: the CA, every key, the A1 password,
// the wrapping key and the passkeys are generated for each run, and the failure
// output redacts anything that looks like a token or a cookie.
// The optional --replicas lane only uses the native HTTP protocol and keeps
// verified PostgreSQL TLS. See docs/native-replica-qualification.md.
// The optional --kubernetes <locally loaded image> lane uses the Custody Helm
// chart in a disposable kind cluster with Calico to exercise native faults
// and Console rollouts. See docs/custody-kubernetes-qualification.md.
import { execFile, execFileSync, spawn } from 'node:child_process';
import { promisify } from 'node:util';
import assert from 'node:assert/strict';
import { constants, createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, randomUUID, sign, verify, X509Certificate } from 'node:crypto';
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
import { startService, qualifyNativeReplicas } from './native-replicas.mjs';
import { clientId, oidcFixture } from './oidc-fixture.mjs';
import { createKubeLab } from './kube-fixture.mjs';
import { qualifyKube } from './native-kubernetes.mjs';

const args = process.argv.slice(2);
const replicaMode = args[0] === '--replicas';
const kubeMode = args[0] === '--kubernetes';
if (replicaMode || kubeMode) args.shift();
const [binArg, secondArg] = args;
const pgCa = process.env.SINETE_SMOKE_DATABASE_CA;
const localNginx = process.env.SINETE_SMOKE_NGINX;
if (kubeMode ? (!binArg || secondArg || !/^kind-sinete-[a-z0-9-]+$/.test(process.env.SINETE_KUBE_CONTEXT ?? ''))
  : (!binArg || args.length > 2 || (!replicaMode && !secondArg) || !process.env.DATABASE_URL || (replicaMode && !pgCa))) {
  throw new Error('Usage: DATABASE_URL=<disposable Postgres> node portal-smoke.mjs <sinete> <sinete-agent>\n'
    + '   or: DATABASE_URL=... SINETE_SMOKE_DATABASE_CA=... node portal-smoke.mjs --replicas <sinete> [previous sinete]\n'
    + '   or: SINETE_KUBE_CONTEXT=kind-sinete-... node portal-smoke.mjs --kubernetes <locally loaded image>');
}
const inputUrl = kubeMode ? 'postgresql://sinete@127.0.0.1/sinete' : process.env.DATABASE_URL;
const managerUrl = URL.canParse(inputUrl) ? new URL(inputUrl) : null;
if (!managerUrl || !['postgres:', 'postgresql:'].includes(managerUrl.protocol) ||
    !['localhost', '127.0.0.1'].includes(managerUrl.hostname) ||
    managerUrl.pathname !== '/sinete' || managerUrl.username !== 'sinete' || managerUrl.search || managerUrl.hash) {
  throw new Error('DATABASE_URL must name the disposable sinete database and role on loopback');
}
managerUrl.hostname = '127.0.0.1';
const bin = resolve(binArg);
const previous = replicaMode && secondArg ? resolve(secondArg) : null;
const agent = replicaMode || kubeMode ? null : resolve(secondArg);
const repository = resolve(fileURLToPath(new URL('../../..', import.meta.url)));
const gatewayFiles = join(repository, 'deploy', 'custody-gateway');
const scratch = mkdtempSync(join(tmpdir(), 'sinete-smoke-'));
const psql = 'psql';
const openssl = 'openssl';
const suffix = process.pid + '_' + randomBytes(3).toString('hex');
const database = 'a3_smoke_' + suffix;
const databaseUrl = new URL(managerUrl);
databaseUrl.pathname = '/' + database;
const pgEnv = {
  PATH: process.env.PATH, LD_LIBRARY_PATH: process.env.LD_LIBRARY_PATH,
  PGCONNECT_TIMEOUT: '3', PGSSLMODE: pgCa ? 'verify-full' : 'disable',
  ...(pgCa ? { PGSSLROOTCERT: resolve(pgCa) } : {}),
  PGPASSFILE: join(scratch, 'missing-pgpass'), PGAPPNAME: 'sinete-smoke',
};

// The one public origin. The gateway template fixes its listeners (8443 on the
// public side, 8444 and 8445 behind it), so the port is fixed too.
const publicHost = 'console.localhost';
const gatewayPort = 8443;
const gatewayInnerPorts = [8444, 8445];
const origin = 'https://' + publicHost + (kubeMode ? '' : ':' + gatewayPort);
const kubeNamespace = 'sinete-smoke-' + randomBytes(5).toString('hex');
const serviceHost = name => `${name}.${kubeNamespace}.svc.cluster.local`;
const idpHost = kubeMode ? serviceHost('idp') : 'idp.localhost';
let cluster;
let kubeGatewayPort;
let idpForward;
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
    .replace(/(postgres(?:ql)?:\/\/)[^@\s]+@/g, '$1[redacted]@')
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
function psqlOptions(target = databaseUrl) {
  const url = new URL(target);
  const password = decodeURIComponent(url.password);
  url.password = '';
  return { args: ['-X', '-w', '-qAt', '-v', 'ON_ERROR_STOP=1', '-d', url.href, '-f', '-'], env: { ...pgEnv, PGPASSWORD: password } };
}
function sql(statement, target = databaseUrl) {
  if (cluster) return cluster.sql(statement);
  const { args, env } = psqlOptions(target);
  return run(psql, args, {
    env, stdio: ['pipe', 'pipe', 'pipe'], input: statement + ';\n',
  }).trim();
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
    const exited = once(child, 'exit');
    child.kill('SIGTERM');
    await Promise.race([exited, sleep(2500, undefined, { ref: false })]);
    if (child.exitCode === null && child.signalCode === null) {
      child.kill('SIGKILL');
      await exited;
    }
  }
}
// One HTTPS request with every name pinned to loopback: the way a browser at
// the public origin reaches the gateway, and the way the script reaches the
// fixtures. `body` is a string or a Buffer; an empty POST says so.
function fetchLocal(url, ca, { method = 'GET', headers = {}, body, servername, port, timeout = 20000 } = {}) {
  return new Promise((resolveRequest, reject) => {
    const sent = { ...headers };
    const address = new URL(url);
    const forward = port ?? (kubeMode ? (address.origin === origin ? kubeGatewayPort : idpForward) : undefined);
    if (forward) sent.Host ??= address.host;
    if (body !== undefined) sent['Content-Length'] = Buffer.byteLength(body);
    else if (method === 'POST') sent['Content-Length'] = '0';
    const options = { method, headers: sent, ca, lookup: pinLocal, agent: false, timeout, ...(forward ? { port: forward } : {}) };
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
    req.on('timeout', () => req.destroy(Object.assign(new Error('HTTP deadline exceeded'), { code: 'ETIMEDOUT' })));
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
  async send(path, { method = 'GET', sameSite = true, headers = {}, json, form, accept = 'text/html', timeout } = {}) {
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
    const response = await fetchLocal(request, material.ca, { method, headers: sent, body, timeout });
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
  async beginAuthentication(identity, { reauth = false, stepUp = false } = {}) {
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
    return () => this.send(callback.pathname + callback.search, { sameSite: false, headers: { 'Sec-Fetch-Site': 'cross-site' } });
  }
  async authenticate(identity, options) {
    return (await this.beginAuthentication(identity, options))();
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
issue('console-server', 'DNS:console,IP:127.0.0.1' + (kubeMode ? ',DNS:' + serviceHost('lab-custody-console') : ''), 'serverAuth');
issue('vault-custody', 'DNS:vault,IP:127.0.0.1' + (kubeMode ? ',DNS:' + serviceHost('lab-custody-vault') : ''), 'serverAuth');
// The client identities the Vault tells apart by their DNS SAN.
issue('gateway-client', 'DNS:sinete-custody-gateway', 'clientAuth');
issue('console-client', 'DNS:sinete-custody-console', 'clientAuth');
// The public name: what browsers and the agent's Edge connection verify.
issue('public', 'DNS:' + publicHost, 'serverAuth');
// The internal PKI of the gRPC channel: one Sinete identity URI each.
issue('vault-rpc', 'DNS:vault.sinete.internal,URI:spiffe://sinete/vault' + (kubeMode ? ',DNS:' + serviceHost('lab-custody-vault') : ''), 'serverAuth,clientAuth');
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
if (kubeMode) issue('postgres', 'DNS:' + serviceHost('postgres'), 'serverAuth');
if (kubeMode) run(openssl, ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-sha256', '-days', '1',
  '-subj', '/CN=Sinete synthetic portal CA', '-addext', 'basicConstraints=critical,CA:TRUE',
  '-addext', 'keyUsage=critical,keyCertSign', '-keyout', certificate('portal-ca.key'), '-out', certificate('portal-ca.pem')]);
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

const idp = kubeMode ? null : oidcFixture({ cert: pem('idp'), key: key('idp') }, () => issuer, origin);
const idpPort = kubeMode ? 8443 : await listen(idp);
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
// forwards to the gateway and counts connections (see `startRelay`).
let relay;
let created = false;
let gatewayStarted = false;
const services = [];
let phase = 'initialization';
let portalServer;
let hits = 0;
const scriptLog = [];
const dbTlsArgs = pgCa ? ['--database-ca-file', resolve(pgCa)] : ['--disable-tls-for-local-dev'];
const dbArgs = ['--database-url-file', shellFile('owner.url', databaseUrl + '\n'), ...dbTlsArgs];
const environment = { PATH: process.env.PATH, LD_LIBRARY_PATH: process.env.LD_LIBRARY_PATH, RUST_LOG: 'warn' };

function loginRole(type, port) {
  const name = database + '_' + type;
  const url = new URL(databaseUrl);
  url.username = name;
  url.password = randomBytes(24).toString('base64url');
  sql('CREATE ROLE ' + name + ' LOGIN PASSWORD ' + quote(url.password) + ' IN ROLE sinete_' + type, managerUrl);
  roles.add(name);
  sql('GRANT CONNECT ON DATABASE ' + database + ' TO ' + name);
  if (port) url.port = port;
  return shellFile(type + '.url', url.href + '\n');
}
async function invoke(binary, config, ...args) {
  try {
    const output = await promisify(execFile)(binary, ['--config', config, ...args], { env: environment, timeout: 60000 });
    return output.stdout;
  } catch (error) {
    throw new Error(`Sinete ${args[0]} failed: ${error.stderr?.trim() || error.code}`);
  }
}
function cmd(config, ...args) {
  return invoke(bin, config, ...args);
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
function probeStatus(target, path) {
  return new Promise((resolveProbe, reject) => {
    const req = httpRequest({ host: '127.0.0.1', port: target, path, timeout: 4500 }, res => {
      res.resume();
      res.once('end', () => resolveProbe(res.statusCode));
    });
    req.on('error', reject);
    req.on('timeout', () => req.destroy(new Error('health deadline exceeded')));
    req.end();
  });
}
async function probe(target) {
  return (await probeStatus(target, '/livez')) === 200;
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
${pgCa ? '' : 'database_tls_disabled = true'}
${login ? 'private_idp_addresses = true' : ''}
`;
}
// The Vault: the custody listener behind the gateway (login, passkeys,
// pairing, A1 upload) and, from the second phase, gRPC for the Edge and the
// Console's rule publication.
function vaultConfig(file, { combined = false, vaultUrl, custody = custodyPort, health = vaultHealth }) {
  const grpc = combined ? `
[vault]
listen = "127.0.0.1:${vaultListen}"
grpc_listen = "127.0.0.1:${grpcPort}"
custody_rpc_only = true
[vault.database]
url_file = "${vaultUrl}"
${pgCa ? `ca_cert = ${JSON.stringify(resolve(pgCa))}` : ''}
[vault.tls]
ca_cert = "${certificate('ca.pem')}"
cert = "${certificate('vault-rpc.pem')}"
key = "${certificate('vault-rpc.key')}"
[vault.approvals]
required = 2
` : '';
  return shellFile(file, topLevel({ login: true }) + grpc + `
[vault.custody]
listen = "127.0.0.1:${custody}"
health_listen = "127.0.0.1:${health}"
database_url_file = "${vaultUrl}"
${pgCa ? `database_ca_cert = ${JSON.stringify(resolve(pgCa))}` : ''}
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
function consoleConfig(file, consoleUrl, { approvals, custody = custodyPort }) {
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
delete_url = "https://127.0.0.1:${custody}/a1/delete"
session_url = "https://127.0.0.1:${custody}/internal/login/session"
ca_path = "${certificate('ca.pem')}"
cert_path = "${certificate('console-client.pem')}"
key_path = "${certificate('console-client.key')}"
[database]
console_url_file = "${consoleUrl}"
${pgCa ? `ca_file = ${JSON.stringify(resolve(pgCa))}` : ''}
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
function startGateway(custody = custodyPort) {
  const variables = {
    PUBLIC_HOST: publicHost, PUBLIC_AUTHORITY: publicHost + ':' + gatewayPort,
    CONSOLE_UPSTREAM: '127.0.0.1:' + consolePort, CONSOLE_TLS_NAME: 'console',
    VAULT_UPSTREAM: '127.0.0.1:' + custody, VAULT_TLS_NAME: 'vault',
    EDGE_UPSTREAM: '127.0.0.1:' + (replicaMode ? 1 : proxyPort),
    NGINX_ENTRYPOINT_LOCAL_RESOLVERS: '1',
    NGINX_ENVSUBST_FILTER: '^(PUBLIC_HOST|PUBLIC_AUTHORITY|CONSOLE_UPSTREAM|CONSOLE_TLS_NAME|VAULT_UPSTREAM|VAULT_TLS_NAME|EDGE_UPSTREAM|NGINX_LOCAL_RESOLVERS)$',
  };
  if (localNginx) {
    // Only filesystem locations and the resolver differ from the container.
    const conf = name => readFileSync(join(gatewayFiles, name), 'utf8');
    const render = text => text.replace(/\$\{([A-Z_]+)\}/g, (_, key) => {
      if (key === 'NGINX_LOCAL_RESOLVERS') return '127.0.0.1';
      assert.ok(key in variables, 'unbound gateway template variable: ' + key);
      return variables[key];
    }).replaceAll('/etc/nginx/tls/', gatewayDirectory + '/');
    const http = shellFile('default.conf', render(conf('default.conf.template')));
    const stream = shellFile('agent-routing.conf', render(conf('agent-routing.conf.template')));
    const module = process.env.SINETE_SMOKE_NGINX_STREAM_MODULE;
    const config = shellFile('nginx.conf',
      (module ? `load_module "${resolve(module)}";\n` : '') + conf('nginx.conf')
        .replaceAll('/tmp/', scratch + '/')
        .replaceAll('/etc/nginx/conf.d/default.conf', http)
        .replaceAll('/etc/nginx/conf.d/agent-routing.conf', stream));
    const flags = ['-p', scratch, '-c', config, '-e', join(scratch, 'nginx-error.log'), '-g', 'daemon off;'];
    run(localNginx, [...flags, '-t'], { env: environment });
    child(localNginx, flags, 'gateway');
    return;
  }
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
function startAgent(dir, label) {
  const args = ['pair', '--sinete', typedAddress, '--data-dir', dir, '--extra-ca', certificate('ca.pem'), '--manual-pairing'];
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
// document names. It forwards bytes untouched and counts connections: the agent
// opens no portal, so nothing is expected to connect.
async function startRelay(target) {
  let connections = 0;
  const sockets = new Set();
  const server = tcpServer(socket => {
    connections++;
    sockets.add(socket);
    socket.on('error', () => socket.destroy());
    const upstream = tcpConnect(target, '127.0.0.1', () => {
      socket.pipe(upstream);
      upstream.pipe(socket);
    });
    sockets.add(upstream);
    upstream.on('error', () => socket.destroy());
    upstream.on('close', () => socket.destroy());
    socket.on('close', () => upstream.destroy());
  });
  const relayPort = await listen(server);
  return {
    port: relayPort,
    connections: () => connections,
    close() {
      for (const socket of sockets) socket.destroy();
      server.close();
    },
  };
}
async function pairAgent(dir, member, label) {
  const process = startAgent(dir, label);
  const shown = await poll(() => {
    if (process.instance.exitCode !== null) throw new Error('Agent exited before requesting pairing');
    return process.stderr().match(/Compare this code in Sinete: ([A-Z0-9-]{11})\s+(\S+)/);
  });
  const [, code, uri] = shown;
  same(uri, origin + '/devices', label + ': the agent shows the pairing page with no code or pairing in the address');
  const device = deviceIdOf(dir);
  await approvePairing(member, code, device, label);
  process.device = device;
  return process;
}
async function approvePairing(member, code, device, label) {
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
}
// The pair command ends once the Sinete issued the device session: it exits
// with success after printing the session, and the Vault holds one active
// session for the computer.
async function sessionOpened(process, label) {
  const exit = await agentExit(process, label);
  same(exit, 0, label + ': the pair command ended with success');
  check(process.stderr().includes('Session opened for computer'), label + ': the agent reports the session it was given');
  same(sql('SELECT count(*) FROM custody.agent_sessions WHERE device_id = ' + quote(process.device) + ' AND revoked_at IS NULL'), '1',
    label + ': the Vault holds one active session for the computer');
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
async function revokeDevice(member, device) {
  const devices = await member.send('/devices');
  status(devices, 200, 'the operator opens the devices page');
  const revoking = forms(devices.body).find(fields => fields.action === 'revoke' && fields.device_id === device);
  check(revoking?.session_id, 'the paired computer is listed with a revoke form');
  const revocation = await member.send('/devices', { method: 'POST', form: revoking });
  status(revocation, 303, 'the operator revokes the computer');
  same(revocation.headers.location, '/devices?notice=revoked_own', 'the revocation redirects with a fixed notice');
  check((await member.send(revocation.headers.location)).body.includes('Seu acesso a este computador foi encerrado.'), 'the page words the revocation');
  same(sql('SELECT count(*) FROM custody.agent_sessions WHERE device_id = ' + quote(device) + ' AND revoked_at IS NULL'), '0',
    'no session of the computer remains active');
}
async function agentExit(process, label, maxMs = 120000) {
  const timeout = sleep(maxMs, undefined, { ref: false }).then(() => { throw new Error('Agent did not end: ' + label); });
  const exit = process.instance.exitCode ?? (await Promise.race([once(process.instance, 'exit'), timeout]))[0];
  const match = process.stderr().match(/agent service stopped error=([^\r\n]+)/);
  if (match) scriptLog.push(label + ' failed: ' + match[1]);
  return exit;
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
// An administrator publishes or withdraws a rule at once, with no second
// approver (decision G11); the ledger says so.
async function submit(admin, adminIdentity, rulePath, operation, draft) {
  await confirm(admin, adminIdentity);
  const before = sql("SELECT count(*) FROM public.ledger_entries WHERE position(convert_to('administrator_without_second_approver','UTF8') in payload) > 0");
  status(await admin.send(rulePath, { method: 'POST', accept: 'application/json', json: { operation, draft_id: draft } }),
    204, 'the Console applies the ' + operation + ' operation at once, without a second approver');
  same(sql("SELECT count(*) FROM public.ledger_entries WHERE position(convert_to('administrator_without_second_approver','UTF8') in payload) > 0"),
    String(Number(before) + 1), 'the ledger records that an administrator acted without a second approver');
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
    operation: 'add', user_id: memberId, certificate_id: certificateInfo.id, application_id: appId, confirmation,
  } });
  status(response, 204, 'an elevated admin saved the scoped certificate proposal');
  const draft = sql('SELECT id FROM custody.console_a1_usage_drafts WHERE certificate_id = ' + quote(certificateInfo.id));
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
// The ledger entries whose payload names `text`, decoded with their receipt sequence.
function ledgerEvents(text) {
  const rows = sql("SELECT seq, encode(payload,'hex') FROM public.ledger_entries WHERE position(convert_to(" + quote(text) + ",'UTF8') in payload) > 0 ORDER BY seq");
  return rows ? rows.split('\n').map(row => {
    const [seq, payload] = row.split('|');
    return { seq: Number(seq), ...decodeEvent(payload) };
  }) : [];
}
const nativeListPath = '/agent/native/certificates';
const nativeSignPath = '/agent/native/sign';
const nativeUseKind = 'sinete.certificate.used_native';
const unixNow = () => Math.floor(Date.now() / 1000);

function machinePost(path, body, transport = {}) {
  return fetchLocal(new URL(path, origin), material.ca, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body), ...transport,
  });
}

async function pairNativeClient(member, beforeRedeem = () => {}) {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const publicDer = publicKey.export({ type: 'spki', format: 'der' });
  const device = base32(hash(publicDer).subarray(0, 16));
  const verifier = randomBytes(32).toString('base64url');
  const started = await machinePost('/agent/pair/start', {
    public_key: publicDer.toString('base64'), device_name: 'Native smoke', os: 'linux',
    challenge: hash(verifier).toString('base64url'),
  });
  status(started, 200, 'the native client starts pairing through the gateway');
  const { pair_id, user_code, verification_uri } = JSON.parse(started.body);
  same(verification_uri, origin + '/devices', 'the native client receives the same pairing page');
  await approvePairing(member, user_code, device, 'native client');
  await beforeRedeem();
  const issued = await machinePost('/agent/pair/token', { pair_id, verifier });
  status(issued, 200, 'the native client redeems the approved pairing through the gateway');
  const { token } = JSON.parse(issued.body);
  check(typeof token === 'string' && token.startsWith('sat.'), 'the native client receives an agent session');
  return { device, privateKey, token };
}

// The documented machine protocol encodes each proof field with a u32 length.
function nativeProof(client, path, fields = [], signingKey = client.privateKey) {
  const timestamp = unixNow();
  const nonce = randomBytes(24);
  const parts = ['sinete.native.proof', path, client.device, hash(client.token), String(timestamp), nonce, ...fields];
  const message = Buffer.concat(parts.flatMap(part => {
    const bytes = Buffer.from(part);
    const length = Buffer.alloc(4);
    length.writeUInt32BE(bytes.length);
    return [length, bytes];
  }));
  const proof = sign('sha256', message, { key: signingKey, dsaEncoding: 'ieee-p1363' });
  return { device_id: client.device, token: client.token, timestamp, nonce: nonce.toString('base64url'), proof: proof.toString('base64url') };
}

async function nativeCertificates(client, released, count, label) {
  const response = await machinePost(nativeListPath, nativeProof(client, nativeListPath));
  status(response, 200, label + ': the native list answers through the gateway');
  const listing = JSON.parse(response.body);
  same(listing.released, released, label + ': the list reports the device release state');
  same(listing.certificates.length, count, label + ': the list has the expected certificates');
  return listing.certificates[0];
}

function nativeSignBody(client, certificateId, algorithm, digest, program, signingKey) {
  const fields = [certificateId, algorithm, digest, program.path, program.sha256, program.publisher];
  return {
    ...nativeProof(client, nativeSignPath, fields, signingKey),
    certificate_id: certificateId, algorithm, digest: digest.toString('base64url'), program,
  };
}

async function nativeThroughGateway({ admin, adminIdentity, member, memberId, org, a1, usagePath }) {
  const client = await pairNativeClient(member);
  await nativeCertificates(client, false, 0, 'before release');
  await releaseDevice(admin, adminIdentity, client.device, 'native client release');
  await nativeCertificates(client, true, 0, 'native use is off by default');
  const change = async (operation, fields) => {
    status(await admin.send(usagePath, { method: 'POST', accept: 'application/json', json: { operation, ...fields } }),
      204, 'the administrator applies ' + operation + ' through the gateway');
  };
  const setting = (enabled, base_revision) => change('set_native_use', { enabled, base_revision });
  const subject = { certificate_id: a1.id, user_id: memberId };
  const grant = () => change('grant_native', { ...subject, confirmation: 'provider_session' });
  await setting('on', '0');
  await nativeCertificates(client, true, 0, 'the published portal rule confers no native grant');
  await grant();
  const selected = await nativeCertificates(client, true, 1, 'the personal native grant');
  same(selected.label, 'A1 Synthetic', 'the native list uses the imported label');
  same(selected.ready, true, 'the provider session satisfies the native grant');
  const leaf = new X509Certificate(Buffer.from(selected.chain[0], 'base64'));
  check(leaf.raw.equals(new X509Certificate(pem('a1')).raw), 'the native list returns the imported leaf');

  const message = randomBytes(48);
  const program = { path: 'C:/Program Files/Example/browser.exe', sha256: hash(randomBytes(32)).toString('hex'), publisher: 'Example Corp' };
  const algorithm = 'rsa-pss-sha256';
  const request = (id = selected.id, signingKey) => nativeSignBody(client, id, algorithm, hash(message), program, signingKey);
  await setting('off', '1');
  await nativeCertificates(client, true, 0, 'native use switched off with a grant');
  const off = await machinePost(nativeSignPath, request());
  status(off, 403, 'native signing is refused when the organization switches it off');
  same(JSON.parse(off.body), { denied: 'native_off' }, 'the organization switch is the reason for denial');
  await setting('on', '2');

  const wrongKey = generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).privateKey;
  status(await machinePost(nativeSignPath, request(selected.id, wrongKey)), 401, 'native signing refuses a proof by another key');

  const session = sql('SELECT session_id FROM custody.agent_sessions WHERE revoked_at IS NULL AND device_id = ' + quote(client.device));
  const revision = sql('SELECT revision FROM custody.native_use_grants WHERE certificate_id = ' + quote(a1.id) + ' AND user_id = ' + quote(memberId));
  let signs = 0;
  for (const [name, padding] of [['pkcs1', constants.RSA_PKCS1_PADDING], ['pss', constants.RSA_PKCS1_PSS_PADDING]]) {
    for (const digestName of ['sha256', 'sha384', 'sha512']) {
      const scheme = 'rsa-' + name + '-' + digestName;
      const digest = createHash(digestName).update(message).digest();
      const body = nativeSignBody(client, selected.id, scheme, digest, program);
      const before = unixNow();
      const response = await machinePost(nativeSignPath, body);
      status(response, 200, scheme + ': native signing succeeds through the gateway');
      const signed = JSON.parse(response.body);
      const options = { key: leaf.publicKey, padding };
      if (name === 'pss') options.saltLength = constants.RSA_PSS_SALTLEN_DIGEST;
      check(verify(digestName, message, options, Buffer.from(signed.signature, 'base64url')), scheme + ': the certificate public key verifies the signature');

      const entries = ledgerEvents(nativeUseKind).filter(event => event.kind === nativeUseKind);
      same(entries.length, ++signs, scheme + ': the successful response added exactly one native use event');
      const { seq, actor, attributes: { used_at, ...fields } } = entries.at(-1);
      same(seq, signed.ledger_seq, scheme + ': the receipt names the committed ledger event');
      same(actor, 'user:' + memberId, scheme + ': the event names the member');
      check(Number.isInteger(Number(used_at)) && before <= Number(used_at) && Number(used_at) <= unixNow(),
        scheme + ': the event records the signing time');
      same(fields, {
        action: 'native_sign', organization_id: org, session_id: session, device: client.device,
        certificate_id: a1.id, version_id: a1.version_id, scheme, digest_sha256: hash(digest).toString('hex'),
        usage_revision: revision, usage_audience: 'person', program_claim_path: program.path,
        program_claim_sha256: program.sha256, program_claim_publisher: program.publisher,
      }, scheme + ': the event records the expected facts');
      if (signs === 1) {
        status(await machinePost(nativeSignPath, body), 401, 'native signing refuses the same proof twice');
      }
    }
  }

  // Fill this fixture's UTC day allowance without a flood of HTTP requests.
  const secondsToMidnight = Number(sql("SELECT 86400 - floor(extract(epoch FROM clock_timestamp()))::bigint % 86400"));
  if (secondsToMidnight <= 5) await sleep(secondsToMidnight * 1000);
  sql(`INSERT INTO custody.native_certificate_counters (organization_id, user_id, certificate_id, span, window_start, used)
       VALUES (${quote(org)}, ${quote(memberId)}, ${quote(a1.id)}, 'day',
               to_timestamp(floor(extract(epoch FROM clock_timestamp()) / 86400) * 86400), 2000)
       ON CONFLICT (organization_id, user_id, certificate_id, span, window_start) DO UPDATE SET used = EXCLUDED.used`);
  const exhausted = await machinePost(nativeSignPath, request());
  status(exhausted, 429, 'native signing refuses a request after the certificate budget is spent');
  check(Number(exhausted.headers['retry-after']) > 0, 'the budget denial tells the client when to retry');

  await confirm(admin, adminIdentity);
  await change('withdraw_native', subject);
  await nativeCertificates(client, true, 0, 'the native grant was withdrawn');
  const missing = await machinePost(nativeSignPath, request());
  status(missing, 403, 'native signing is refused without a grant');
  same(JSON.parse(missing.body), { denied: 'native_grant' }, 'the missing grant is the reason for denial');
  await grant();
  const restored = await nativeCertificates(client, true, 1, 'the native grant was restored');
  await revokeDevice(member, client.device);
  status(await machinePost(nativeListPath, nativeProof(client, nativeListPath)), 401, 'the revoked device cannot list certificates');
  status(await machinePost(nativeSignPath, request(restored.id)), 401, 'the revoked device cannot request a signature');

  const denials = ledgerEvents('native_sign').filter(event => event.attributes.action === 'native_sign' && event.attributes.reason);
  same(denials.map(event => event.attributes.reason), ['native_off', 'budget', 'native_grant'], 'each policy denial has a ledger reason');
  same(ledgerEvents(nativeUseKind).filter(event => event.kind === nativeUseKind).length, 6, 'the denied requests added no native use events');
  out('PASS native certificates and six RSA schemes through the gateway, native policy denials, device proofs and ledger receipts');
}

function stopIfInterrupted() {
  for (const process of children.values()) {
    if (process.exitCode === null) process.kill('SIGTERM');
  }
}
process.on('SIGINT', stopIfInterrupted);
process.on('SIGTERM', stopIfInterrupted);

async function replicaJourney() {
  phase = 'provision native replica topology';
  const start = async () => {
    const service = await startService();
    services.push(service);
    return service;
  };
  const vaultService = await start();
  const dbServices = await Promise.all([start(), start(), start()]);
  const pgPort = Number(managerUrl.port || 5432);
  for (const service of dbServices) service.route(pgPort);
  const initial = previous ?? bin;
  const migration = shellFile('migration.toml', '');
  await invoke(initial, migration, 'database', 'migrate', ...dbArgs);
  const consoleUrl = loginRole('console', dbServices[2].port);
  const firstUrl = loginRole('vault', dbServices[0].port);
  const otherUrl = new URL(readFileSync(firstUrl, 'utf8').trim());
  otherUrl.port = dbServices[1].port;
  const bPort = await reservePort();
  const bHealth = await reservePort();
  const aConfig = vaultConfig('vault-a.toml', { vaultUrl: firstUrl });
  const bConfig = vaultConfig('vault-b.toml', {
    vaultUrl: shellFile('vault-b.url', otherUrl.href + '\n'), custody: bPort, health: bHealth,
  });
  const config = consoleConfig('console.toml', consoleUrl, { approvals: false, custody: vaultService.port });
  const bootstrap = previous ? ['activate-policy', '--expected-revision', '0'] : ['bootstrap', '--initial-admin-subject', 'admin'];
  await invoke(initial, aConfig, ...bootstrap, ...dbArgs, '--operator', operator);
  const replicas = [
    { config: aConfig, port: custodyPort, health: vaultHealth, label: 'vault-a' },
    { config: bConfig, port: bPort, health: bHealth, label: 'vault-b' },
  ];
  const startVault = async (index, binary = bin) => {
    const { config, health, label } = replicas[index];
    child(binary, ['--config', config, 'vault'], label);
    await ready(health);
  };
  const stopVault = index => stop(children.get(replicas[index].label));
  const route = (...indexes) => {
    // NGINX can hold an idle upstream connection. Force a fresh selection
    // when the fixture pins a request or changes the endpoint set.
    vaultService.disconnect();
    vaultService.route(...indexes.map(index => replicas[index].port));
  };
  const ready = (health, expected = 200) => poll(async () => (await probeStatus(health, '/readyz')) === expected);
  await startVault(0, initial);
  await startVault(1, initial);
  route(0);
  const direct = new URL('https://127.0.0.1:' + consolePort + '/readyz');
  const consoleReady = (expected = 200) => poll(async () =>
    (await fetchLocal(direct, material.ca, { servername: 'console' })).code === expected, 60000);
  const startConsole = binary => child(binary, ['--config', config, 'console'], 'console');
  startConsole(initial);
  await consoleReady();
  startGateway(vaultService.port);
  const admin = new Browser();
  const member = new Browser();
  await poll(async () => (await member.send('/login')).code === 200, 60000);

  phase = 'cross-replica login and native pairing';
  const begin = await admin.beginAuthentication('admin-mfa', { stepUp: true });
  route(1);
  status(await begin(), 200, 'SSO starts on Vault A and finishes on Vault B');
  check(admin.cookies.has(sessionCookie), 'the cross-replica callback issued the session');
  await invoke(initial, aConfig, 'quorum-member', ...dbArgs, '--issuer', issuer.href, '--subject', 'admin', '--operator', operator);
  const a1 = await importA1(admin, 'admin-mfa', 'create', 'a1');
  const usagePath = '/certificates/' + a1.id + '/usage';
  const publish = (operation, fields) => admin.send(usagePath, {
    method: 'POST', accept: 'application/json', json: { operation, ...fields },
  });
  status(await publish('set_native_use', { enabled: 'on', base_revision: '0' }), 204, 'the admin enables native use');
  status(await publish('grant_native', { certificate_id: a1.id, user_id: 'organization', confirmation: 'provider_session' }), 204,
    'the admin grants native use of the synthetic certificate');
  const clients = [];
  for (const [identity, browser] of [['member-basic', member], ...Array.from({ length: 3 }, (_, i) => ['load-' + i, new Browser()])]) {
    route(0);
    const callback = await browser.beginAuthentication(identity);
    route(1);
    status(await callback(), 200, 'member SSO crosses Vault replicas');
    const client = await pairNativeClient(browser, () => route(0));
    await releaseDevice(admin, 'admin-mfa', client.device, 'cross-replica device release');
    const selected = await nativeCertificates(client, true, 1, 'cross-replica native list');
    clients.push({ client, selected });
  }
  out('PASS two Vault processes: SSO A -> B, pair start and approval B -> redemption A, native list after release');

  const browserProbe = () => member.send('/auth/session-status', { accept: 'application/json' });
  const ledgerVerify = () => cmd(aConfig, 'ledger', 'verify', '--database-url-file', consoleUrl, ...dbTlsArgs);
  await qualifyNativeReplicas({
    phase: name => { phase = name; }, out, status, same, check, poll, sql, psqlOptions, clients,
    route, startVault, stopVault, dbServices, pgPort, replicas, ready, browserProbe, nativeCertificates,
    live: index => probeStatus(replicas[index].health, '/livez'),
    startConsole, stopConsole: () => stop(children.get('console')), consoleReady, ledgerVerify,
    ledgerEvents: () => ledgerEvents(nativeUseKind).filter(event => event.kind === nativeUseKind),
    nativeSign: ({ client, selected }, digest, program) => machinePost(nativeSignPath,
      nativeSignBody(client, selected.id, 'rsa-pss-sha256', digest, program)),
    upgrade: previous && {
      migrate: () => cmd(migration, 'database', 'migrate', ...dbArgs),
      binary: bin,
      beginLogin: () => new Browser().beginAuthentication('member-basic'),
    },
    counts: () => replicas.map(replica => vaultService.connections(replica.port)),
  });
  out('replica smoke: ' + assertions + ' assertions passed');
}

async function kubeJourney() {
  phase = 'install the Custody chart with fixtures';
  cluster = createKubeLab({
    context: process.env.SINETE_KUBE_CONTEXT, namespace: kubeNamespace, repository, scratch,
    image: binArg, serviceHost, origin, issuer, file: certificate, oidcPolicy, pack, kekFile, kekId, appId, portalHost, operator,
  });
  await cluster.install();
  const [gateway] = await cluster.getReady('gateway');
  const warmGateway = gateway.metadata.name;
  kubeGatewayPort = cluster.browserPort;
  // Only the native fault scenarios pin requests to a particular gateway Pod.
  const warmPort = (await cluster.forward(warmGateway, 8443)).port;
  idpForward = (await cluster.forward('idp', 8443)).port;

  phase = 'prepare an audited native signing session on Kubernetes';
  const admin = new Browser();
  const member = new Browser();
  await poll(async () => (await member.send('/login')).code === 200, 60000);
  status(await admin.authenticate('admin-mfa', { stepUp: true }), 200, 'chart installation bootstraps through SSO');
  await cluster.adminGroup();
  status(await member.authenticate('member-basic'), 200, 'the member signs in behind the chart gateway');
  const a1 = await importA1(admin, 'admin-mfa', 'create', 'a1');
  for (const fields of [
    { operation: 'set_native_use', enabled: 'on', base_revision: '0' },
    { operation: 'grant_native', certificate_id: a1.id, user_id: 'organization', confirmation: 'provider_session' },
  ]) {
    status(await admin.send('/certificates/' + a1.id + '/usage', { method: 'POST', accept: 'application/json', json: fields }),
      204, 'the admin publishes normal synthetic native policy');
  }
  const pairAndRelease = async beforeRedeem => {
    const client = await pairNativeClient(member, beforeRedeem);
    await releaseDevice(admin, 'admin-mfa', client.device, 'chart device release');
    await nativeCertificates(client, true, 1, 'newly released chart device');
    return client;
  };
  const main = await pairAndRelease();
  const selected = await nativeCertificates(main, true, 1, 'chart native certificate');
  await qualifyKube({
    cluster, warmGateway, warmPort, check, same, main, selected,
    phase: label => { phase = label; },
    nativeSign: (digest, program, port) => machinePost(nativeSignPath,
      nativeSignBody(main, selected.id, 'rsa-pss-sha256', digest, program), { port, timeout: 4500 }),
    list: label => nativeCertificates(main, true, 1, label),
    ledgerEvents: () => ledgerEvents(nativeUseKind).filter(event => event.kind === nativeUseKind),
    memberSession: () => member.send('/auth/session-status', { accept: 'application/json', timeout: 3500 }),
    pairingPage: () => member.send('/devices', { timeout: 3500 }),
    pairAndRelease,
  });
  out('Kubernetes smoke: ' + assertions + ' assertions passed');
}

async function smoke() {
  if (kubeMode) return kubeJourney();
  phase = 'preconditions';
  for (const name of [publicHost, idpHost]) {
    const found = await dnsLookup(name, { all: true }).catch(() => []);
    check(found.length > 0 && found.every(entry => entry.address === '127.0.0.1' || entry.address === '::1'),
      name + ' must resolve to loopback (add `127.0.0.1 ' + publicHost + ' ' + idpHost + '` to /etc/hosts)');
  }
  await assertFree(gatewayPort, '0.0.0.0');
  for (const port of gatewayInnerPorts) await assertFree(port, '127.0.0.1');
  relay = await startRelay(gatewayPort);

  phase = 'disposable database and policy';
  same(sql("SELECT current_database() WHERE current_user='sinete'", managerUrl), 'sinete', 'the server is the disposable fixture');
  sql('CREATE DATABASE ' + database, managerUrl);
  created = true;
  if (replicaMode) return replicaJourney();
  await cmd(shellFile('migration.toml', ''), 'database', 'migrate', ...dbArgs);
  const consoleUrl = loginRole('console');
  const vaultUrl = loginRole('vault');
  const edgeUrl = loginRole('edge');
  const firstVault = vaultConfig('vault-first.toml', { vaultUrl });
  const firstConsole = consoleConfig('console-first.toml', consoleUrl, { approvals: false });
  check((await cmd(firstVault, 'check-policy')).includes('valid'), 'check-policy validates the policy file and the provider');
  same((await cmd(firstVault, 'policy-status', ...dbArgs)).trim(), '0', 'a migrated installation starts at policy revision 0');
  const bootstrap = ['bootstrap', ...dbArgs, '--operator', operator, '--initial-admin-subject', 'admin'];
  await cmd(firstVault, ...bootstrap);
  await cmd(firstVault, ...bootstrap);
  same((await cmd(firstVault, 'policy-status', ...dbArgs)).trim(), '1', 'retrying bootstrap does not advance the initial revision');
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
    ['POST', '/auth/oidc/login?x=1'], ['GET', '/auth/oidc/callback/'], ['POST', '/agent/portals']]) {
    status(await member.send(path, { method, json: method === 'POST' ? {} : undefined }), 404, method + ' ' + path + ' reaches no upstream');
  }
  // The TLS name stays the public one (the Host header would otherwise set it).
  status(await fetchLocal(new URL('/login', origin), material.ca, { headers: { Host: 'evil.example.test' }, servername: publicHost }), 421,
    'a Host that is not the public authority is refused');
  status(await member.send('/auth/oidc/login', { method: 'POST', headers: { 'Content-Type': 'text/plain' } }), 415,
    'a sign-in with a media type no browser form sends is refused');
  // The machine routes: the gateway never forwards Cookie, it refuses it.
  for (const path of ['/agent/pair/start', '/agent/pair/token']) {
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
  const otherAdmin = new Browser();
  status(await otherAdmin.authenticate('reviewer1', { stepUp: true }), 403, 'another administrator with MFA cannot complete setup');
  check(!otherAdmin.cookies.has(sessionCookie), 'the wrong subject gets no session');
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
  const secondVault = vaultConfig('vault.toml', { combined: true, vaultUrl });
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

  phase = 'Custody upload, pairing, release and the session check';
  const adminIdentity = 'admin-mfa';
  const a1 = await importA1(admin, adminIdentity, 'create', 'a1');
  check(approvedFingerprints.has(a1.fingerprint), 'the persisted A1 fingerprint matches the independently generated leaf');
  const [rule, draft] = await registerRule(admin, adminIdentity, a1, memberId, 'provider_session');
  await submit(admin, adminIdentity, rule, 'publish', draft);
  // The first computer: paired by the person, useless until one administrator
  // releases it. The agent ends once the Vault issued its session.
  const mainDir = agentFolder('main');
  const firstRun = await pairAgent(mainDir, member, 'main');
  mainDevice = firstRun.device;
  const folder = sineteFolder(mainDir);
  same(statSync(join(folder, 'device-key.pem')).mode & 0o777, 0o600, 'the device key file is closed to other users');
  same(statSync(folder).mode & 0o777, 0o700, 'the Sinete folder is closed to other users');
  check(readFileSync(join(folder, 'device-key.pem'), 'utf8').includes('PRIVATE KEY'), 'the key lives on the computer');
  same(sql('SELECT count(*) FROM custody.devices WHERE device_id = ' + quote(mainDevice) + ' AND released_at IS NULL'), '1',
    'the Vault knows the computer by the id it derived, and it waits for release');
  await sessionOpened(firstRun, 'main');
  same(readdirSync(folder).sort(), ['device-cert.pem', 'device-key.pem', 'site.json'], 'the agent keeps its settings, key and certificate and no other file');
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
  same(sql('SELECT count(*) FROM custody.agent_sessions WHERE device_id = ' + quote(mainDevice) + ' AND revoked_at IS NULL'), '1',
    'the release leaves the computer\'s session in force');
  same(relay.connections() + hits, 0, 'the agent opens no portal: nothing reached the Edge address or the portal');
  out('PASS import through the gateway, publication by one administrator, pairing, release and the device session');

  phase = 'device revocation';
  // A second computer, paired and released: the person revokes it and its
  // session ends.
  const revokedDir = agentFolder('revoked');
  const revokedAgent = await pairAgent(revokedDir, member, 'revoked');
  const revokedDevice = revokedAgent.device;
  await sessionOpened(revokedAgent, 'revoked');
  await releaseDevice(admin, adminIdentity, revokedDevice, 'release of the second computer');
  await revokeDevice(member, revokedDevice);
  out('PASS a released computer is revoked by its person and its session ends');

  phase = 'disabled user';
  const disabled = new Browser();
  status(await disabled.authenticate('member-disabled'), 200, 'a second member signs in');
  const disabledId = sql("SELECT user_id FROM custody.console_oidc_links WHERE subject = 'disabled-member'");
  check(/^[0-9a-f-]{36}$/.test(disabledId), 'the second member has a user id');
  const disabledAgent = await pairAgent(agentFolder('disabled'), disabled, 'disabled');
  await sessionOpened(disabledAgent, 'disabled');
  await releaseDevice(admin, adminIdentity, disabledAgent.device, 'release of the disabled member computer');
  status(await member.send('/admin/users/' + disabledId + '/disable', { method: 'POST' }), 403, 'a member cannot disable a user');
  await confirm(admin, adminIdentity);
  const disabling = await admin.send('/admin/users/' + disabledId + '/disable', { method: 'POST' });
  status(disabling, 303, 'the Vault disables the user for an elevated administrator');
  same(disabling.headers.location, '/admin/users', 'disabling returns to the users page');
  status(await disabled.send('/auth/session-status', { accept: 'application/json' }), 401, 'a disabled user session is refused by the Console');
  same(hits, 0, 'the disabled user reached no portal');
  out('PASS a disabled user is refused by the Console');

  phase = 'native signing through the gateway';
  await nativeThroughGateway({ admin, adminIdentity, member, memberId, org, a1, usagePath: rule });

  phase = 'ledger verification';
  await cmd(firstVault, 'ledger', 'verify', '--database-url-file', consoleUrl, ...dbTlsArgs);
  same(ledgerEvents('console.device.released').filter(event => event.attributes.action === 'console.device.released').length, 4, 'the ledger holds one release event for each released computer');
  same(ledgerEvents('sinete.certificate.used').filter(event => event.kind === 'sinete.certificate.used').length, 0,
    'the desktop pairing smoke recorded no Edge certificate use');
  out('PASS the audit chain verifies after four device releases and native signing');
  out('smoke: ' + assertions + ' assertions passed');
}

try {
  await smoke();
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
  if (cluster) await cluster.diagnostics(redact);
  process.exitCode = 1;
} finally {
  await Promise.allSettled(Array.from(children.values(), stop));
  if (gatewayStarted) {
    try { run('docker', ['rm', '--force', gatewayName], { timeout: 60000 }); } catch { /* nothing left to remove */ }
  }
  for (const service of services) service.close();
  if (relay) relay.close();
  if (portalServer) await new Promise(done => portalServer.close(done));
  if (idp) await new Promise(done => idp.close(done));
  if (cluster) {
    try { await cluster.close(); } catch { console.error('The fixture namespace could not be deleted: ' + kubeNamespace); }
  }
  if (created) sql('DROP DATABASE ' + database + ' WITH (FORCE)', managerUrl);
  for (const name of roles) sql('DROP ROLE ' + name, managerUrl);
  rmSync(scratch, { recursive: true, force: true });
}
