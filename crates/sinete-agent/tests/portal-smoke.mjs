// STATUS: THIS SCRIPT DOES NOT WORK AGAINST THIS RELEASE. It is not run by CI.
//
// It builds the layout of the release before the login moved into the Vault: a
// single `console` process that serves the sign-in routes itself
// (`/auth/oidc/login`, `/auth/oidc/callback`, `/auth/oidc/reauth`,
// `/auth/session-status`) on its own TLS listener, the OIDC policy and CA
// mounted in the console's configuration, and `console` run directly against
// the OIDC provider fixture. In this release the console holds no login code:
// the Vault serves those routes (behind the gateway, on the custody listener)
// and the console only asks the Vault who the person is, over
// `[console.custody_gateway]` (mutual TLS to the Vault's internal endpoints).
// A run now fails at the first sign-in step, and the two-origin assumptions in
// `defaultConfig` and in the `Browser` helper no longer describe any layout.
//
// Owed: rewrite it for the Vault-and-console layout (gateway, Vault with the
// policy file, console with `custody_gateway`) before relying on it. Until
// then, the sign-in and approval paths are covered by the Rust tests in
// `sinete-vault` (`custody/login_tests.rs`) and `sinete-site`.
import { execFile, execFileSync, spawn } from 'node:child_process';
import { promisify } from 'node:util';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomBytes, randomUUID, sign } from 'node:crypto';
import { createServer, request as httpsRequest } from 'node:https';
import { request as httpRequest } from 'node:http';
import { connect as tcpConnect, createServer as tcpServer } from 'node:net';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { tmpdir } from 'node:os';
import { setTimeout as sleep } from 'node:timers/promises';

// Run by hand, not by CI. The configuration it writes follows the current keys
// of sinete.toml (public_origin, [login], [unsafe]), but the flow still
// predates the single-origin gateway: its sign-in and upload steps need the
// gateway layout of deploy/custody-gateway before it can pass again.
//
// Run against a freshly started disposable PostgreSQL server on loopback.
// Requiring a dedicated database name and a high port prevents using the
// normal development or production database connection by accident.
const [binArg, agentArg, portArg] = process.argv.slice(2);
const port = Number(portArg);
if (!binArg || !agentArg || !/^\d+$/.test(portArg ?? '') || port < 1024 || port > 65535 || port === 5432) {
  throw new Error('Usage: node portal-smoke.mjs <sinete> <sinete-agent> <disposable Postgres port>');
}
const bin = resolve(binArg);
const agent = resolve(agentArg);
const scratch = mkdtempSync(join(tmpdir(), 'sinete-agent-smoke-'));
const psql = 'psql';
const openssl = 'openssl';
const fixtureDatabase = 'a3_agent_fixture';
const suffix = process.pid + '_' + randomBytes(3).toString('hex');
const database = 'a3_agent_' + suffix;
const ownerUrl = 'postgres://postgres@127.0.0.1:' + port + '/';
const managerUrl = ownerUrl + fixtureDatabase;
const databaseUrl = ownerUrl + database;
const pgEnv = {
  PATH:process.env.PATH, PGCONNECT_TIMEOUT:'3', PGSSLMODE:'disable',
  PGPASSFILE:join(scratch,'missing-pgpass'), PGAPPNAME:'sinete-agent-smoke',
};
const challengeCookie = '__Host-sinete-oidc';
const certificate = name => join(scratch, name);
const out = message => console.log(message);
function run(file, args, options={}) {
  return execFileSync(file, args, { encoding: 'utf8', stdio: ['ignore','pipe','pipe'], timeout: 30000, ...options });
}
function sql(statement, target=databaseUrl) {
  return run(psql,['-X','-w','-qAt','-v','ON_ERROR_STOP=1','-d',target,'-c',statement],{env:pgEnv}).trim();
}
function shellFile(name, contents) {
  const path = certificate(name);
  writeFileSync(path, contents, { mode: 0o600 });
  return path;
}
function valid(code, message) {
  assert.ok(code, message);
}
async function listen(server) {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return server.address().port;
}
async function reservePort() {
  const server = tcpServer();
  const port = await listen(server);
  await new Promise(resolve => server.close(resolve));
  return port;
}
function pinLocal(_host, options, receive) {
  if (options.all) {
    receive(null, [{ address: '127.0.0.1', family: 4 }]);
  } else {
    receive(null, '127.0.0.1', 4);
  }
}
function fetchLocal(url, ca, { method='GET', headers={}, body }={}) {
  return new Promise((resolve, reject) => {
    const req = httpsRequest(url, { method, headers, ca, lookup: pinLocal, timeout: 5000 }, response => {
      let body = '';
      response.setEncoding('utf8');
      response.on('data', chunk => { body += chunk; });
      response.on('end', () => resolve({ code: response.statusCode, headers: response.headers, body }));
      response.on('error', reject);
    });
    req.on('error', reject);
    req.on('timeout', () => req.destroy(new Error('HTTP fixture deadline exceeded')));
    req.end(body);
  });
}
async function stop(child) {
  if (child && child.exitCode === null && child.signalCode === null) {
    child.kill('SIGTERM');
    await Promise.race([once(child,'exit'), sleep(2500)]);
    if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
  }
}
class BrowserSession {
  constructor(origin, issuer, ca) {
    this.origin = origin;
    this.issuer = issuer;
    this.ca = ca;
    this.cookies = new Map();
  }
  async send(path, { method='GET', sameSite=true, origin=this.origin, json, form }={}) {
    const request = new URL(path, this.origin);
    valid(request.origin === this.origin, 'Console request is local and origin pinned');
    const headers = { Accept: 'text/html' };
    if (method === 'POST') headers.Origin = origin;
    const cookies = Array.from(this.cookies.entries())
      .filter(([name]) => sameSite || name === challengeCookie)
      .map(([name, value]) => name + '=' + value);
    if (cookies.length) headers.Cookie = cookies.join('; ');
    let body;
    if (json) {
      headers['Content-Type'] = 'application/json';
      body = JSON.stringify(json);
    }
    if (form) {
      headers['Content-Type'] = 'application/x-www-form-urlencoded';
      body = new URLSearchParams(form).toString();
    }
    const response = await fetchLocal(request, this.ca, { method, headers, body });
    for (const cookie of response.headers['set-cookie'] ?? []) {
      const [pair, ...attributes] = cookie.split(';').map(value => value.trim());
      const delimiter = pair.indexOf('=');
      const name = pair.slice(0, delimiter);
      const value = pair.slice(delimiter + 1);
      if (!value || attributes.includes('Max-Age=0')) this.cookies.delete(name);
      else this.cookies.set(name, value);
    }
    return response;
  }
  async authenticate(identity, { reauth=false, stepUp=false }={}) {
    const endpoint = reauth ? '/auth/oidc/reauth' : '/auth/oidc/login';
    const start = await this.send(endpoint, { method:'POST' });
    assert.equal(start.code, 200, 'Console accepts OIDC flow start');
    const encoded = start.body.match(/<a class="primary-action" href="([^"]+)"/)?.[1];
    valid(encoded, 'OIDC provider continuation link');
    const params = new URL(encoded.replaceAll('&amp;', '&').replaceAll('&#38;', '&'));
    valid(params.origin === this.issuer.origin, 'Console authorization uses the pinned provider');
    valid(params.searchParams.get('code_challenge_method') === 'S256', 'Authorization sends PKCE S256');
    valid(params.searchParams.get('redirect_uri') === this.origin + '/auth/oidc/callback', 'Registered callback is exact');
    if (stepUp) {
      valid(params.searchParams.get('max_age') === '0' && params.searchParams.get('acr_values') === 'fixture-mfa', 'Reauthentication requests fresh MFA');
    } else {
      valid(!params.searchParams.has('max_age') && !params.searchParams.has('acr_values'), 'Corporate sign-in preserves the provider session');
    }
    const reply = await fetchLocal(params, this.ca, { headers: { 'x-fixture-identity': identity } });
    assert.equal(reply.code, 302, 'OIDC provider returns a redirect');
    const callback = new URL(reply.headers.location);
    valid(callback.origin === this.origin, 'OIDC provider returns to exact local console');
    // Model a cross-site top-level GET: the Lax browser proof is forwarded,
    // while the Strict application session cookie stays in the jar.
    return this.send(callback.pathname + callback.search, { sameSite: false });
  }
  async status() {
    const result = await this.send('/auth/session-status');
    assert.equal(result.code, 200, 'Session remains active');
    return JSON.parse(result.body);
  }
}
function setupCertificate() {
  run(openssl, ['req','-x509','-newkey','rsa:2048','-nodes','-sha256','-days','1','-subj','/CN=Sinete fixture CA','-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign','-keyout',certificate('ca.key'),'-out',certificate('ca.pem')]);
  run(openssl, ['req','-new','-newkey','rsa:2048','-nodes','-sha256','-subj','/CN=console.localhost','-keyout',certificate('server.key'),'-out',certificate('server.csr')]);
  shellFile('leaf.ext','subjectAltName=DNS:console.localhost,IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature,keyEncipherment\n');
  run(openssl, ['x509','-req','-in',certificate('server.csr'),'-CA',certificate('ca.pem'),'-CAkey',certificate('ca.key'),'-CAcreateserial','-days','1','-sha256','-extfile',certificate('leaf.ext'),'-out',certificate('server.pem')]);
  return { ca: readFileSync(certificate('ca.pem')), cert: readFileSync(certificate('server.pem')), key: readFileSync(certificate('server.key')) };
}
const material = setupCertificate();
const consolePort = await reservePort();
const origin = 'https://console.localhost:' + consolePort;
const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwk = { ...publicKey.export({ format: 'jwk' }), alg:'RS256', use:'sig', kid:'fixture-1', key_ops:['verify'] };
const mintFixture = new Map();
const fixtures = new Map([
  ['reviewer1', { sub:'reviewer1', roles:['workspace-access','workspace-admin'], mfa:true }],
  ['reviewer2', { sub:'reviewer2', roles:['workspace-access','workspace-admin'], mfa:true }],
  ['admin-mfa', { sub:'admin', roles:['workspace-access','workspace-admin'], mfa:true }],
  ['admin-basic', { sub:'admin', roles:['workspace-access','workspace-admin'], mfa:false }],
  ['member-mfa', { sub:'member', roles:['workspace-access'], mfa:true }],
  ['member-basic', { sub:'member', roles:['workspace-access'], mfa:false }],
  ['admin-unadmitted', { sub:'unadmitted-admin', roles:['workspace-admin'], mfa:true }],
]);
const idp = createServer({ cert: material.cert, key: material.key }, (req,res) => {
  function endJson(status, body) {
    res.writeHead(status,{ 'Content-Type':'application/json', 'Cache-Control':'no-store' });
    res.end(JSON.stringify(body));
  }
  const url = new URL(req.url, issuer);
  if (req.method === 'GET' && url.pathname === '/test/.well-known/openid-configuration') {
    return endJson(200,{
      issuer:issuer.href, authorization_endpoint:issuer.origin+'/authorize', token_endpoint:issuer.origin+'/token', jwks_uri:issuer.origin+'/jwks',
      authorization_response_iss_parameter_supported:true, id_token_signing_alg_values_supported:['RS256'], code_challenge_methods_supported:['S256'],
    });
  }
  if (req.method === 'GET' && url.pathname === '/jwks') return endJson(200,{ keys:[jwk] });
  if (req.method === 'GET' && url.pathname === '/authorize') {
    const query=url.searchParams;
    const identity=fixtures.get(req.headers['x-fixture-identity']);
    if (!identity || query.get('client_id') !== 'alpha-console' || query.get('response_type') !== 'code'
        || query.get('redirect_uri') !== origin+'/auth/oidc/callback' || query.get('code_challenge_method') !== 'S256'
        || !query.has('nonce') || !query.has('state') || !query.has('code_challenge')) {
      return endJson(400,{ error:'invalid_fixture_request' });
    }
    const code=randomBytes(32).toString('base64url');
    mintFixture.set(code,{ identity, nonce:query.get('nonce'), challenge:query.get('code_challenge') });
    const callback=new URL('/auth/oidc/callback',origin);
    callback.searchParams.set('code',code);
    callback.searchParams.set('state',query.get('state'));
    callback.searchParams.set('iss',issuer.href);
    res.writeHead(302,{ Location:callback.href, 'Cache-Control':'no-store' });
    return res.end();
  }
  if (req.method === 'POST' && url.pathname === '/token') {
    let body='';
    req.setEncoding('utf8');
    req.on('data',chunk => { body+=chunk; if (body.length>8192) req.destroy(); });
    req.on('end',()=>{
      const params=new URLSearchParams(body);
      const code=params.get('code');
      const fixture=mintFixture.get(code);
      mintFixture.delete(code);
      if (!fixture || params.get('client_id') !== 'alpha-console' || params.get('grant_type') !== 'authorization_code'
          || params.get('redirect_uri') !== origin+'/auth/oidc/callback'
          || createHash('sha256').update(params.get('code_verifier') ?? '').digest('base64url') !== fixture.challenge) {
        return endJson(400,{ error:'invalid_grant' });
      }
      const now=Math.floor(Date.now()/1000);
      const claims={
        iss:issuer.href, sub:fixture.identity.sub, aud:'alpha-console', iat:now, exp:now+300, nonce:fixture.nonce,
        name:fixture.identity.sub==='admin' ? 'Alpha Admin' : 'Alpha Member', sinete_roles:fixture.identity.roles,
      };
      if (fixture.identity.mfa) {
        claims.acr='fixture-mfa';
        claims.auth_time=now;
      }
      const encoded=value=>Buffer.from(JSON.stringify(value)).toString('base64url');
      const data=encoded({ alg:'RS256', typ:'JWT', kid:jwk.kid })+'.'+encoded(claims);
      const token=data+'.'+sign('RSA-SHA256',Buffer.from(data),privateKey).toString('base64url');
      return endJson(200,{ id_token:token });
    });
    return;
  }
  return endJson(404,{ error:'unknown_fixture_endpoint' });
});
const idpPort=await listen(idp);
const issuer=new URL('https://127.0.0.1:'+idpPort+'/test');


const children = new Set();
const diagnosticStreams = new Map();
const roles = new Set();
const pki = 'ca.pem';
const portalHost = 'portal.example.test';
const deviceId = 'fixture-mac';
const appId = 'br/ecac';
const proxyPort = await reservePort();
const edgeHealth = await reservePort();
const vaultHealth = await reservePort();
const grpcPort = await reservePort();
const intakePort = await reservePort();
const intakeOrigin = 'https://vault.localhost:' + intakePort;
const dbArgs = ['--database-url-file', shellFile('owner.url', databaseUrl + '\n'), '--disable-tls-for-local-dev'];
const environment = { PATH:process.env.PATH, RUST_LOG:'warn' };
let created = false;
let phase = 'initialization';
let portalServer;
let hits = 0;
let spoofedDenials = 0;
const scriptLog = [];

function quote(value) { return "'" + value.replaceAll("'", "''") + "'"; }
function hash(bytes) { return createHash('sha256').update(bytes).digest(); }
function codeOf(body) { return body.match(/name="pair_id" value="([0-9a-f-]+)"/)?.[1]; }
function assertSuccess(response, status, label) { assert.equal(response.code, status, label + " (HTTP " + response.code + ")"); }
function issue(name, sans, eku) {
  run(openssl, ['req','-new','-newkey','rsa:2048','-nodes','-subj','/CN=' + name,
    '-out',certificate(name+'.csr'),'-keyout',certificate(name+'.key')]);
  const ext = shellFile(name+'.ext', 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage='
    + eku + '\nsubjectAltName=' + sans + '\n');
  run(openssl,['x509','-req','-in',certificate(name+'.csr'),'-CA',certificate(pki),'-CAkey',certificate('ca.key'),
    '-CAcreateserial','-days','1','-sha256','-extfile',ext,'-out',certificate(name+'.pem')]);
}
function pem(name) { return readFileSync(certificate(name+'.pem')); }
function key(name) { return readFileSync(certificate(name+'.key')); }
function loginRole(type) {
  const role = database + '_' + type;
  sql('CREATE ROLE ' + role + ' LOGIN IN ROLE sinete_' + type, managerUrl);
  roles.add(role);
  sql('GRANT CONNECT ON DATABASE ' + database + ' TO ' + role);
  return shellFile(type+'.url', 'postgres://' + role + '@127.0.0.1:' + port + '/' + database + '\n');
}
async function cmd(config, ...args) {
  return promisify(execFile)(bin,['--config',config,...args],{ env:environment, timeout:30000 }).then(output=>output.stdout);
}
function child(binary, args, label) {
  const instance = spawn(binary,args,{ env:environment, stdio:['ignore','pipe','pipe'] });
  children.add(instance);
  let stderr = '';
  for (const stream of [instance.stdout,instance.stderr]) {
    stream.on('data',chunk=>{stderr=(stderr+chunk.toString()).slice(-16000).replace(/\x1b\[[0-9;]*m/g,'');});
  }
  diagnosticStreams.set(label,()=>stderr);
  instance.on('error',()=>{ scriptLog.push(label + ': spawn error'); });
  instance.once('exit',(code,signal)=>{ scriptLog.push(label + ' exited ' + (code ?? signal)); });
  return { instance, stderr:()=>stderr };
}
async function poll(check, maxMs = 10000) {
  const until = Date.now() + maxMs;
  while (Date.now() < until) {
    try {
      const value = await check();
      if (value) return value;
    } catch (error) {
      if (!['ECONNREFUSED','ECONNRESET'].includes(error.code)) throw error;
    }
    await sleep(100);
  }
  throw new Error('fixture deadline exceeded');
}
function probe(port) {
  return new Promise((resolve,reject)=>{
    const req = httpRequest({ host:'127.0.0.1',port,path:'/livez',timeout:500 }, res=>{
      res.resume();
      res.once('end',()=>resolve(res.statusCode===200));
    });
    req.on('error',reject);
    req.on('timeout',()=>req.destroy());
    req.end();
  });
}
function defaultConfig(consoleUrl, provider) {
  const oidc = shellFile('oidc.toml', `
[oidc]
issuer = "${provider.href}"
client_id = "alpha-console"
organization = "Alpha Browser"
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
max_age_seconds = 120
`);
  return shellFile('console.toml',`
public_origin = "${origin}"
[login]
policy_file = "${oidc}"
ca_file = "${certificate(pki)}"
[unsafe]
database_tls_disabled = true
private_idp_addresses = true
[console]
listen = "127.0.0.1:${consolePort}"
application_pack = "${pack}"
[console.tls]
cert_path = "${certificate('server.pem')}"
key_path = "${certificate('server.key')}"
[database]
console_url_file = "${consoleUrl}"
`);
}
const pack = shellFile('pack.toml',`
id = "fixture"
name = "Synthetic portal fixture"
[[application]]
id = "${appId}"
name = "Synthetic portal"
hosts = ["${portalHost}"]
status = "active"
`);

function runtimeConfigs(org, vaultUrl, edgeUrl, portalPort) {
  const vault = shellFile('vault.toml',`
public_origin = "${origin}"
[unsafe]
database_tls_disabled = true
[vault]
listen = "127.0.0.1:${vaultHealth}"
grpc_listen = "127.0.0.1:${grpcPort}"
organization = "${org}"
custody_rpc_only = true
[vault.database]
url_file = "${vaultUrl}"
[vault.tls]
ca_cert = "${certificate(pki)}"
cert = "${certificate('vault-rpc.pem')}"
key = "${certificate('vault-rpc.key')}"
[vault.approvals]
required = 2
[vault.custody]
listen = "127.0.0.1:${intakePort}"
database_url_file = "${vaultUrl}"
kek_path = "${shellFile('a1-kek',randomBytes(32))}"
kek_id = "${randomUUID()}"
cert_path = "${certificate('intake.pem')}"
key_path = "${certificate('intake.key')}"
gateway_client_ca = "${certificate(pki)}"
application_pack = "${pack}"
`);
  const edge = shellFile('edge.toml',`
[unsafe]
database_tls_disabled = true
[database]
edge_url_file = "${edgeUrl}"
[edge_services]
vault_endpoint = "https://127.0.0.1:${grpcPort}"
[edge_services.identity]
kek_file = "${shellFile('edge-audit-kek',randomBytes(32))}"
ca_file = "${certificate(pki)}"
certificate_file = "${certificate('edge-rpc.pem')}"
private_key_file = "${certificate('edge-rpc.key')}"
[edge]
listen = "127.0.0.1:${edgeHealth}"
application_pack = "${pack}"
[edge.proxy]
listen = "127.0.0.1:${proxyPort}"
ca = { cert = "${certificate(pki)}", key = "${certificate('ca.key')}" }
upstream_roots = { kind = "pem", path = "${certificate(pki)}" }
client_auth = { kind = "mtls", device_ca = "${certificate(pki)}", server_cert = "${certificate('edge-server.pem')}", server_key = "${certificate('edge-server.key')}" }
[[edge.proxy.apps]]
host = "${portalHost}"
id = "${appId}"
connect_to = "127.0.0.1:${portalPort}"
`);
  return [vault, edge];
}
async function importA1(admin, operation, name, existing) {
  const result = await admin.send('/certificates/a1/grant', {
    method:'POST', json:{ operation, label:'A1 Synthetic', ...existing },
  });
  assertSuccess(result,201,'A1 grant issued to elevated administrator');
  const password = randomBytes(20).toString('base64url');
  run(openssl, ['pkcs12','-export','-inkey',certificate(name+'.key'),'-in',certificate(name+'.pem'),
    '-keypbe','AES-256-CBC','-certpbe','AES-256-CBC','-macalg','sha256','-out',certificate(name+'.pfx'),'-passout','stdin'],
    { stdio:['pipe','pipe','pipe'], input:password+'\n' });
  const size = Buffer.alloc(2);
  size.writeUInt16BE(Buffer.byteLength(password),0);
  const content = Buffer.concat([size,Buffer.from(password),readFileSync(certificate(name+'.pfx'))]);
  const response = await fetchLocal(new URL('/a1',intakeOrigin),material.ca,{ method:'POST', headers:{
    Origin:intakeOrigin, Authorization:'Bearer '+JSON.parse(result.body).grant, 'Content-Type':'application/octet-stream',
    'Content-Length':content.length,
  }, body:content });
  assertSuccess(response,204,'Vault imports synthetic PKCS#12');
  return JSON.parse(sql("SELECT to_jsonb(c)::text FROM (SELECT id,version_id,fingerprint FROM custody.vault_a1_inventory) c"));
}
async function adminCredential(reviewer) {
  const { privateKey, publicKey } = generateKeyPairSync('ec',{ namedCurve:'prime256v1' });
  const jwk = publicKey.export({ format:'jwk' });
  const x = Buffer.from(jwk.x,'base64url');
  const y = Buffer.from(jwk.y,'base64url');
  const cose = Buffer.concat([Buffer.from('a5010203262001215820','hex'),x,Buffer.from('225820','hex'),y]);
  const id = randomBytes(32);
  const start = await reviewer.send('/account/passkeys/start',{method:'POST'});
  assertSuccess(start,200,'Approver requests a passkey registration challenge');
  const options = JSON.parse(start.body);
  assert.equal(options.rp_id,'console.localhost');
  const authData = Buffer.concat([hash(options.rp_id),Buffer.from([69]),Buffer.alloc(20),Buffer.from([0,32]),id,cose]);
  assert.ok(authData.length < 256);
  const attestation = Buffer.concat([
    Buffer.from('a363666d74646e6f6e656761747453746d74a068617574684461746158','hex'),
    Buffer.from([authData.length]),authData,
  ]);
  const client = Buffer.from(JSON.stringify({type:'webauthn.create',challenge:options.challenge,origin,crossOrigin:false}));
  assertSuccess(await reviewer.send('/account/passkeys',{method:'POST',json:{
    client_data_json:client.toString('base64url'),attestation_object:attestation.toString('base64url'),
  }}),204,'Console registered approver public key from WebAuthn attestation');
  return { privateKey,id,count:0,reviewer };
}
function assertion(credential, payload) {
  credential.count++;
  const suffix = Buffer.alloc(5);
  suffix[0] = 5;
  suffix.writeUInt32BE(credential.count,1);
  const auth = Buffer.concat([hash('console.localhost'),suffix]);
  const client = Buffer.from(JSON.stringify({type:'webauthn.get',challenge:hash(payload).toString('base64url'),origin,crossOrigin:false}));
  const signature = sign('sha256',Buffer.concat([auth,hash(client)]),credential.privateKey);
  return {
    credential_id:credential.id.toString('base64url'),authenticator_data:auth.toString('base64url'),
    client_data_json:client.toString('base64url'),signature:signature.toString('base64url'),
  };
}
async function submit(admin, rulePath, op, draft, approvers) {
  const response = await admin.send(rulePath,{ method:'POST',json:{operation:op,draft_id:draft} });
  assertSuccess(response,204,'Console creates a certificate proposal');
  const proposal = JSON.parse(sql("SELECT to_jsonb(found)::text FROM (SELECT p.id,encode(p.change_plain,'hex') AS change FROM public.console_proposals p JOIN custody.a1_usage_proposals a ON a.proposal_id=p.id WHERE a.draft_id="
    + quote(draft) + " ORDER BY p.proposed_at DESC,p.id DESC LIMIT 1) found"));
  assert.match(proposal.change,/^[0-9a-f]+$/);
  const payload = Buffer.from(proposal.change,'hex');
  for (const [index,credential] of approvers.entries()) {
    const path = '/approvals/' + proposal.id + '/approve';
    assertSuccess(await credential.reviewer.send(path,{method:'POST',json:assertion(credential,payload)}),204,
      'Custody verifies WebAuthn and sends the signed change to the Vault at quorum');
    assert.equal(sql("SELECT status FROM public.console_proposals WHERE id = " + quote(proposal.id)),index===0?'pending':'applied',
      'Proposal applies only after the second approver');
  }
}
async function pairAgent(config, member, label, file) {
  const process = child(agent,['portal','--config',config,'--manual-pairing','--output',file],label);
  const code = await poll(()=>{
    if (process.instance.exitCode !== null) throw new Error('Agent exited before requesting pairing');
    return process.stderr().match(/Compare this code in Sinete: ([A-Z0-9-]{11})/)?.[1];
  });
  const form = await member.send('/devices');
  assertSuccess(form,200,'Operator can open device pairing');
  const session_id = form.body.match(/name="session_id" value="([0-9a-f-]+)"/)?.[1];
  valid(session_id,'Pairing form is bound to the current session');
  const review = await member.send('/devices',{method:'POST',form:{action:'review',code,session_id}});
  assertSuccess(review,200,'Operator inspected the device code in Sinete');
  valid(review.body.includes(deviceId),'The approved device matches the certificate identity');
  const pair_id = codeOf(review.body);
  valid(pair_id,'Operator received the corresponding pairing ID');
  assertSuccess(await member.send('/devices',{method:'POST',form:{action:'approve',code,pair_id,session_id}}),200,
    'Operator approves the agent using the existing SSO session');
  return process;
}
async function agentExit(process, label) {
  const exit = process.instance.exitCode ?? (await once(process.instance,'exit'))[0];
  const match = process.stderr().match(/agent service stopped error=([^\r\n]+)/);
  if (match) scriptLog.push(label + ' failed: ' + match[1]);
  return exit;
}
async function portalGet(config, member, label, shouldAllow) {
  const file = certificate(label+'.body');
  const process = await pairAgent(config, member, label, file);
  const exit = await agentExit(process, label);
  if (shouldAllow) {
    assert.equal(exit,0,'The real Sinete agent reached the mTLS portal');
    assert.equal(readFileSync(file,'utf8'),'synthetic portal accepted the A1');
  } else {
    assert.notEqual(exit,0,'The real Sinete agent was denied on a fresh connection');
    const failure = process.stderr();
    const isMfaGate = label === 'requires-mfa';
    const prompt = failure.includes('Confirm your identity with SSO');
    assert.equal(prompt,isMfaGate,'MFA prompt only appears for a Vault rule requiring confirmation');
    if (!isMfaGate) valid(/HTTP 403/.test(failure),'Policy or upstream denied the request');
  }
}
async function registerRule(admin, certificateInfo, memberId, confirmation) {
  const path = '/certificates/' + certificateInfo.id + '/usage';
  const response = await admin.send(path,{method:'POST',json:{
    operation:'add',user_id:memberId,version_id:certificateInfo.version_id,application_id:appId,confirmation,
  }});
  assertSuccess(response,204,'An elevated admin saved the scoped certificate proposal');
  const draft = sql("SELECT id FROM custody.console_a1_usage_drafts WHERE version_id = " + quote(certificateInfo.version_id));
  valid(/^[0-9a-f-]{36}$/.test(draft),'Certificate usage draft is available');
  return [path,draft];
}

// sinete_core::audit canonical bytes: 16-byte id, then length-prefixed
// (u64 big endian) kind, actor, attribute count and key/value pairs.
function decodeEvent(hex) {
  const bytes = Buffer.from(hex,'hex');
  let offset = 16;
  const length = () => { const value = Number(bytes.readBigUInt64BE(offset)); offset += 8; return value; };
  const take = () => { const size = length(); const value = bytes.subarray(offset,offset+size).toString('utf8'); offset += size; return value; };
  const kind = take();
  const actor = take();
  const attributes = {};
  for (let count = length(); count > 0; count--) attributes[take()] = take();
  assert.equal(offset,bytes.length,'Ledger payload decodes exactly');
  return { kind, actor, attributes };
}
function certificateUses() {
  const rows = sql("SELECT encode(payload,'hex') FROM public.ledger_entries WHERE position(convert_to('sinete.certificate.used','UTF8') in payload) > 0 ORDER BY seq");
  return rows ? rows.split('\n').map(decodeEvent).filter(event=>event.kind==='sinete.certificate.used') : [];
}
// Fields that say who used which A1 version, on which portal and device, under which rule revision.
const useFields = ['action','algorithm','application_id','certificate_id','device','host','organization_id','session_id','usage_revision','version_id'];
function assertUse(use, expected, label) {
  assert.equal(use.actor,'user:'+expected.user,label+': the use names the user');
  for (const field of useFields) valid(use.attributes[field],label+': the use records '+field);
  assert.equal(use.attributes.action,'tls_client_auth',label+': portal TLS client authentication');
  assert.equal(use.attributes.organization_id,expected.organization,label+': the use names the organization');
  assert.equal(use.attributes.certificate_id,expected.certificate,label+': the use names the certificate');
  assert.equal(use.attributes.version_id,expected.version,label+': the use names the A1 version');
  assert.equal(use.attributes.application_id,appId,label+': the use names the portal application');
  assert.equal(use.attributes.host,portalHost,label+': the use names the portal host');
  assert.equal(use.attributes.device,deviceId,label+': the use names the device');
  assert.equal(use.attributes.usage_revision,expected.revision,label+': the use names the rule revision');
}
// Checks the newest certificate-use event right after a handshake, while
// the grant revision it was authorized under is still the current one.
function assertLatestUse(count, expected, label) {
  const uses = certificateUses();
  assert.equal(uses.length,count,label+': one certificate-use event per portal handshake');
  const revision = sql("SELECT revision FROM custody.a1_usage_grants WHERE active AND user_id = " + quote(expected.user)
    + " AND certificate_id = " + quote(expected.certificate) + " AND version_id = " + quote(expected.version)
    + " AND application_id = " + quote(appId));
  valid(/^[1-9][0-9]*$/.test(revision),label+': the used rule is published');
  assertUse(uses.at(-1),{ ...expected, revision },label);
}
// A loopback TCP relay to the Edge that holds the agent's first connection
// until released: the test revokes the device between pairing and CONNECT.
async function heldRelay(target) {
  let release;
  const released = new Promise(resolve => { release = resolve; });
  let held = false;
  const sockets = new Set();
  const server = tcpServer(socket => {
    sockets.add(socket);
    socket.pause();
    socket.on('error',()=>socket.destroy());
    held = true;
    released.then(() => {
      const upstream = tcpConnect(target,'127.0.0.1',() => {
        socket.pipe(upstream);
        upstream.pipe(socket);
        socket.resume();
      });
      sockets.add(upstream);
      upstream.on('error',()=>socket.destroy());
    });
  });
  const port = await listen(server);
  return { port, release, connected: () => held, close() { for (const socket of sockets) socket.destroy(); server.close(); } };
}

function stopIfInterrupted() {
  for (const process of children) {
    if (process.exitCode === null) process.kill('SIGTERM');
  }
}
process.on('SIGINT',stopIfInterrupted);
process.on('SIGTERM',stopIfInterrupted);

try {
  phase = 'disposable database and console';
  assert.equal(sql("SELECT current_database() WHERE current_user='postgres'",managerUrl),fixtureDatabase);
  sql('CREATE DATABASE ' + database, managerUrl);
  created = true;
  await cmd(shellFile('migration.toml',''),'database','migrate',...dbArgs);
  const consoleUrl = loginRole('console');
  const vaultUrl = loginRole('vault');
  const edgeUrl = loginRole('edge');
  const config = defaultConfig(consoleUrl,issuer);
  await cmd(config,'activate-policy',...dbArgs,'--expected-revision','0','--operator','synthetic-agent-smoke');
  const initialConsole = child(bin,['--config',config,'console'],'initial console');
  const admin = new BrowserSession(origin,issuer,material.ca);
  const member = new BrowserSession(origin,issuer,material.ca);
  await poll(async()=> (await admin.send('/readyz')).code === 200);
  assertSuccess(await admin.authenticate('admin-mfa',{stepUp:true}),200,'OIDC bootstrap with administrator MFA');
  const reviewers = [];
  for (const subject of ['reviewer1','reviewer2']) {
    const reviewer = new BrowserSession(origin,issuer,material.ca);
    assertSuccess(await reviewer.authenticate(subject),200,'OIDC admission for quorum reviewer');
    reviewers.push({ reviewer, subject });
  }
  assertSuccess(await member.authenticate('member-basic'),200,'OIDC admission for operator needs no MFA');
  const user = await member.status();
  assert.equal(user.role,'member');
  assert.equal(user.privileged_until,null);
  const memberId = sql("SELECT user_id FROM custody.console_oidc_links WHERE subject = 'member'");
  const org = sql("SELECT primary_id FROM custody.primary_organizations");
  assert.match(org,/^[0-9a-f-]{36}$/);
  assert.match(memberId,/^[0-9a-f-]{36}$/);
  for (const subject of ['admin','reviewer1','reviewer2']) {
    await cmd(config,'quorum-member',...dbArgs,'--issuer',issuer.href,'--subject',subject,'--operator','synthetic-agent-smoke');
  }
  out('PASS OIDC identities, one ordinary operator and distinct approvers');

  phase = 'private mTLS Vault and Edge, fixture portal';
  issue('intake','DNS:vault.localhost','serverAuth');
  issue('vault-rpc','DNS:vault.sinete.internal,URI:spiffe://sinete/vault','serverAuth,clientAuth');
  issue('console-rpc','DNS:console.sinete.internal,URI:spiffe://sinete/console','serverAuth,clientAuth');
  issue('edge-rpc','DNS:edge.sinete.internal,URI:spiffe://sinete/edge','serverAuth,clientAuth');
  issue('edge-server','DNS:edge.localhost','serverAuth');
  issue('device','URI:urn:sinete:device:'+deviceId,'clientAuth');
  issue('portal-server','DNS:'+portalHost,'serverAuth');
  issue('a1','URI:urn:sinete:test:a1','clientAuth');
  issue('a1-replacement','URI:urn:sinete:test:a1-replacement','clientAuth');
  const approvedFingerprints = new Set(['a1','a1-replacement'].map(name=>hash(run(openssl,['x509','-in',certificate(name+'.pem'),'-outform','DER'],{encoding:null})).toString('hex')));
  portalServer = createServer({
    key:key('portal-server'),cert:pem('portal-server'),ca:material.ca,requestCert:true,rejectUnauthorized:true,
  },(req,res)=>{
    const cert = req.socket.getPeerCertificate();
    if (req.socket.authorized && cert.raw && approvedFingerprints.has(hash(cert.raw).toString('hex'))) {
      if (req.url === '/denied') {
        spoofedDenials++;
        res.writeHead(403,{'x-sinete-auth-result':'assurance-required'}).end();
        return;
      }
      hits++;
      res.end('synthetic portal accepted the A1');
    } else {
      res.writeHead(403).end();
    }
  });
  const upstream = await listen(portalServer);
  const [vault,edge] = runtimeConfigs(org,vaultUrl,edgeUrl,upstream);
  child(bin,['--config',vault,'vault'],'vault');
  await poll(()=>probe(vaultHealth));
  child(bin,['--config',edge,'edge'],'edge');
  await poll(()=>probe(edgeHealth));
  await poll(async()=> (await fetchLocal(new URL('/readyz',intakeOrigin),material.ca)).code===200);
  await stop(initialConsole.instance);
  const consoleRuntime = shellFile('console-runtime.toml',readFileSync(config,'utf8').replace('[console.tls]',`
usage_approval_quorum = 2
approval_vault_endpoint = "https://127.0.0.1:${grpcPort}"
[console.tls]`) + `
[console_services]
ca_file = "${certificate(pki)}"
certificate_file = "${certificate('console-rpc.pem')}"
private_key_file = "${certificate('console-rpc.key')}"
`);
  child(bin,['--config',consoleRuntime,'console'],'approval console');
  await poll(async()=> (await admin.send('/readyz')).code === 200);
  const approvers = [];
  for (const {reviewer,subject} of reviewers) {
    assertSuccess(await reviewer.authenticate(subject,{reauth:true,stepUp:true}),200,'Reviewer confirms MFA before passkey registration');
    approvers.push(await adminCredential(reviewer));
  }
  // A passkey registered through a session does not count toward the quorum
  // until the owner marks it. Each reviewer has registered exactly one passkey
  // here, so the explicit flag for "everything this account holds" is enough.
  for (const subject of ['reviewer1','reviewer2']) {
    await cmd(config,'quorum-member',...dbArgs,'--issuer',issuer.href,'--subject',subject,'--all-passkeys','--operator','synthetic-agent-smoke');
  }
  assertSuccess(await admin.authenticate('admin-mfa',{reauth:true,stepUp:true}),200,'Administrator confirms MFA after restart');
  assert.equal((await admin.status()).role,'admin','Administrator approval lease is active');
  const agentConfig = shellFile('agent.toml',`
console_origin = "${origin}"
console_ca = "${certificate(pki)}"
edge_address = "127.0.0.1:${proxyPort}"
edge_server_name = "edge.localhost"
edge_ca = "${certificate(pki)}"
device_cert = "${certificate('device.pem')}"
device_key = "${certificate('device.key')}"
portal_ca = "${certificate(pki)}"
portal_url = "https://${portalHost}/"
`);

  phase = 'Custody upload and access under active rule';
  const a1 = await importA1(admin,'create','a1');
  assert.ok(approvedFingerprints.has(a1.fingerprint),'Persisted A1 fingerprint matches the independently generated leaf');
  const [rule,draft] = await registerRule(admin,a1,memberId,'provider_session');
  await portalGet(agentConfig,member,'draft-only',false);
  assert.equal(hits,0,'Draft does not connect to the portal');
  await submit(admin,rule,'publish',draft,approvers);
  await portalGet(agentConfig,member,'authorized',true);
  assert.equal(hits,1);
  const firstVersion = { user:memberId, organization:org, certificate:a1.id, version:a1.version_id };
  assertLatestUse(1,firstVersion,'authorized');
  const originDenialConfig = shellFile('denial-agent.toml',readFileSync(agentConfig,'utf8').replace(
    'portal_url = "https://' + portalHost + '/"', 'portal_url = "https://' + portalHost + '/denied"'));
  await portalGet(originDenialConfig,member,'upstream-denial',false);
  assert.equal(spoofedDenials,1,'A valid upstream 403 cannot urge the agent to prompt for MFA');
  assertLatestUse(2,firstVersion,'upstream-denial');
  out('PASS import and publication by actual Vault quorum, use by paired SSO member without MFA');

  phase = 'revocation, optional MFA and version change';
  await submit(admin,rule,'withdraw',draft,approvers);
  await portalGet(agentConfig,member,'withdrawn',false);
  assert.equal(hits,1,'Revocation takes effect on the next use');
  assertSuccess(await admin.send(rule,{method:'POST',json:{
    operation:'set_confirmation',draft_id:draft,current_confirmation:'provider_session',confirmation:'verified_mfa',
  }}),204,'Administrator selects recent MFA for this rule only');
  await submit(admin,rule,'publish',draft,approvers);
  await portalGet(agentConfig,member,'requires-mfa',false);
  assert.equal(hits,1,'MFA-gated rule rejects the same SSO session before confirmation');
  assertSuccess(await member.authenticate('member-mfa',{reauth:true,stepUp:true}),200,'Member confirms own identity through OIDC');
  const confirmed = await member.status();
  assert.equal(confirmed.role,'member');
  assert.equal(confirmed.privileged_until,null);
  await portalGet(agentConfig,member,'confirmed',true);
  assert.equal(hits,2,'A recent user confirmation authorizes the selected rule');
  assertLatestUse(3,firstVersion,'confirmed');
  const replacement = await importA1(admin,'update','a1-replacement',{id:a1.id,version_id:a1.version_id});
  assert.equal(replacement.id,a1.id);
  assert.notEqual(replacement.version_id,a1.version_id);
  await portalGet(agentConfig,member,'replaced',false);
  assert.equal(hits,2,'Replacing the certificate version does not transfer the old permission');
  assert.equal(certificateUses().length,3,'The stale A1 version records no use');
  out('PASS revoked rule, MFA only where specified, and stale A1 version denied');

  phase = 'rule republished for the new A1 version';
  assertSuccess(await admin.authenticate('admin-mfa',{reauth:true,stepUp:true}),200,'Administrator confirms MFA before republishing');
  const [replacementRule,replacementDraft] = await registerRule(admin,replacement,memberId,'provider_session');
  await submit(admin,replacementRule,'publish',replacementDraft,approvers);
  await portalGet(agentConfig,member,'republished',true);
  assert.equal(hits,3,'The rule published for the new version authorizes the replacement A1');
  assertLatestUse(4,{ ...firstVersion, version:replacement.version_id },'republished');
  out('PASS rule republished for the new A1 version by Vault quorum, and use resumes on that version');

  phase = 'device revocation';
  const relay = await heldRelay(proxyPort);
  try {
    const revokedConfig = shellFile('revoked-agent.toml',readFileSync(agentConfig,'utf8').replace(
      'edge_address = "127.0.0.1:' + proxyPort + '"', 'edge_address = "127.0.0.1:' + relay.port + '"'));
    const revokedAgent = await pairAgent(revokedConfig,member,'revoked',certificate('revoked.body'));
    // The agent holds a fresh session and is waiting on the Edge.
    await poll(()=>{
      if (revokedAgent.instance.exitCode !== null) throw new Error('Agent exited before reaching the Edge');
      return relay.connected();
    });
    const devices = await member.send('/devices');
    assertSuccess(devices,200,'Operator opens Computadores');
    const session_id = devices.body.match(/name="session_id" value="([0-9a-f-]+)"/)?.[1];
    valid(session_id,'Revocation form is bound to the current session');
    valid(devices.body.includes(deviceId),'The paired computer is listed');
    const revocation = await member.send('/devices',{method:'POST',form:{action:'revoke',device_id:deviceId,session_id}});
    assertSuccess(revocation,200,'Operator revokes the computer in Computadores');
    valid(revocation.body.includes('Acesso do dispositivo revogado.'),'Console confirms the revocation');
    assert.equal(sql("SELECT count(*) FROM custody.agent_sessions WHERE device_id = " + quote(deviceId) + " AND revoked_at IS NULL"),'0',
      'No session of the computer remains active');
    relay.release();
    const exit = await agentExit(revokedAgent,'revoked');
    assert.notEqual(exit,0,'The agent is refused with the revoked session');
    const failure = revokedAgent.stderr();
    valid(failure.includes('Sinete no longer accepts this device session. Pair this device again.'),
      'The agent reports the invalid session and asks to pair again');
    valid(failure.includes('the Sinete device session is no longer valid'),'The agent ends with the invalid-session error');
    valid(!/HTTP 403/.test(failure) && !failure.includes('Confirm your identity with SSO'),
      'An invalid session is reported apart from a policy denial or an MFA prompt');
  } finally {
    relay.close();
  }
  assert.equal(hits,3,'The revoked session reaches no portal');
  assert.equal(certificateUses().length,4,'The revoked session records no certificate use');
  out('PASS revoked computer refused on the next attempt, reported as an invalid session, with no new use');

  phase = 'ledger verification';
  await cmd(config,'ledger','verify','--database-url-file',consoleUrl,'--disable-tls-for-local-dev');
  const uses = sql("SELECT count(*) FROM public.ledger_entries WHERE position(convert_to('sinete.certificate.used','UTF8') in payload) > 0");
  assert.equal(uses,'4','The ledger contains one certificate-use event for each portal handshake');
  const decoded = certificateUses();
  assert.equal(decoded.length,4,'Every certificate-use payload decodes');
  assert.deepEqual(decoded.map(use=>use.attributes.version_id),[a1.version_id,a1.version_id,a1.version_id,replacement.version_id],
    'Uses name the A1 version in force at each handshake');
  for (const [index,use] of decoded.entries()) {
    for (const field of useFields) valid(use.attributes[field],'Use '+(index+1)+' records '+field);
    assert.equal(use.actor,'user:'+memberId,'Use '+(index+1)+' names the user');
  }
  out('PASS four signed portal sessions naming user, certificate, A1 version, portal, device and rule revision, and verified audit chain');

  phase = 'history page';
  assertSuccess(await admin.authenticate('admin-mfa',{reauth:true,stepUp:true}),200,'Administrator confirms MFA before reading the history');
  const history = await admin.send('/history');
  assertSuccess(history,200,'Administrator opens Histórico');
  valid(history.body.includes('Certificado utilizado'),'The history lists the certificate use');
  valid(history.body.includes(portalHost),'The history names the synthetic portal host');
  valid(history.body.includes('title="' + replacement.version_id + '"'),'The history names the A1 version of the latest use');
  valid(history.body.includes('<code>' + deviceId + '</code>'),'The history names the computer');
  out('PASS administrator history names the portal host, A1 version and computer of the latest use');
} catch (error) {
  const message = error instanceof assert.AssertionError ? error.message.split('\n')[0] : error.code ?? error.message.split('\n')[0];
  console.error('Agent smoke failed at ' + phase + ': ' + message);
  console.error(scriptLog.join(', '));
  const categories = [
    'vault unavailable','not recorded','request not recorded','response not recorded','upstream request failed',
    'cannot mint leaf certificate','change approvals rejected','custody signing key is unavailable','database operation failed',
    'error returned from database','denied for','BadSignature','UnsupportedSignatureAlgorithm','tls handshake',
  ];
  for (const name of ['approval console','vault','edge']) {
    const lines = (diagnosticStreams.get(name)?.() ?? '').split('\n');
    console.error(name, categories.filter(category=>lines.some(line=>line.includes(category))).join(', '));
  }
  process.exitCode = 1;
} finally {
  await Promise.allSettled(Array.from(children,stop));
  if (portalServer) await new Promise(resolve=>portalServer.close(resolve));
  await new Promise(resolve=>idp.close(resolve));
  if (created) sql('DROP DATABASE ' + database + ' WITH (FORCE)', managerUrl);
  for (const role of roles) sql('DROP ROLE ' + role,managerUrl);
  rmSync(scratch,{recursive:true,force:true});
}
