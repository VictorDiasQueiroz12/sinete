// Provision only a newly created namespace in an explicitly named local kind
// context. Test Secret values are passed through stdin, never command arguments.
import assert from 'node:assert/strict';
import { execFile, execFileSync, spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { promisify } from 'node:util';

const exec = promisify(execFile);
const postgresImage = 'postgres:18@sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328';
const idpImage = 'node:22.22.1-bookworm-slim@sha256:4f77a690f2f8946ab16fe1e791a3ac0667ae1c3575c3e4d0d4589e9ed5bfaf3d';
const component = 'app.kubernetes.io/component';
const instance = 'app.kubernetes.io/instance';
const roleName = kind => `smoke_${kind}`;
const service = kind => `lab-custody-${kind}`;
// Keep these paired with the loopback mapping in deploy/helm/sinete-custody/ci/kind.yaml.
const browserNodePort = 30443;
const browserPort = 18443;
const podReady = pod => !pod.metadata.deletionTimestamp
  && pod.status?.conditions?.some(item => item.type === 'Ready' && item.status === 'True');
const auth = 'local all all trust\nhostssl all all all scram-sha-256\n';

export async function waitFor(label, test, timeout = 120000) {
  const deadline = performance.now() + timeout;
  do {
    const value = await test();
    if (value) return value;
    await sleep(250);
  } while (performance.now() < deadline);
  throw new Error(`Timed out waiting for ${label}`);
}

export function createKubeLab({ context, namespace, image, repository, scratch, serviceHost, origin, issuer,
  file, oidcPolicy, pack, kekFile, kekId, appId, portalHost, operator }) {
  assert.match(context, /^kind-sinete-[a-z0-9-]+$/);
  assert.match(namespace, /^sinete-smoke-[0-9a-f]{10}$/);
  const kc = ['--context', context, '--namespace', namespace, '--request-timeout=20s'];
  const run = (args, options = {}) => execFileSync('kubectl', [...kc, ...args], {
    stdio: ['pipe', 'pipe', 'pipe'], encoding: 'utf8', timeout: 30000, ...options,
  }).trim();
  const asyncRun = async (...args) => (await exec('kubectl', [...kc, ...args], { timeout: 150000 })).stdout.trim();
  const json = async (...args) => JSON.parse(await asyncRun(...args, '-o', 'json'));
  const create = (...items) => run(['create', '-f', '-'], { input: JSON.stringify({ apiVersion: 'v1', kind: 'List', items }) });
  const get = (kind, name) => json('get', kind, name);
  const meta = name => ({ name, namespace });
  const pods = kind => json('get', 'pods', '-l', `${instance}=lab,${component}=${kind}`).then(result => result.items);
  const endpoints = kind => json('get', 'endpointslice', '-l', `kubernetes.io/service-name=${service(kind)}`)
    .then(result => result.items.flatMap(slice => slice.endpoints ?? []));
  const rollStatus = kind => asyncRun('rollout', 'status', 'deployment/' + service(kind), '--timeout=120s');
  const deletePod = (name, ...args) => asyncRun('delete', 'pod', name, '--wait=false', ...args);
  const sql = statement => run(['exec', '-i', 'postgres', '--', 'psql', '-XqAtw', '-v', 'ON_ERROR_STOP=1', '-U', 'sinete', '-d', 'sinete'],
    { input: statement + ';\n' });
  const getReady = kind => pods(kind).then(items => items.filter(podReady));
  const forwards = new Set();
  let created = false;
  async function forward(name, remote) {
    const child = spawn('kubectl', [...kc.slice(0, -1), 'port-forward', '--address=127.0.0.1', `pod/${name}`, `:${remote}`],
      { stdio: ['ignore', 'pipe', 'pipe'] });
    forwards.add(child);
    try {
      const port = await new Promise((resolve, reject) => {
        let stdout = '';
        const timer = setTimeout(() => reject(new Error('Port forward timed out for ' + name)), 15000);
        child.on('error', error => { clearTimeout(timer); reject(error); });
        child.once('exit', () => { clearTimeout(timer); reject(new Error('Port forward exited for ' + name)); });
        child.stderr.resume();
        child.stdout.on('data', bytes => {
          stdout = (stdout + bytes.toString()).slice(-1024);
          const match = /Forwarding from 127\.0\.0\.1:(\d+) ->/.exec(stdout);
          if (match) { clearTimeout(timer); resolve(Number(match[1])); }
        });
      });
      return { port, stop() { child.kill(); forwards.delete(child); } };
    } catch (error) {
      child.kill();
      forwards.delete(child);
      throw error;
    }
  }
  const read = path => readFileSync(path);
  const ca = read(file('ca.pem'));
  const tls = name => ({ 'tls.crt': read(file(name + '.pem')), 'tls.key': read(file(name + '.key')) });
  const secret = (name, data) => ({ apiVersion: 'v1', kind: 'Secret', metadata: meta(name),
    data: Object.fromEntries(Object.entries(data).map(([k, value]) => [k, Buffer.from(value).toString('base64')])) });
  const config = (name, data) => ({ apiVersion: 'v1', kind: 'ConfigMap', metadata: meta(name), data });
  const labels = name => ({ 'sinete.test/fixture': name });
  const pod = (name, container, volumes, securityContext) => ({
    apiVersion: 'v1', kind: 'Pod', metadata: { ...meta(name), labels: labels(name) },
    spec: { automountServiceAccountToken: false, securityContext, containers: [{ name, ...container }], volumes },
  });
  const svc = (name, port) => ({
    apiVersion: 'v1', kind: 'Service', metadata: meta(name),
    spec: { selector: labels(name), ports: [{ port, targetPort: port }] },
  });
  const ingress = (name, port, components) => ({
    apiVersion: 'networking.k8s.io/v1', kind: 'NetworkPolicy', metadata: meta(name),
    spec: {
      podSelector: { matchLabels: labels(name) }, policyTypes: ['Ingress'],
      ingress: [{ from: [{ podSelector: { matchExpressions: [{ key: component, operator: 'In', values: components }] } }],
        ports: [{ protocol: 'TCP', port }] }],
    },
  });
  const values = join(scratch, 'helm.json');
  const chart = join(repository, 'deploy', 'helm', 'sinete-custody');
  const helm = async (release, ...args) => exec('helm', ['--kube-context', context, '-n', namespace,
    'upgrade', '--install', release, chart, '--reset-values', '-f', values, '--timeout=3m', ...args], { timeout: 200000 });
  const dbUrl = (user, password) => `postgresql://${user}:${password}@${serviceHost('postgres')}:5432/sinete`;

  async function install() {
    const kubecfg = JSON.parse(run(['config', 'view', '--minify', '-o', 'json']));
    assert.match(kubecfg.clusters[0]?.cluster?.server ?? '', /^https:\/\/127\.0\.0\.1:\d+$/,
      'the kind API must be on loopback');
    run(['create', 'namespace', namespace]);
    created = true;
    const ownerPassword = randomBytes(24).toString('hex');
    const passwords = Object.fromEntries(['console', 'vault', 'edge'].map(kind => [kind, randomBytes(24).toString('hex')]));
    const roleSecrets = Object.entries(passwords).map(([kind, password]) =>
      secret(`sinete-custody-${kind}-db`, { url: dbUrl(roleName(kind), password) }));
    const mounts = name => ({ name, mountPath: '/' + name, readOnly: true });
    const tlsVolume = name => ({ name: 'tls', secret: { secretName: name, defaultMode: 0o440 } });
    const server = `
      import { readFileSync } from 'node:fs';
      import { oidcFixture } from './oidc-fixture.mjs';
      oidcFixture({ cert: readFileSync('/tls/tls.crt'), key: readFileSync('/tls/tls.key') },
        () => new URL(process.argv[2]), process.argv[3]).listen(8443, '0.0.0.0');`;
    create(
      secret('postgres-tls', { ...tls('postgres'), password: ownerPassword }),
      secret('idp-tls', tls('idp')),
      config('idp-script', { 'server.mjs': server,
        'oidc-fixture.mjs': read(join(repository, 'crates', 'sinete-agent', 'tests', 'oidc-fixture.mjs')).toString() }),
      ingress('idp', 8443, ['vault', 'bootstrap', 'policy']),
      ingress('postgres', 5432, ['console', 'vault', 'edge', 'migration', 'bootstrap', 'policy']),
      pod('postgres', {
        image: postgresImage,
        env: [{ name: 'POSTGRES_USER', value: 'sinete' }, { name: 'POSTGRES_DB', value: 'sinete' },
          { name: 'POSTGRES_PASSWORD', valueFrom: { secretKeyRef: { name: 'postgres-tls', key: 'password' } } },
          { name: 'PGDATA', value: '/pg/data' }],
        args: ['postgres', '-c', 'ssl=on', '-c', 'ssl_cert_file=/tls/tls.crt', '-c', 'ssl_key_file=/tls/tls.key'],
        readinessProbe: { tcpSocket: { port: 5432 }, periodSeconds: 2 },
        volumeMounts: [mounts('tls'), { name: 'pg', mountPath: '/pg' }],
      }, [tlsVolume('postgres-tls'), { name: 'pg', emptyDir: {} }], { fsGroup: 999 }),
      pod('idp', {
        image: idpImage, args: ['/script/server.mjs', issuer.href, origin],
        readinessProbe: { tcpSocket: { port: 8443 }, periodSeconds: 2 },
        volumeMounts: [mounts('tls'), mounts('script')],
      }, [tlsVolume('idp-tls'), { name: 'script', configMap: { name: 'idp-script' } }],
      { runAsUser: 1000, runAsGroup: 1000, fsGroup: 1000 }),
      svc('postgres', 5432), svc('idp', 8443),
      ...roleSecrets,
      secret('sinete-custody-migration-db', { url: dbUrl('sinete', ownerPassword) }),
      secret('smoke-postgres-ca', { 'ca.crt': ca }),
      secret('smoke-oidc-ca', { 'ca.crt': ca }),
      secret('sinete-custody-oidc', { 'oidc.toml': read(oidcPolicy) }),
      secret('sinete-custody-public-tls', tls('public')),
      secret('sinete-custody-console-ca', { 'ca.crt': ca }),
      secret('sinete-custody-gateway-vault-client', { ...tls('gateway-client'), 'ca.crt': ca }),
      secret('sinete-custody-console-tls', tls('console-server')),
      secret('sinete-custody-console-vault-client', { ...tls('console-client'), 'ca.crt': ca }),
      secret('sinete-custody-vault-tls', tls('vault-custody')),
      secret('sinete-custody-vault-client-ca', { 'ca.crt': ca }),
      secret('sinete-custody-vault-kek', { key: read(kekFile) }),
      secret('sinete-custody-vault-grpc-tls', { ...tls('vault-rpc'), 'ca.crt': ca }),
      secret('sinete-custody-console-grpc-identity', { ...tls('console-rpc'), 'ca.crt': ca }),
      secret('sinete-custody-edge-grpc-identity', { ...tls('edge-rpc'), 'ca.crt': ca }),
      secret('sinete-custody-edge-listener-tls', tls('edge-listener')),
      secret('sinete-custody-edge-device-ca', { 'ca.crt': read(file('device-ca.pem')) }),
      secret('sinete-custody-vault-device-ca', { 'ca.crt': read(file('device-ca.pem')), 'ca.key': read(file('device-ca.key')) }),
      secret('sinete-custody-vault-discovery', { 'edge-ca.crt': ca, 'portal-ca.crt': read(file('portal-ca.pem')) }),
      secret('sinete-custody-edge-proxy-ca', { 'ca.crt': read(file('portal-ca.pem')), 'ca.key': read(file('portal-ca.key')) }),
      config('smoke-pack', { 'pack.toml': read(pack).toString() }),
    );
    await asyncRun('wait', '--for=condition=Ready', 'pod/postgres', 'pod/idp', '--timeout=120s');
    // This probe must time out from a forbidden Pod against an existing IP.
    // It would succeed on kind's default CNI with no NetworkPolicy enforcement.
    const postgresIp = (await get('pod', 'postgres')).status.podIP;
    await asyncRun('exec', 'idp', '--', 'node', '-e', `
      const s = require('node:net').connect(5432, process.argv[1]);
      s.on('connect', () => process.exit(2));
      s.on('error', () => process.exit(3));
      setTimeout(() => s.destroy(), 1500);`, postgresIp);
    console.log('PASS the CNI blocked an unauthorized fixture Pod from reaching PostgreSQL');
    writeFileSync(values, JSON.stringify({
      image: { reference: image, pullPolicy: 'Never' },
      publicHost: new URL(origin).hostname, vault: { kekId },
      unsafe: { privateIdpAddresses: true },
      postgres: { podSelector: labels('postgres') },
      networkPolicy: { oidcEgress: [{ namespace, podSelector: labels('idp'), ports: [8443] }],
        portalEgress: [{ cidrs: ['192.0.2.1/32'], ports: [443] }] },
      agent: { enabled: true, appPackConfigMap: 'smoke-pack', packRevision: 'fixture', applications: [appId],
        portalUrl: 'https://' + portalHost + '/' },
      secrets: { postgresCa: 'smoke-postgres-ca', oidcCa: 'smoke-oidc-ca' },
      policy: { operator, initialAdminSubject: 'admin' },
    }), { mode: 0o600 });
    await helm('schema', '--set', 'stage=migration', '--wait', '--wait-for-jobs');
    sql(Object.entries(passwords).map(([kind, password]) =>
      `CREATE ROLE ${roleName(kind)} LOGIN PASSWORD '${password}' IN ROLE sinete_${kind}`).join(';\n'));
    await helm('policy', '--set', 'stage=bootstrap', '--wait', '--wait-for-jobs');
    await helm('lab', '--set', 'stage=runtime');
    // Leave the chart's Services unchanged. Only the fixture needs a stable
    // host-to-gateway path: a dead kubectl tunnel must not look like a Console outage.
    const gateway = (await get('service', service('gateway'))).spec;
    const https = gateway.ports.find(port => port.name === 'https');
    assert.equal(https?.port, 443, 'the chart Gateway Service exposes HTTPS');
    create({ apiVersion: 'v1', kind: 'Service', metadata: meta('browser-gateway'),
      spec: { type: 'NodePort', externalTrafficPolicy: gateway.externalTrafficPolicy,
        selector: gateway.selector, ports: [{ ...https, nodePort: browserNodePort }] } });
    await Promise.all(['vault', 'console', 'gateway', 'edge'].map(rollStatus));
  }
  async function adminGroup() {
    const job = await get('job', 'policy-custody-bootstrap-1');
    const template = job.spec.template;
    template.metadata = { labels: { [component]: 'bootstrap', [instance]: 'policy',
      'app.kubernetes.io/name': 'sinete-custody' } };
    const args = template.spec.containers[0].args;
    args[2] = 'quorum-member';
    args.splice(args.findIndex(arg => arg.startsWith('--initial-admin-subject=')), 1,
      '--issuer', issuer.href, '--subject', 'admin');
    create({ apiVersion: 'batch/v1', kind: 'Job', metadata: meta('smoke-quorum-admin'),
      spec: { backoffLimit: 0, activeDeadlineSeconds: 90, template } });
    await asyncRun('wait', '--for=condition=complete', 'job/smoke-quorum-admin', '--timeout=90s');
  }

  // Only the fixture database changes. Returning to the TLS-only HBA lets
  // the same Pods and connection pools recover without an app restart.
  async function hba(contents) {
    const loaded = sql('SELECT pg_conf_load_time()');
    run(['exec', '-i', 'postgres', '--', 'sh', '-ec', 'cat > "$PGDATA/smoke-hba"; cat "$PGDATA/smoke-hba" > "$PGDATA/pg_hba.conf"'],
      { input: contents });
    assert.equal(sql('SELECT pg_reload_conf()'), 't');
    await waitFor('PostgreSQL to load the HBA', () => sql('SELECT pg_conf_load_time()') !== loaded, 5000);
    assert.equal(sql('SELECT count(*) FROM pg_hba_file_rules WHERE error IS NOT NULL'), '0');
  }
  async function cutDatabase(ip) {
    if (ip) {
      assert.match(ip, /^\d+\.\d+\.\d+\.\d+$/);
      assert.notEqual(sql(`SELECT count(*) FROM pg_stat_activity WHERE client_addr = '${ip}' AND usename = '${roleName('vault')}'`), '0',
        'PostgreSQL sees the selected Vault Pod IP');
    }
    const source = ip ? ip + '/32' : 'all';
    await hba(`hostssl sinete all ${source} reject\n` + auth);
    const filter = ip ? `AND client_addr = '${ip}'` : '';
    sql(`SELECT pg_terminate_backend(pid, 5000) FROM pg_stat_activity
      WHERE datname='sinete' AND client_addr IS NOT NULL ${filter}`);
  }

  return {
    install, forward, browserPort, sql, pods, endpoints, getReady, rollStatus, deletePod, cutDatabase, adminGroup,
    restoreDatabase: () => hba(auth),
    rolloutConsole: (replicas, revision) => helm('lab', '--set', `console.replicas=${replicas}`,
      '--set-string', `console.secretRevision=${revision}`),
    upstreamConnections: async name => {
      // IPv4 kind: /proc sees the original ClusterIP before DNAT. Ports and
      // source socket identities are observed, never TLS contents.
      const text = await asyncRun('exec', name, '--', 'cat', '/proc/net/tcp');
      return text.split('\n').map(line => line.trim().split(/\s+/))
        .filter(fields => fields[2]?.endsWith(':1D15') && fields[3] === '01') // 7445, ESTABLISHED
        .map(fields => fields[1]).sort();
    },
    verify: async () => {
      const [console] = await getReady('console');
      return asyncRun('exec', console.metadata.name, '--', '/usr/local/bin/sinete', 'ledger', 'verify',
        '--database-url-file', '/run/secrets/sinete/db/url', '--database-ca-file', '/run/secrets/sinete/db/ca.crt');
    },
    diagnostics: async redact => {
      for (const args of [['get', 'pod,job', '-o', 'wide'], ['get', 'events', '--field-selector=type=Warning']]) {
        try { console.error(redact(await asyncRun(...args))); } catch { /* namespace may not exist */ }
      }
      for (const name of ['postgres', 'idp', 'job/schema-custody-migrate-1', 'job/policy-custody-bootstrap-1',
        'job/smoke-quorum-admin', 'deployment/lab-custody-vault', 'deployment/lab-custody-console',
        'deployment/lab-custody-edge', 'deployment/lab-custody-gateway']) {
        try { console.error(name + ':\n' + redact(await asyncRun('logs', name, '--tail=8'))); } catch { /* resource may not exist */ }
      }
    },
    async close() {
      for (const child of forwards) child.kill();
      if (created) await asyncRun('delete', 'namespace', namespace, '--wait=false');
    },
  };
}
