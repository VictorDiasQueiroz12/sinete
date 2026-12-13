// The local Custody qualification lane. The relays model a ClusterIP's
// endpoint membership and a broken DB connection, not Kubernetes convergence.
// They never terminate TLS or parse requests.
import { spawn } from 'node:child_process';
import { constants, createHash, randomBytes, verify, X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { connect, createServer } from 'node:net';
import { createInterface } from 'node:readline';

export async function startService() {
  let targets = [];
  let next = 0;
  const counts = new Map();
  const sockets = new Set();
  const server = createServer(socket => {
    socket.on('error', () => socket.destroy());
    if (!targets.length) return socket.destroy();
    const port = targets[next++ % targets.length];
    counts.set(port, (counts.get(port) ?? 0) + 1);
    const upstream = connect(port, '127.0.0.1');
    sockets.add(socket);
    upstream.on('error', () => socket.destroy());
    socket.on('close', () => { sockets.delete(socket); upstream.destroy(); });
    socket.pipe(upstream).pipe(socket);
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return {
    port: server.address().port,
    connections: port => counts.get(port) ?? 0,
    route(...ports) { targets = ports; next = 0; },
    disconnect() {
      targets = [];
      for (const socket of sockets) socket.destroy();
    },
    close() { this.disconnect(); server.close(); },
  };
}

const sha256 = bytes => createHash('sha256').update(bytes).digest();
const program = {
  path: 'fixture/native-signing-baseline',
  sha256: sha256('synthetic program').toString('hex'),
  publisher: 'Synthetic fixture',
};
const sampleMs = 2;

async function sampleLedgerWait({ psqlOptions, poll }, exercise) {
  const { args, env } = psqlOptions();
  const sampler = spawn('psql', args, { env, stdio: ['pipe', 'pipe', 'pipe'] });
  const exit = once(sampler, 'close');
  // Restrict to the exact top-level head-lock statement, rather than lumping
  // the request, grant, budget, and ledger lock waits together.
  const samples = [];
  const lines = createInterface({ input: sampler.stdout });
  lines.on('line', line => {
    const match = /^wait:(\d+)$/.exec(line);
    if (match) samples.push({ at: performance.now(), waiting: Number(match[1]) });
  });
  sampler.stderr.resume();
  sampler.stdin.on('error', () => {}); // An early psql exit is detected below.
  sampler.stdin.end(`SELECT 'wait:' || count(*) FROM pg_stat_activity
    WHERE datname = current_database() AND state = 'active' AND wait_event_type = 'Lock'
      AND query = 'SELECT seq, hash FROM custody.ledger_lock_head()'
    \\watch ${sampleMs / 1000}\n`);
  try {
    await poll(() => {
      if (sampler.exitCode !== null) throw new Error('ledger wait sampler exited before sampling');
      return samples.length > 0;
    });
    const started = performance.now();
    const result = await exercise();
    const finished = performance.now();
    const during = samples.filter(({ at }) => at >= started && at <= finished);
    return {
      ...result, elapsed_ms: finished - started, ledger_samples: during.length,
      ledger_waiter_samples: during.reduce((total, sample) => total + sample.waiting, 0),
    };
  } finally {
    sampler.kill('SIGTERM');
    await exit;
    lines.close();
  }
}

export async function qualifyNativeReplicas(lab) {
  const {
    phase, out, status, same, check, poll, sql, clients, route, startVault, stopVault, dbServices, pgPort, replicas,
    ready, live, browserProbe, nativeCertificates, startConsole, stopConsole, consoleReady, ledgerVerify, ledgerEvents,
    nativeSign, upgrade, counts,
  } = lab;
  const main = clients[0];
  const leaf = new X509Certificate(Buffer.from(main.selected.chain[0], 'base64'));
  const audited = () => new Map(ledgerEvents().map(event => [event.seq, event]));
  const list = async label => {
    const selected = await nativeCertificates(main.client, true, 1, label);
    same(selected.id, main.selected.id, label + ': existing grant and certificate version stayed valid');
  };
  const sign = async (client = main) => {
    const message = randomBytes(32);
    const digest = sha256(message);
    const start = performance.now();
    const response = await nativeSign(client, digest, program);
    return { response, message, digest, device: client.client.device, elapsed: performance.now() - start };
  };
  const verifyReceipt = ({ response, message, digest, device }, events, label) => {
    status(response, 200, label);
    const signed = JSON.parse(response.body);
    check(verify('sha256', message, {
      key: leaf.publicKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: constants.RSA_PSS_SALTLEN_DIGEST,
    }, Buffer.from(signed.signature, 'base64url')), label + ': signature verifies');
    const event = events.get(signed.ledger_seq);
    check(event?.attributes.device === device && event.attributes.digest_sha256 === sha256(digest).toString('hex'),
      label + ': receipt names the matching committed native use');
    events.delete(signed.ledger_seq);
  };
  const signed = async label => verifyReceipt(await sign(), audited(), label);
  const refused = (result, code, label) => {
    status(result.response, code, label);
    check(!result.response.body.includes('"signature"') && !result.response.body.includes('"ledger_seq"'),
      label + ': no signature or receipt');
  };

  phase('expand and roll');
  route(0);
  await signed('baseline signature on Vault A');
  if (upgrade) {
    const before = sql('SELECT revision FROM custody.sso_policy WHERE singleton');
    const finishLogin = await upgrade.beginLogin();
    await upgrade.migrate();
    await signed('old Vault on expanded schema');
    status(await browserProbe(), 200, 'old Console reads existing session on expanded schema');
    await stopVault(1);
    await startVault(1);
    route(1);
    status(await finishLogin(), 200, 'a pending SSO login started on the old Vault finishes on the new Vault');
    await list('new Vault with old Console');
    await signed('new Vault with old Console');
    await stopVault(0);
    await startVault(0);
    const started = performance.now();
    await stopConsole();
    status(await browserProbe(), 502, 'recreating the only Console interrupts pages');
    await signed('native API while Console is down');
    startConsole(upgrade.binary);
    await consoleReady();
    status(await browserProbe(), 200, 'same browser session after Console recreation');
    const transitionMs = Math.round(performance.now() - started);
    await list('same paired device after upgrade');
    await signed('same device and grant after upgrade');
    same(sql('SELECT revision FROM custody.sso_policy WHERE singleton'), before, 'policy revision was not reactivated');
    out('PASS expand and roll: no readmission, re-pairing or retries for sampled native calls;'
      + ` Console 502 during recreation (${transitionMs} ms from stopping to an observed browser success)`);
  }

  phase('readiness, endpoint removal and recovery');
  // Before endpoint convergence the proxy can forward to a live but unready
  // Vault. The healthy peer is deliberately still selectable for the next call.
  dbServices[0].disconnect();
  await ready(replicas[0].health, 503);
  await ready(replicas[1].health);
  route(0, 1);
  const before = audited().size;
  const routed = counts();
  const stale = await sign();
  same(counts().map((n, i) => n - routed[i]), [1, 0], 'gateway did not retry the POST on the healthy Vault');
  refused(stale, 503, 'unready Vault still in service propagates 503');
  same(audited().size, before, 'request on unready replica adds no native use');
  route(1);
  await signed('a fresh connection to the healthy Vault succeeds');
  await stopVault(0);
  route(0, 1);
  refused(await sign(), 502, 'stale endpoint for a removed listener returns 502');
  route(1);
  await list('only Vault B is left');
  await signed('after removing Vault A from service');
  out('PASS stale endpoint: unready 503, stopped 502, no request replay; surviving Vault lists and signs with audit');

  phase('shared PostgreSQL outage');
  const beforeOutage = audited().size;
  dbServices[1].disconnect();
  dbServices[2].disconnect();
  await ready(replicas[1].health, 503);
  same(await live(1), 200, 'the Vault stays live while the database is unreachable');
  await consoleReady(503);
  refused(await sign(), 503, 'while PostgreSQL is unreachable and the endpoint is still published');
  const pages = await browserProbe();
  status(pages, 503, 'existing browser session cannot be read during the database outage');
  route(); // Simulate removal of the last ready Vault endpoint.
  refused(await sign(), 502, 'no ready Vault endpoints');
  same(audited().size, beforeOutage, 'the outage adds no native use');
  const recovered = performance.now();
  dbServices[1].route(pgPort);
  dbServices[2].route(pgPort);
  await ready(replicas[1].health);
  route(1);
  await consoleReady();
  status(await browserProbe(), 200, 'old browser session survives database recovery');
  await list('same device after database recovery');
  await signed('same device signs after database recovery');
  out(`PASS DB unreachable: native 503 before endpoint removal, 502 after, Console ${pages.code}; healed in ${
    Math.round(performance.now() - recovered)} ms in the lab, no process restart`);

  phase('audit commit failure and interruption');
  // A deferred constraint trigger fires at COMMIT, after the signature was
  // computed and after the ledger append statement ran. This fixture can only
  // delay or roll back; it never suppresses an audit write and lets it commit.
  const fault = body => sql(`
    CREATE OR REPLACE FUNCTION smoke_commit_fault() RETURNS trigger LANGUAGE plpgsql AS
    $$ BEGIN ${body} RETURN NEW; END $$`);
  fault("RAISE EXCEPTION 'synthetic deferred commit failure';");
  sql(`CREATE CONSTRAINT TRIGGER smoke_commit_fault AFTER INSERT ON public.ledger_entries
    DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
    WHEN (position(convert_to('sinete.certificate.used_native','UTF8') in NEW.payload) > 0)
    EXECUTE FUNCTION smoke_commit_fault()`);
  const head = () => sql("SELECT seq || ':' || encode(hash,'hex') FROM public.ledger_head WHERE chain='main'");
  const beforeFault = head();
  try {
    refused(await sign(), 503, 'deferred audit commit error');
    same(head(), beforeFault, 'failed COMMIT rolls back the ledger head');
    fault("PERFORM pg_sleep(15); RAISE EXCEPTION 'synthetic interrupted commit deadline';");
    const interrupted = sign().then(value => ({ value }), error => ({ error }));
    const pid = await poll(() => sql(`SELECT pid FROM pg_stat_activity WHERE datname = current_database()
      AND usename = current_database() || '_vault' AND state = 'active' AND query = 'COMMIT' AND wait_event = 'PgSleep'`));
    check(/^\d+$/.test(pid), 'exactly one fixture backend is in deferred COMMIT');
    same(sql(`SELECT pg_terminate_backend(${pid}, 5000)`), 't', 'terminate the fixture backend blocked at COMMIT');
    const { value, error } = await interrupted;
    if (error) throw error;
    refused(value, 503, 'interrupted audit commit');
    same(head(), beforeFault, 'interrupted COMMIT rolls back the ledger head');
  } finally {
    sql('DROP TRIGGER smoke_commit_fault ON public.ledger_entries; DROP FUNCTION smoke_commit_fault()');
  }
  await signed('signing after commit faults are removed');
  out('PASS audit: commit error and interrupted COMMIT returned 503 without signature or receipt');

  phase('one- and two-replica signing baseline');
  const load = async count => {
    const before = audited();
    const routedBefore = counts();
    const { elapsed_ms, results, ledger_samples, ledger_waiter_samples } = await sampleLedgerWait(lab, async () => ({
      // Six attempts per device. One outstanding request per device avoids
      // deliberately serializing the load on the device's budget row.
      results: (await Promise.all(clients.map(async client => {
        const results = [];
        for (let i = 0; i < 6; i++) {
          try {
            results.push(await sign(client));
          } catch (error) {
            results.push({ error: error.code ?? 'transport' });
          }
        }
        return results;
      }))).flat(),
    }));
    const latencies = results.filter(item => item.elapsed !== undefined).map(item => item.elapsed).sort((a, b) => a - b);
    const percentile = p => latencies.length ? Math.round(latencies[Math.ceil(p * latencies.length) - 1] * 10) / 10 : null;
    const errors = {};
    const fresh = audited();
    for (const seq of before.keys()) fresh.delete(seq);
    for (const result of results) {
      if (result.response?.code === 200) verifyReceipt(result, fresh, 'load sample');
      else {
        const reason = result.response?.code ?? result.error;
        errors[reason] = (errors[reason] ?? 0) + 1;
      }
    }
    const perReplica = counts().map((n, i) => n - routedBefore[i]);
    out('BASELINE ' + JSON.stringify({
      replicas: count, attempts: results.length, elapsed_ms: Math.round(elapsed_ms),
      requests_per_second: Math.round(results.length * 10000 / elapsed_ms) / 10,
      p50_ms: percentile(0.5), p95_ms: percentile(0.95), errors, connections_per_replica: perReplica,
      ledger_samples, ledger_waiter_samples, estimated_ledger_wait_ms: ledger_waiter_samples * sampleMs,
    }));
    check(ledger_samples > 0, 'the ledger wait sampler covered the signing window');
    same(fresh.size, 0, 'every committed native use in a healthy load round was returned to the caller');
    same(errors, {}, 'healthy signing load is below policy budgets');
    same(perReplica.filter(n => n > 0).length, count, 'load reached the expected number of Vault replicas');
  };
  await signed('warm one replica');
  await load(1);
  dbServices[0].route(pgPort);
  await startVault(0);
  route(0);
  await signed('warm returning replica');
  route(0, 1);
  await load(2);
  await ledgerVerify();
  out('PASS full audit chain verifies after both load rounds and fault recovery');
}
