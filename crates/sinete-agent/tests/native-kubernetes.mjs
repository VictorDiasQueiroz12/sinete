// Real Helm qualification. Poll Pod and EndpointSlice state independently of
// the HTTPS client. Evidence contains timings/statuses only, not credentials,
// signatures, digests, or audit payloads.
import { constants, createHash, randomBytes, verify, X509Certificate } from 'node:crypto';
import { appendFileSync } from 'node:fs';
import { setTimeout as sleep } from 'node:timers/promises';
import { waitFor } from './kube-fixture.mjs';

const sha = bytes => createHash('sha256').update(bytes).digest();
const program = { path: 'fixture/kubernetes', sha256: sha('synthetic program').toString('hex'), publisher: 'Synthetic fixture' };
const name = pod => pod.metadata.name;
const expectedTransport = new Set(['ECONNREFUSED', 'ECONNRESET', 'ETIMEDOUT', 'EPIPE']);
const readyNames = endpoints => endpoints
  .filter(endpoint => endpoint.conditions?.ready && !endpoint.conditions.terminating)
  .map(endpoint => endpoint.targetRef?.name ?? endpoint.pod).sort();

function evidence(event) {
  const line = JSON.stringify(event);
  if (process.env.SINETE_KUBE_EVIDENCE) appendFileSync(process.env.SINETE_KUBE_EVIDENCE, line + '\n', { mode: 0o600 });
  if (event.kind === 'summary' || event.kind === 'mark') console.log('KUBE ' + line);
}

async function experiment(cluster, scenario, component, work) {
  const began = performance.now();
  const at = () => Math.round(performance.now() - began);
  const emit = (kind, fields) => evidence({ scenario, kind, at_ms: at(), ...fields });
  let active = true;
  let last;
  const snapshots = [];
  const observe = async () => {
    const [pods, endpoints] = await Promise.all([cluster.pods(component), cluster.endpoints(component)]);
    const row = {
      pods: pods.map(pod => ({
        name: name(pod), revision: pod.metadata.annotations?.['sinete.io/secret-revision'],
        ready: pod.status?.conditions?.find(c => c.type === 'Ready')?.status ?? 'Unknown',
        terminating: Boolean(pod.metadata.deletionTimestamp),
        restarts: pod.status?.containerStatuses?.reduce((count, entry) => count + entry.restartCount, 0) ?? 0,
      })).sort((a, b) => a.name.localeCompare(b.name)),
      endpoints: endpoints.map(endpoint => ({ pod: endpoint.targetRef?.name, conditions: endpoint.conditions }))
        .sort((a, b) => a.pod.localeCompare(b.pod)),
    };
    const key = JSON.stringify(row);
    if (last !== key) {
      last = key;
      snapshots.push({ ...row, at_ms: at() });
      emit('endpoints', row);
    }
    return readyNames(endpoints);
  };
  await observe();
  // Attach a handler before running the fault so a failed observation cannot
  // turn into an unhandled rejection from a sibling task.
  const watcher = (async () => {
    while (active) {
      await sleep(250);
      if (active) await observe();
    }
  })().then(() => null, error => error);
  try {
    await work({ emit, at, snapshots, observe });
    await observe();
  } finally {
    active = false;
    const error = await watcher;
    if (error) throw error;
  }
}

function sampler(tick, pause = 1250) {
  let active = true;
  const results = [];
  const completed = (async () => {
    while (active) {
      const before = performance.now();
      results.push(await tick());
      if (active) await sleep(Math.max(0, pause - (performance.now() - before)));
    }
  })().then(() => null, error => error);
  return async () => {
    active = false;
    const error = await completed;
    if (error) throw error;
    return results;
  };
}

async function attempt(call, at, emit, path, connection) {
  const started = at();
  let result;
  try {
    const response = await call();
    result = { status: response.code, response };
  } catch (error) {
    if (!expectedTransport.has(error.code)) throw error;
    result = { status: error.code };
  }
  const ended = at();
  emit('request', { path, connection, started_ms: started, elapsed_ms: ended - started, status: result.status });
  return { ...result, started_ms: started, ended_ms: ended };
}

export function summarizeFaultFailures(requests, withdrawalObservedMs) {
  const failures = requests.filter(sample => sample.status !== 200).sort((a, b) => a.ended_ms - b.ended_ms);
  return {
    first_non_success_ms: failures[0]?.ended_ms ?? null,
    last_non_success_ms: failures.at(-1)?.ended_ms ?? null,
    // Include requests that were already in flight when we observed withdrawal.
    non_success_after_withdrawal: failures.filter(sample => sample.ended_ms >= withdrawalObservedMs).length,
  };
}

export async function qualifyKube(lab) {
  const { cluster, check, same, phase, nativeSign, list, ledgerEvents, memberSession, pairingPage,
    pairAndRelease, selected, main, warmGateway, warmPort } = lab;
  const leaf = new X509Certificate(Buffer.from(selected.chain[0], 'base64'));
  const signed = async (port, at, emit, connection) => {
    const message = randomBytes(32);
    const digest = sha(message);
    const result = await attempt(() => nativeSign(digest, program, port), at, emit, 'native-sign', connection);
    if (result.status === 200) {
      const { signature, ledger_seq: seq } = JSON.parse(result.response.body);
      check(verify('sha256', message, {
        key: leaf.publicKey, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: constants.RSA_PSS_SALTLEN_DIGEST,
      }, Buffer.from(signature, 'base64url')), 'a returned native signature verifies');
      return { ...result, seq, digest: sha(digest).toString('hex') };
    }
    if (result.response) {
      check(!result.response.body.includes('"signature"') && !result.response.body.includes('"ledger_seq"'),
        'a server error does not return a signature or receipt');
    }
    return { ...result, digest: sha(digest).toString('hex') };
  };
  const audit = (requests, emit) => {
    const ledger = new Map(ledgerEvents().filter(event => event.attributes.device === main.device)
      .map(event => [event.attributes.digest_sha256, event.seq]));
    const receipts = requests.filter(request => request.status === 200);
    check(receipts.length > 0, 'scenario observed a successful native request');
    same(new Set(receipts.map(result => result.seq)).size, receipts.length, 'no shared or replayed receipts');
    for (const result of receipts) {
      same(ledger.get(result.digest), result.seq, 'the successful native receipt names the committed event');
    }
    emit('summary', {
      native: requests.reduce((byCode, { status }) => ({ ...byCode, [status]: (byCode[status] ?? 0) + 1 }), {}),
      matching_receipts: receipts.length,
      committed_without_ack: requests.filter(result => result.status !== 200 && ledger.has(result.digest)).length,
    });
    for (const { status } of requests) {
      check([200, 502, 503, 504].includes(status) || expectedTransport.has(status),
        `native failure was an upstream or transport error, not a policy or proof refusal (${status})`);
    }
  };
  const mustSign = async (port, journal, connection) => {
    const result = await signed(port, journal.at, journal.emit, connection);
    same(result.status, 200, 'the native route works');
    return result;
  };
  const getHealthyVaults = () => waitFor('two ready Vault endpoints', async () => {
    const peers = await cluster.getReady('vault');
    return peers.length === 2 && readyNames(await cluster.endpoints('vault')).length === 2 && peers;
  });

  for (const scenario of ['vault-pod-kill', 'vault-readiness-only', 'postgres-outage']) {
    phase(scenario);
    const [target, survivor] = await getHealthyVaults();
    // Keep one NGINX Pod and replace its peer before each fault. The first
    // call to the replacement takes a fresh upstream connection regardless
    // of HTTP keepalive in the already warmed Pod.
    const oldGateways = (await cluster.getReady('gateway')).map(name);
    const coldOld = oldGateways.find(pod => pod !== warmGateway);
    await cluster.deletePod(coldOld);
    const cold = await waitFor('untouched second gateway', async () =>
      (await cluster.getReady('gateway')).find(pod => !oldGateways.includes(name(pod))));
    let fresh = await cluster.forward(name(cold), 8443);
    try {
      await experiment(cluster, scenario, 'vault', async journal => {
        const { emit, at, observe, snapshots } = journal;
        const warmed = await mustSign(warmPort, journal, 'warm-gateway');
        const before = await cluster.upstreamConnections(warmGateway);
        const coldConnections = await cluster.upstreamConnections(name(cold));
        same(coldConnections.length, 0, 'the cold gateway has not opened a Vault connection');
        const faultStart = at();
        emit('mark', { name: 'fault-start', warm_upstream_established: before.length, cold_upstream_established: 0,
          target: name(target) });
        const stop = sampler(() => signed(warmPort, at, emit, 'warm-gateway'));
        let during;
        let coldAttempt;
        let isolatedAttempt;
        let removedAt;
        let after;
        let survivorReceipt;
        let warmAfterWithdrawal;
        try {
          if (scenario === 'vault-pod-kill') await cluster.deletePod(name(target), '--grace-period=0', '--force');
          else await cluster.cutDatabase(scenario === 'vault-readiness-only' ? target.status.podIP : undefined);
          emit('mark', { name: 'fault-applied' });
          coldAttempt = await signed(fresh.port, at, emit, 'cold-gateway-first-use');
          await waitFor('withdrawal of the affected endpoints', async () => {
            const peers = await observe();
            if (peers.includes(name(target))) return false;
            return scenario === 'postgres-outage' ? peers.length === 0 : peers.includes(name(survivor));
          });
          removedAt = at();
          after = await cluster.upstreamConnections(warmGateway);
          emit('mark', { name: 'endpoint-withdrawn', retained_warm_upstream: before.filter(socket => after.includes(socket)).length,
            warm_upstream_established: after.length });
          if (scenario !== 'postgres-outage') {
            if (scenario === 'vault-readiness-only') {
              const unready = (await cluster.pods('vault')).find(pod => pod.metadata.uid === target.metadata.uid);
              check(unready && !unready.metadata.deletionTimestamp
                && unready.status.containerStatuses?.every(container => container.restartCount === 0),
              'the readiness fault removed a live Pod without restarting it');
            }
            warmAfterWithdrawal = await signed(warmPort, at, emit, 'warm-gateway-after-withdrawal');
            if (warmAfterWithdrawal.status !== 200) {
              // Endpoint removal doesn't invalidate an existing TCP session.
              // Let an untouched gateway sample the surviving endpoint, while
              // the warm sampler continues to record the established path.
              fresh.stop();
              await cluster.deletePod(name(cold));
              const clean = await waitFor('replacement cold gateway', async () =>
                (await cluster.getReady('gateway')).find(pod => name(pod) !== warmGateway && name(pod) !== name(cold)));
              fresh = await cluster.forward(name(clean), 8443);
              survivorReceipt = await mustSign(fresh.port, journal, 'cold-gateway-after-withdrawal');
            }
          } else {
            isolatedAttempt = await signed(warmPort, at, emit, 'warm-gateway-with-no-endpoints');
            check(isolatedAttempt.status !== 200, 'there is no successful sign while all database connections are blocked');
          }
        } finally {
          try {
            during = await stop();
          } finally {
            if (scenario !== 'vault-pod-kill') {
              await cluster.restoreDatabase();
              emit('mark', { name: 'database-restored' });
            }
          }
        }
        await getHealthyVaults();
        const addedAt = at();
        await list('existing device after endpoint recovery');
        const recovered = await mustSign(warmPort, journal, 'warm-gateway-after-recovery');
        const duringFault = [...during, coldAttempt, isolatedAttempt, warmAfterWithdrawal, survivorReceipt].filter(Boolean);
        emit('summary', {
          endpoint_withdrawal_observed_ms: removedAt, two_endpoints_observed_ms: addedAt,
          fault_to_endpoint_withdrawal_ms: removedAt - faultStart,
          ...summarizeFaultFailures(duringFault, removedAt),
          transitions: snapshots.length, cold_gateway_first_status: coldAttempt.status,
          warm_socket_count_before: before.length,
        });
        audit([warmed, ...duringFault, recovered], emit);
      });
    } finally {
      fresh.stop();
    }
  }

  phase('single- and two-Console Helm rollouts');
  for (const replicas of [1, 2]) {
    await cluster.rolloutConsole(replicas, `baseline-${replicas}`);
    await cluster.rollStatus('console');
    await waitFor(`${replicas} ready Console endpoints`,
      async () => readyNames(await cluster.endpoints('console')).length === replicas);
    const revision = `qualification-${replicas}`;
    await experiment(cluster, `console-rollout-${replicas}`, 'console', async journal => {
      const { emit, at, snapshots } = journal;
      const stop = sampler(() => Promise.all([
        attempt(memberSession, at, emit, 'session-status', 'gateway'),
        attempt(pairingPage, at, emit, 'devices', 'gateway'),
      ]), 350);
      let upgrade;
      const trigger = async () => {
        emit('mark', { name: 'helm-upgrade-started', replicas });
        upgrade = cluster.rolloutConsole(replicas, revision).then(() => null, error => error);
        await waitFor('new Console revision Pod', async () =>
          (await cluster.pods('console')).some(pod => pod.metadata.annotations['sinete.io/secret-revision'] === revision));
      };
      let browserSamples;
      try {
        // This is a single live pairing: start/approval before the Helm
        // change, redeem/release after the new replica is created. No retry.
        if (replicas === 2) await pairAndRelease(trigger);
        else await trigger();
        const error = await upgrade;
        if (error) throw error;
        await cluster.rollStatus('console');
        // Deployment rollout status can finish before terminating Pods have
        // exited. Keep sampling through the preStop delay and HTTPS shutdown.
        await waitFor('new Console endpoints and removal of old Pods', async () => {
          const ready = readyNames(await cluster.endpoints('console'));
          const pods = await cluster.pods('console');
          return ready.length === replicas && pods.length === replicas && pods.every(pod =>
            ready.includes(name(pod)) && pod.metadata.annotations?.['sinete.io/secret-revision'] === revision);
        });
      } finally {
        browserSamples = (await stop()).flat();
      }
      const failures = browserSamples.filter(result => result.status !== 200);
      emit('summary', { requests: browserSamples.length, errors: failures.map(result => result.status),
        first_non_success_ms: failures[0]?.ended_ms ?? null, last_non_success_ms: failures.at(-1)?.ended_ms ?? null,
        zero_ready_endpoint_samples: snapshots.filter(row => !readyNames(row.endpoints).length).length });
      check(browserSamples.length >= 2, 'the browser was sampled during the rollout');
      same((await memberSession()).code, 200, 'the existing member session survived the rollout');
      same((await pairingPage()).code, 200, 'the pairing page still accepts the existing session');
      if (replicas === 2) same(failures.length, 0, 'the two-Console rollout did not interrupt sampled browser requests');
    });
  }
  await cluster.verify();
  console.log('PASS verified native sign receipts, the complete ledger and real Custody Helm rollouts');
}
