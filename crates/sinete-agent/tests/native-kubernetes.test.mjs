import assert from 'node:assert/strict';
import { test } from 'node:test';
import { summarizeFaultFailures } from './native-kubernetes.mjs';

test('summarizes non-successes by completion, including in-flight and transport errors', () => {
  const requests = [
    { status: 503, started_ms: 17, ended_ms: 19 },
    { status: 200, started_ms: 20, ended_ms: 23 },
    { status: 502, started_ms: 3, ended_ms: 5 },
    { status: 'ETIMEDOUT', started_ms: 7, ended_ms: 10 },
  ];
  assert.deepEqual(summarizeFaultFailures(requests, 10), {
    first_non_success_ms: 5,
    last_non_success_ms: 19,
    non_success_after_withdrawal: 2,
  });
});

test('returns a zero count when no request fails after withdrawal', () => {
  const success = { status: 200, started_ms: 16, ended_ms: 18 };
  assert.deepEqual(summarizeFaultFailures([success], 10), {
    first_non_success_ms: null,
    last_non_success_ms: null,
    non_success_after_withdrawal: 0,
  });
  assert.deepEqual(summarizeFaultFailures([success, { status: 503, started_ms: 3, ended_ms: 5 }], 10), {
    first_non_success_ms: 5,
    last_non_success_ms: 5,
    non_success_after_withdrawal: 0,
  });
});
