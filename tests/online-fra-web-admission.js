'use strict';

// The web admission dance: a leaked lease without the browser's key admits
// nothing; the browser with its key admits exactly once per challenge.

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { OnlineFraWebAdmissionError, createOnlineFraWebAdmission, NONCE_TTL_MS, NONCE_STORE_MAX } = require('../src/lib/online-fra-web-admission');

let assertions = 0;
function equal(actual, expected, message) { assertions += 1; assert.equal(actual, expected, message); }
function ok(value, message) { assertions += 1; assert.ok(value, message); }
function code(fn, expected) {
  assertions += 1;
  try { fn(); } catch (error) { assert.equal(error.code, expected); return; }
  assert.fail(`expected ${expected}`);
}

const browser = crypto.generateKeyPairSync('ed25519');
const browserSpki = browser.publicKey.export({ type: 'spki', format: 'der' });
const browserWire = browserSpki.toString('base64url');
const fingerprint = crypto.createHash('sha256').update(browserSpki).digest('hex');
const webLease = { endpointRole: 'web-client', deviceId: `web-${'a'.repeat(24)}`, mtlsFingerprint: fingerprint };

function harness() {
  const connects = [];
  let nowMs = 1_800_000_000_000;
  const admission = createOnlineFraWebAdmission({
    relay: { connect: request => { connects.push(request); return Object.freeze({ connectionId: 'conn_1', ...request.lease }); } },
    clock: () => nowMs
  });
  return { admission, connects, advance: ms => { nowMs += ms; } };
}

function signed(nonce, key = browser.privateKey) {
  return crypto.sign(null, Buffer.from(nonce, 'base64url'), key).toString('base64url');
}

// The happy dance: challenge -> sign -> admit, and the relay sees key-lease.
{
  const { admission, connects } = harness();
  const { nonce } = admission.challenge();
  const receipt = admission.admit({ lease: webLease, browserPublicKeySpki: browserWire, nonce, signature: signed(nonce) });
  equal(receipt.connectionId, 'conn_1');
  equal(connects[0].identity.authType, 'key-lease');
  equal(connects[0].identity.mtlsFingerprint, fingerprint);
}

// Single use: the same nonce cannot admit twice -- even after a SUCCESS.
{
  const { admission } = harness();
  const { nonce } = admission.challenge();
  admission.admit({ lease: webLease, browserPublicKeySpki: browserWire, nonce, signature: signed(nonce) });
  code(() => admission.admit({ lease: webLease, browserPublicKeySpki: browserWire, nonce, signature: signed(nonce) }),
    'ONLINE_FRA_WEB_ADMISSION_NONCE_UNKNOWN');
}

// A leaked lease without the key is NOTHING: wrong key, junk signature, and a
// signature by a different key all refuse -- and a failed attempt burns the
// nonce, so it cannot be brute-forced against.
{
  const { admission, connects } = harness();
  const other = crypto.generateKeyPairSync('ed25519');
  const first = admission.challenge();
  code(() => admission.admit({ lease: webLease, browserPublicKeySpki: browserWire, nonce: first.nonce, signature: signed(first.nonce, other.privateKey) }),
    'ONLINE_FRA_WEB_ADMISSION_PROOF_INVALID');
  code(() => admission.admit({ lease: webLease, browserPublicKeySpki: browserWire, nonce: first.nonce, signature: signed(first.nonce) }),
    'ONLINE_FRA_WEB_ADMISSION_NONCE_UNKNOWN');
  // A key that does not match the lease's committed fingerprint refuses even
  // with a valid possession proof for THAT key.
  const second = admission.challenge();
  const otherWire = other.publicKey.export({ type: 'spki', format: 'der' }).toString('base64url');
  code(() => admission.admit({ lease: webLease, browserPublicKeySpki: otherWire, nonce: second.nonce, signature: signed(second.nonce, other.privateKey) }),
    'ONLINE_FRA_WEB_ADMISSION_KEY_MISMATCH');
  equal(connects.length, 0, 'nothing reached the relay');
}

// Expiry: a stale challenge refuses by name.
{
  const { admission, advance } = harness();
  const { nonce } = admission.challenge();
  advance(61_000);
  code(() => admission.admit({ lease: webLease, browserPublicKeySpki: browserWire, nonce, signature: signed(nonce) }),
    'ONLINE_FRA_WEB_ADMISSION_NONCE_EXPIRED');
}

// The store is bounded: hammering challenge() cannot grow memory past the cap.
//
// BOUND TO THE EXPORTED CONSTANT, NOT A LITERAL, and the loop has to exceed it.
// This read `3000` against a hardcoded `1024` and asserted <= 1024. When the cap
// was raised to 8192 the assertion failed -- correctly, it was pinning the old
// number -- but the deeper problem is that 3000 challenges never reached a cap of
// 8192 at all, so the version of this test that merely swapped the literal would
// have exercised no eviction and passed for the wrong reason.
{
  const { admission } = harness();
  for (let index = 0; index < NONCE_STORE_MAX + 200; index += 1) admission.challenge();
  ok(admission.pendingChallenges() <= NONCE_STORE_MAX,
    `bounded (${admission.pendingChallenges()} > ${NONCE_STORE_MAX})`);
}

// ONE LIVE CHALLENGE PER CONNECTION, which is the actual fix and not merely a
// larger number.
//
// WHY IT MATTERS, stated as the attack it closes: eviction is oldest-first, so
// while a connection could add an unbounded number of live challenges, an attacker
// opening sockets could push the store to its bound and then evict honest
// challengers deterministically -- specifically a browser that had just been handed
// its nonce and was still computing its WebCrypto signature over it. Replacing a
// connection's OWN nonce makes the store size track live connections rather than
// total attempts, so the global eviction below is a memory guard rather than an
// attacker-steerable queue.
{
  const { admission } = harness();
  const first = admission.challenge({ connectionId: 'conn_a' }).nonce;
  const second = admission.challenge({ connectionId: 'conn_a' }).nonce;
  equal(admission.pendingChallenges(), 1, 'asking twice on one connection leaves one live challenge');
  ok(first !== second, 'the replacement is a fresh nonce, not the same one handed out again');

  // And it replaces only its own: a second connection is untouched.
  admission.challenge({ connectionId: 'conn_b' });
  equal(admission.pendingChallenges(), 2, 'a different connection keeps its own challenge');
  admission.challenge({ connectionId: 'conn_a' });
  equal(admission.pendingChallenges(), 2, "conn_a's re-ask did not evict conn_b");
}

// MACHINES MAY COME THROUGH THIS DOOR TOO (2026-08-20). A machine signing with
// the Ed25519 identity key it generated itself is the stronger shape -- the
// mTLS path's private key is generated server-side and travels -- so the door
// is no longer the browser's alone. Same dance, same checks, both machine roles.
for (const role of ['machine-a', 'machine-b']) {
  const { admission, connects } = harness();
  const { nonce } = admission.challenge();
  const receipt = admission.admit({ lease: { ...webLease, endpointRole: role }, browserPublicKeySpki: browserWire, nonce, signature: signed(nonce) });
  equal(typeof receipt.connectionId, 'string');
  equal(connects[0].identity.authType, 'key-lease');
  equal(connects[0].lease.endpointRole, role);
}

// A role the lease schema does not name is still refused.
{
  const { admission } = harness();
  const { nonce } = admission.challenge();
  code(() => admission.admit({ lease: { ...webLease, endpointRole: 'operator' }, browserPublicKeySpki: browserWire, nonce, signature: signed(nonce) }),
    'ONLINE_FRA_WEB_ADMISSION_ROLE_INVALID');
}

// Replay after successful admission must fail-closed with zero extra relay.connect calls.
{
  const { admission, connects } = harness();
  const { nonce } = admission.challenge();
  admission.admit({ lease: webLease, browserPublicKeySpki: browserWire, nonce, signature: signed(nonce) });
  equal(connects.length, 1);
  equal(admission.pendingChallenges(), 0);
  code(() => admission.admit({ lease: webLease, browserPublicKeySpki: browserWire, nonce, signature: signed(nonce) }),
    'ONLINE_FRA_WEB_ADMISSION_NONCE_UNKNOWN');
  equal(connects.length, 1, 'replayed nonce must not trigger extra relay.connect calls');
}

// Exact expiry boundary (NONCE_TTL_MS - 1 admits; exact NONCE_TTL_MS rejects, burns nonce, and sweeps).
{
  const { admission, connects, advance } = harness();
  const almost = admission.challenge();
  advance(NONCE_TTL_MS - 1);
  admission.admit({ lease: webLease, browserPublicKeySpki: browserWire, nonce: almost.nonce, signature: signed(almost.nonce) });
  equal(connects.length, 1, 'challenge valid 1ms before TTL expiry admits cleanly');
  const exact = admission.challenge();
  advance(NONCE_TTL_MS);
  code(() => admission.admit({ lease: webLease, browserPublicKeySpki: browserWire, nonce: exact.nonce, signature: signed(exact.nonce) }),
    'ONLINE_FRA_WEB_ADMISSION_NONCE_EXPIRED');
  equal(admission.pendingChallenges(), 0, 'expired challenge is removed on failed admit');
  code(() => admission.admit({ lease: webLease, browserPublicKeySpki: browserWire, nonce: exact.nonce, signature: signed(exact.nonce) }),
    'ONLINE_FRA_WEB_ADMISSION_NONCE_UNKNOWN');
  const stale = admission.challenge();
  advance(NONCE_TTL_MS + 1);
  const fresh = admission.challenge();
  equal(admission.pendingChallenges(), 1, 'sweep removes expired challenge when issuing fresh challenge');
  ok(fresh.nonce !== stale.nonce);
  code(() => admission.admit({ lease: webLease, browserPublicKeySpki: browserWire, nonce: stale.nonce, signature: signed(stale.nonce) }),
    'ONLINE_FRA_WEB_ADMISSION_NONCE_UNKNOWN');
  equal(connects.length, 1, 'expired, replayed, and swept challenges must not call relay.connect');
}

// Mismatched fingerprints, non-Ed25519 keys, and non-canonical SPKI fail-closed and burn the nonce.
{
  const { admission, connects } = harness();
  const flipped = (fingerprint[0] === '0' ? '1' : '0') + fingerprint.slice(1);
  const c1 = admission.challenge();
  code(() => admission.admit({ lease: { ...webLease, mtlsFingerprint: flipped }, browserPublicKeySpki: browserWire, nonce: c1.nonce, signature: signed(c1.nonce) }),
    'ONLINE_FRA_WEB_ADMISSION_KEY_MISMATCH');
  code(() => admission.admit({ lease: webLease, browserPublicKeySpki: browserWire, nonce: c1.nonce, signature: signed(c1.nonce) }),
    'ONLINE_FRA_WEB_ADMISSION_NONCE_UNKNOWN');
  const ecWire = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' }).publicKey.export({ type: 'spki', format: 'der' }).toString('base64url');
  for (const badSpki of [ecWire, `${browserWire}=`, 'not-a-valid-spki']) {
    const c = admission.challenge();
    try {
      admission.admit({ lease: webLease, browserPublicKeySpki: badSpki, nonce: c.nonce, signature: signed(c.nonce) });
      assert.fail('expected ONLINE_FRA_WEB_ADMISSION_KEY_INVALID');
    } catch (error) {
      ok(error instanceof OnlineFraWebAdmissionError);
      equal(error.code, 'ONLINE_FRA_WEB_ADMISSION_KEY_INVALID');
    }
  }
  equal(connects.length, 0, 'mismatched fingerprint or invalid SPKI must never call relay.connect');
}

// Renewal challenges are connection-bound, single-use, cancellable, and never cross-accepted by admit().
{
  const connects = [];
  const renews = [];
  const nowMs = 1_800_000_000_000;
  const admission = createOnlineFraWebAdmission({
    relay: {
      connect: req => { connects.push(req); return { connectionId: 'conn_1' }; },
      renew: req => { renews.push(req); return { renewed: true, connectionId: req.connectionId }; }
    },
    clock: () => nowMs
  });
  const bound = admission.challenge({ connectionId: 'conn_r1' });
  code(() => admission.admit({ lease: webLease, browserPublicKeySpki: browserWire, nonce: bound.nonce, signature: signed(bound.nonce) }),
    'ONLINE_FRA_WEB_ADMISSION_CONNECTION_MISMATCH');
  const r2 = admission.challenge({ connectionId: 'conn_r1' });
  equal(admission.renew({ connectionId: 'conn_r1', lease: webLease, browserPublicKeySpki: browserWire, nonce: r2.nonce, signature: signed(r2.nonce) }).renewed, true);
  code(() => admission.renew({ connectionId: 'conn_r1', lease: webLease, browserPublicKeySpki: browserWire, nonce: r2.nonce, signature: signed(r2.nonce) }),
    'ONLINE_FRA_WEB_ADMISSION_NONCE_UNKNOWN');
  const cancelled = admission.challenge();
  equal(admission.cancelChallenge(cancelled.nonce), true);
  code(() => admission.admit({ lease: webLease, browserPublicKeySpki: browserWire, nonce: cancelled.nonce, signature: signed(cancelled.nonce) }),
    'ONLINE_FRA_WEB_ADMISSION_NONCE_UNKNOWN');
  equal(connects.length, 0);
  equal(renews.length, 1);
}

console.log(`online-fra-web-admission: ${assertions} assertions passed`);
