// Rollback / tampering detection (client/src/integrity.js + head encryption).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { newHead, nextHead, isHead, checkIntegrity, readHighWater, writeHighWater } from '../client/src/integrity.js';
import * as C from '../client/src/crypto.js';

const types = (r) => r.problems.map((p) => p.type).sort();

test('nextHead is pure and bumps seq', () => {
  const h0 = newHead();
  const h1 = nextHead(h0, { set: { a: 1 } });
  const h2 = nextHead(h1, { set: { a: 2, b: 1 }, remove: [] });
  const h3 = nextHead(h2, { remove: ['a'] });
  assert.deepEqual(h0.items, {});
  assert.equal(h0.seq, 0);
  assert.deepEqual([h1.seq, h2.seq, h3.seq], [1, 2, 3]);
  assert.deepEqual(h2.items, { a: 2, b: 1 });
  assert.deepEqual(h3.items, { b: 1 });
  assert.equal(h3.vaultId, h0.vaultId);
});

test('a consistent vault passes', () => {
  const h = { ...newHead(), seq: 4, items: { a: 2, b: 1 } };
  const r = checkIntegrity(h, [{ id: 'a', ver: 2 }, { id: 'b', ver: 1 }], { serverSeq: 4, localSeq: 4 });
  assert.deepEqual(r, { ok: true, problems: [] });
  assert.ok(checkIntegrity(h, [{ id: 'a', ver: 2 }, { id: 'b', ver: 1 }], { serverSeq: 4, localSeq: null }).ok, 'first time on a device');
});

test('detects every rollback / tampering shape', () => {
  const h = { ...newHead(), seq: 9, items: { a: 3, b: 1, c: 1 } };
  // old password version replayed for "a", deleted "z" restored, "c" hidden, "b" ahead
  const r = checkIntegrity(h, [{ id: 'a', ver: 2 }, { id: 'b', ver: 5 }, { id: 'z', ver: 1 }], { serverSeq: 9, localSeq: 9 });
  assert.equal(r.ok, false);
  assert.deepEqual(types(r), ['item-ahead', 'item-missing', 'item-rollback', 'item-unknown']);
  assert.deepEqual(r.problems.find((p) => p.type === 'item-rollback').ids, ['a']);
  assert.deepEqual(r.problems.find((p) => p.type === 'item-missing').ids, ['c']);
  assert.deepEqual(r.problems.find((p) => p.type === 'item-unknown').ids, ['z']);
});

test('whole-vault rollback (old head + old items, internally consistent) is caught by the device high-water mark', () => {
  const old = { ...newHead(), seq: 3, items: { a: 1 } };
  const r = checkIntegrity(old, [{ id: 'a', ver: 1 }], { serverSeq: 3, localSeq: 7 });
  assert.deepEqual(types(r), ['vault-rollback']);
});

test('server lying about the plaintext sequence is caught', () => {
  const h = { ...newHead(), seq: 5, items: {} };
  assert.deepEqual(types(checkIntegrity(h, [], { serverSeq: 6, localSeq: null })), ['head-mismatch']);
});

test('isHead rejects malformed heads', () => {
  for (const bad of [null, {}, { v: 2, vaultId: 'x', seq: 0, items: {} }, { v: 1, vaultId: 1, seq: 0, items: {} }, { v: 1, vaultId: 'x', seq: -1, items: {} }, { v: 1, vaultId: 'x', seq: 0, items: { a: 'x' } }, { v: 1, vaultId: 'x', seq: 1.5, items: {} }]) {
    assert.equal(isHead(bad), false, JSON.stringify(bad));
  }
  assert.ok(isHead(newHead()));
});

test('high-water mark only moves forward unless forced', () => {
  const store = new Map();
  globalThis.localStorage = { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, v) };
  try {
    assert.equal(readHighWater('v'), null);
    writeHighWater('v', 5);
    writeHighWater('v', 3);
    assert.equal(readHighWater('v'), 5);
    writeHighWater('v', 8);
    assert.equal(readHighWater('v'), 8);
    writeHighWater('v', 2, { force: true });
    assert.equal(readHighWater('v'), 2);
    store.set('vaultotp.hw.v', 'garbage');
    assert.equal(readHighWater('v'), null);
  } finally {
    delete globalThis.localStorage;
  }
});

test('the head is authenticated: wrong key, wrong AAD (entry blob swapped in) and bit flips fail', async () => {
  const raw = crypto.getRandomValues(new Uint8Array(32));
  const key = await C.importVaultKey(raw);
  const other = await C.importVaultKey(crypto.getRandomValues(new Uint8Array(32)));
  const head = { ...newHead(), seq: 2, items: { a: 1 } };
  const blob = await C.encryptHead(key, head);
  assert.deepEqual(await C.decryptHead(key, blob), head);
  await assert.rejects(C.decryptHead(other, blob));
  // An entry ciphertext cannot be passed off as a head (different AAD), and vice versa.
  const entryBlob = await C.encryptEntry(key, 'a', { seq: 99, items: {} });
  await assert.rejects(C.decryptHead(key, entryBlob));
  await assert.rejects(C.decryptEntry(key, 'a', blob));
  const parts = blob.split('.');
  const ct = Buffer.from(parts[2], 'base64url'); ct[0] ^= 1;
  await assert.rejects(C.decryptHead(key, `${parts[0]}.${parts[1]}.${ct.toString('base64url')}`));
});

test('device marker: deterministic per vault key, different across keys, not computable without the key', async () => {
  const raw = crypto.getRandomValues(new Uint8Array(32));
  const k1 = await C.importVaultKey(raw);
  const k1b = await C.importVaultKey(raw.slice());
  const k2 = await C.importVaultKey(crypto.getRandomValues(new Uint8Array(32)));
  const m1 = await C.vaultMarkerId(k1);
  assert.match(m1, /^[A-Za-z0-9_-]{22}$/);
  assert.equal(await C.vaultMarkerId(k1b), m1);
  assert.notEqual(await C.vaultMarkerId(k2), m1);
  const { hadHead, rememberHead } = await import('../client/src/integrity.js');
  const store = new Map();
  globalThis.localStorage = { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, v) };
  try {
    assert.equal(hadHead(m1), false);
    rememberHead(m1);
    assert.equal(hadHead(m1), true);
    assert.equal(hadHead(await C.vaultMarkerId(k2)), false);
  } finally {
    delete globalThis.localStorage;
  }
});
