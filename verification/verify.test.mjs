import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import vm from 'node:vm';
import { sample, verify } from './verify.mjs';

test('the original signed docket verifies', async () => {
  assert.equal(await verify(sample.payload, sample.signature, sample.publicKey), true);
});

test('a rewritten finding or an extra newline fails', async () => {
  for (const changed of [sample.payload.replace('Remained dark', 'Passed display test'), sample.payload + '\n']) {
    assert.equal(await verify(changed, sample.signature, sample.publicKey), false);
  }
});

test('a different valid P-256 public key cannot verify the docket', async () => {
  const { publicKey } = await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
  const unrelated = await webcrypto.subtle.exportKey('jwk', publicKey);
  assert.equal(await verify(sample.payload, sample.signature, unrelated), false);
});

test('malformed and modified signatures fail closed', async () => {
  for (const sig of ['not-a-signature', sample.signature.slice(0, -1), 'A' + sample.signature.slice(1)]) {
    assert.equal(await verify(sample.payload, sig, sample.publicKey), false);
  }
  assert.equal(await verify(sample.payload, sample.signature, { kty: 'EC', crv: 'P-256' }), false);
});

test('the live exhibit uses this same sample and rejects the edit', { timeout: 3000 }, async () => {
  const elements = new Map(['sample-result', 'sample-display', 'sample-edit', 'sample-reset']
    .map(id => [id, { dataset: {}, addEventListener(_, listener) { this.click = listener; } }]));
  let open; const firstResult = new Promise(resolve => { open = resolve; });
  const status = elements.get('sample-result');
  Object.defineProperty(status.dataset, 'state', { set(value) { status.state = value; open(); } });
  const source = await readFile(new URL('../signature-exhibit.js', import.meta.url), 'utf8');
  let received;
  vm.runInNewContext(source, { TextEncoder, atob, document: { getElementById: id => elements.get(id) },
    crypto: { subtle: {
      importKey: (...args) => webcrypto.subtle.importKey(...args),
      verify: (algorithm, key, signature, bytes) => {
        received = [Buffer.from(signature).toString('base64'), Buffer.from(bytes).toString('utf8')];
        return webcrypto.subtle.verify(algorithm, key, signature, bytes);
      }
    } } });
  await firstResult;
  assert.equal(status.state, 'valid');
  assert.deepEqual(received, [sample.signature, sample.payload]);
  await elements.get('sample-edit').click();
  assert.equal(status.state, 'invalid');
  await elements.get('sample-reset').click();
  assert.equal(status.state, 'valid');
});
