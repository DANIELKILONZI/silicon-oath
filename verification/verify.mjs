import { webcrypto } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';

export const sample = JSON.parse(await readFile(new URL('./sample.json', import.meta.url), 'utf8'));
const encoder = new TextEncoder();

// The caller selects the trusted key independently of the record being checked.
export async function verify(payload, signature, trustedKey) {
  if (typeof payload !== 'string' || typeof signature !== 'string'
      || !/^[A-Za-z0-9+/]{86}==$/.test(signature)) return false;
  const bytes = Buffer.from(signature, 'base64');
  if (bytes.length !== 64 || bytes.toString('base64') !== signature) return false;
  if (trustedKey?.kty !== 'EC' || trustedKey.crv !== 'P-256') return false;
  try {
    const key = await webcrypto.subtle.importKey('jwk', trustedKey,
      { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    return await webcrypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' },
      key, bytes, encoder.encode(payload));
  } catch {
    return false;
  }
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  const args = process.argv.slice(2);
  if (args.length > 1 || (args.length === 1 && args[0] !== '--altered')) {
    console.error('Usage: node verification/verify.mjs [--altered]');
    process.exitCode = 2;
  } else {
    const data = args.length ? sample.payload.replace('Remained dark', 'Passed display test') : sample.payload;
    const ok = await verify(data, sample.signature, sample.publicKey);
    console.log(ok ? 'VALID: the inspection matches the signed sample.' : 'INVALID: the inspection does not match the signed sample.');
    process.exitCode = ok ? 0 : 1;
  }
}
