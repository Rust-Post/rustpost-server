// Makes the OpenPGP.js fixtures of this directory: the key profile the
// webmail generates (docs/crypto.md 2.1, v4 Ed25519 + Cv25519) and a v6
// key. Run once with openpgp@6.3.3 installed somewhere on NODE_PATH:
//   NODE_PATH=/path/to/node_modules node interop/fixtures/crypto/make-openpgpjs.mjs
import { createRequire } from 'node:module';
import { writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire(join(process.env.NODE_PATH ?? '.', 'x.js'));
const openpgp = require('openpgp');
const out = dirname(fileURLToPath(import.meta.url));
const date = new Date('2026-11-01T00:00:00Z');

const v4 = await openpgp.generateKey({
  type: 'ecc', curve: 'curve25519Legacy', date, keyExpirationTime: 3 * 365 * 86400,
  userIDs: [{ name: 'Ana García', email: 'ana@example.test' }, { name: 'Ana', email: 'sales@example.test' }],
  passphrase: 'fixture-passphrase',
  config: { aeadProtect: true, s2kType: openpgp.enums.s2k.argon2,
            s2kArgon2Params: { passes: 3, parallelism: 4, memoryExponent: 16 } },
});
writeFileSync(join(out, 'openpgpjs-v4.asc'), v4.publicKey);
writeFileSync(join(out, 'openpgpjs-v4-secret.asc'), v4.privateKey);

const v6 = await openpgp.generateKey({
  type: 'curve25519', date, userIDs: [{ name: 'Ana', email: 'ana@example.test' }],
  passphrase: 'fixture-passphrase', config: { v6Keys: true },
});
writeFileSync(join(out, 'openpgpjs-v6.asc'), v6.publicKey);
console.log('made in', out);
