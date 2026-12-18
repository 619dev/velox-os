import { readFileSync } from 'node:fs';
import { verify } from 'node:crypto';
import assert from 'node:assert/strict';

const file = name => readFileSync(new URL(name, import.meta.url));
const page = file('page.html');
const signature = file('page.sig');
const key = file('fixture.pub');
assert(verify(null, page, key, signature));
page[0] ^= 1;
assert(!verify(null, page, key, signature));
console.log('PASS Ed25519 fixture and one-bit negative control');
