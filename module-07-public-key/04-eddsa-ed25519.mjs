/*
 LAB 7.04 — EdDSA and Ed25519 (20 min)
 Goal: reproduce RFC 8032 Ed25519 test vector, deterministic signatures.
 Reference: https://www.rfc-editor.org/rfc/rfc8032 §7.1 test 1
*/
import assert from 'node:assert/strict';
import {ed25519} from '@noble/curves/ed25519';
const B=h=>Buffer.from(h,'hex'),hex=b=>Buffer.from(b).toString('hex');
const seed=B('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60');
const pub=ed25519.getPublicKey(seed);
assert.equal(hex(pub),'d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a');
const sig=ed25519.sign(new Uint8Array(),seed);
assert.equal(hex(sig),'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155'+
 '5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b');
assert(ed25519.verify(sig,new Uint8Array(),pub,{zip215:false}));
const m=Buffer.from('Solana-style educational instruction');
const a=ed25519.sign(m,seed),b=ed25519.sign(m,seed);
assert.deepEqual(a,b);
assert(!ed25519.verify(a,Buffer.from('different'),pub,{zip215:false}));
const R=a.subarray(0,32),S=a.subarray(32);
console.log('RFC signature:',hex(sig));console.log('R:',hex(R),'S:',hex(S));
console.log('PASS.');
/*
 EdDSA derives nonce deterministically from hashed secret prefix and message.
 Ed25519 signs raw message with its internal hashing; Ed25519ph is a different variant.
 Expected: 32-byte seed/public, 64-byte signature, same key/message gives same signature.
 Exercise: use another key and verify. Answer: false. RFC test seed is public, NEVER use for assets.
*/
