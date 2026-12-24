/*
 LAB 7.02 — Curve25519 and Edwards curves (20 min)
 Goal: X25519 DH known vector, Ed25519 Edwards key/signature, different encodings.
 RFC 7748 §6.1: https://www.rfc-editor.org/rfc/rfc7748
 RFC 8032: https://www.rfc-editor.org/rfc/rfc8032
*/
import assert from 'node:assert/strict';
import {x25519,ed25519} from '@noble/curves/ed25519';
const B=h=>Buffer.from(h,'hex'),hex=b=>Buffer.from(b).toString('hex');
const a=B('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a');
const b=B('5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb');
const A=x25519.getPublicKey(a),Bpub=x25519.getPublicKey(b);
assert.equal(hex(A),'8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a');
assert.equal(hex(Bpub),'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f');
const Sa=x25519.getSharedSecret(a,Bpub),Sb=x25519.getSharedSecret(b,A);
assert.deepEqual(Sa,Sb);
assert.equal(hex(Sa),'4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742');
assert.throws(()=>x25519.getSharedSecret(a,new Uint8Array(32)));
// Independent key generation for Edwards signatures. Same 32-byte length != same key type.
const seed=ed25519.utils.randomPrivateKey(),pub=ed25519.getPublicKey(seed);
const point=ed25519.Point.fromHex(pub);point.assertValidity();
const msg=Buffer.from('Edwards signature demo'),sig=ed25519.sign(msg,seed);
assert(ed25519.verify(sig,msg,pub,{zip215:false}));
assert(!ed25519.verify(sig,Buffer.from('changed'),pub,{zip215:false}));
console.log('RFC X25519 shared secret:',hex(Sa),'Ed25519 public key:',hex(pub),'signature bytes:',sig.length);
console.log('PASS.');
/*
 Curve25519 is Montgomery form; X25519 uses a u-coordinate and DH. Ed25519 uses
 a related twisted Edwards curve and EdDSA; same field p=2^255-19, distinct protocols/encodings.
 Expected: 32-byte DH public/secret, 32-byte Ed25519 public key, 64-byte signature.
 Exercise: use an all-zero peer DH public key. Answer: reject invalid all-zero shared output.
 Do not interchange secret seeds or public keys; use protocol-defined conversion only when appropriate.
*/
