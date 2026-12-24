/*
 LAB 7.05 — BIP340 Schnorr signatures (20 min)
 Goal: x-only secp256k1 signatures, known vector, show linear verification equation.
 Reference: https://bips.dev/340/
*/
import assert from 'node:assert/strict';
import {schnorr,secp256k1} from '@noble/curves/secp256k1';
import {sha256} from '@noble/hashes/sha256';
const hex=b=>Buffer.from(b).toString('hex');
const d=Buffer.alloc(32);d[31]=3;const m=Buffer.alloc(32),aux=Buffer.alloc(32);
const pk=schnorr.getPublicKey(d),sig=schnorr.sign(m,d,aux);
assert.equal(hex(pk),'f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9');
assert.equal(hex(sig),'e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca8215'+
 '25f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0');
assert(schnorr.verify(sig,m,pk));
// BIP340 challenge = tagged hash of r || public key || message mod group order.
const tag=sha256(Buffer.from('BIP0340/challenge'));
const r=sig.subarray(0,32),s=BigInt('0x'+hex(sig.subarray(32)));
const e=BigInt('0x'+hex(sha256(Buffer.concat([tag,tag,r,pk,m]))))%secp256k1.CURVE.n;
const lift=x=>secp256k1.Point.fromHex(Buffer.concat([Buffer.from([2]),x]));
const R=lift(r),P=lift(pk);
assert(secp256k1.Point.BASE.multiply(s).equals(R.add(P.multiply(e))));
const changed=Buffer.from(m);changed[0]=1;assert(!schnorr.verify(sig,changed,pk));
console.log('BIP340 vector:',hex(sig),'Verification equation sG = R + eP: true');
console.log('PASS.');
/*
 Expected: 32-byte x-only key, 64-byte signature; BIP340 tagged hash and even-Y convention.
 Bitcoin Taproot uses BIP340, not generic Schnorr encodings. Key and nonce aggregation require a secure protocol.
 Exercise: replace aux with random bytes; signature may differ, verification remains valid.
*/
