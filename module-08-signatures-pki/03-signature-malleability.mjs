/*
 LAB 8.03 — ECDSA signature malleability (20 min)
 Goal: algebraically equivalent (r,s) and (r,n-s), low-S rules.
 References: https://bips.dev/146/ (withdrawn proposal; explanatory) ; https://eips.ethereum.org/EIPS/eip-2
*/
import assert from 'node:assert/strict';
import {secp256k1 as ec} from '@noble/curves/secp256k1';
import {sha256} from '@noble/hashes/sha256';
const priv=ec.utils.randomPrivateKey(),pub=ec.getPublicKey(priv),msg=sha256(Buffer.from('transaction lab'));
const low=ec.sign(msg,priv,{prehash:false,lowS:true}),high=new ec.Signature(low.r,ec.CURVE.n-low.s);
assert(low.s<=ec.CURVE.n/2n);assert(high.s>ec.CURVE.n/2n);
assert(ec.verify(low,msg,pub,{prehash:false,lowS:false}));
assert(ec.verify(high,msg,pub,{prehash:false,lowS:false}));
assert(ec.verify(low,msg,pub,{prehash:false,lowS:true}));
assert(!ec.verify(high,msg,pub,{prehash:false,lowS:true}));
assert.deepEqual(high.normalizeS().toCompactRawBytes(),low.toCompactRawBytes());
const h=s=>Buffer.from(sha256(s.toCompactRawBytes())).toString('hex');
assert.notEqual(h(high),h(low));
console.log('Low s:',low.s.toString(16),'high s:',high.s.toString(16));
console.log('Different signature hashes:',h(low),h(high),'PASS.');
/*
 Same message/key, two mathematical ECDSA signatures; changing s to n-s negates the verification point.
 Low-S canonicalization rejects this variant; strict encodings prevent other representational variants.
 Ethereum low-S transaction rule does not apply to every verification API (ecrecover differs).
 Exercise: verify high S with permissive policy vs canonical policy. Answer: true, false.
 Do not treat hash(signature) as an immutable transaction identity; protocol rules matter.
*/
