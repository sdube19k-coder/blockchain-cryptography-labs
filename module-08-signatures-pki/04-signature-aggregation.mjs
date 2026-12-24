/*
 LAB 8.04 — Signature aggregation (25 min)
 Goal: BLS aggregate across distinct messages; compare signature bytes and verify batch.
 Reference: https://www.ietf.org/archive/id/draft-irtf-cfrg-bls-signature-05.html
*/
import assert from 'node:assert/strict';
import {bls12_381 as bls} from '@noble/curves/bls12-381';
const sks=Array.from({length:3},()=>bls.utils.randomPrivateKey());
const pks=sks.map(sk=>bls.getPublicKey(sk));
const msgs=['Alice vote:42','Bob vote:42','Carol vote:42'].map(x=>Buffer.from(x));
const sigs=sks.map((sk,i)=>bls.sign(msgs[i],sk));
assert(sigs.every((s,i)=>bls.verify(s,msgs[i],pks[i])));
const aggregate=bls.aggregateSignatures(sigs);
const verifier=(sig,m,p)=>{
  if(!m.length||m.length!==p.length||new Set(m.map(x=>Buffer.from(x).toString('hex'))).size!==m.length) return false;
  return bls.verifyBatch(sig,m,p);
};
assert(verifier(aggregate,msgs,pks));
assert(!verifier(aggregate,[msgs[0],Buffer.from('tampered'),msgs[2]],pks));
assert(!verifier(aggregate,[msgs[0],msgs[0],msgs[2]],pks));
assert(!verifier(aggregate,msgs.slice(1),pks.slice(1)));
console.log('Individual signature bytes:',sigs.reduce((n,s)=>n+s.length,0),'aggregated bytes:',aggregate.length);
console.log('PASS: distinct-message BLS aggregation; changed/duplicate/missing message rejected.');
/*
 Expected: 3 x 96 = 288 bytes -> 96-byte aggregate; messages and public keys still needed.
 Basic BLS aggregate verification requires distinct messages; same-message fast aggregation needs
 proof-of-possession/key registration or another secure variant to prevent rogue-key attacks.
 Exercise: aggregate only two signatures and verify against two corresponding messages. Answer: valid.
 Aggregation compresses independent signatures; it is not automatically a threshold signing policy.
*/
