/*
 LAB 8.02 — Deterministic ECDSA nonce generation (25 min)
 Goal: reproduce RFC 6979 P-256/SHA-256 "sample" vector and show the danger of nonce reuse.
 Reference: https://www.rfc-editor.org/rfc/rfc6979 Appendix A.2.5
 Public RFC key and synthetic examples ONLY, not a wallet.
*/
import assert from 'node:assert/strict';
import {p256} from '@noble/curves/nist';
import {sha256} from '@noble/hashes/sha256';
const d=BigInt('0xc9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721');
const priv=Buffer.from(d.toString(16).padStart(64,'0'),'hex');
const m=sha256(Buffer.from('sample')),n=p256.CURVE.n;
const mod=x=>((x%n)+n)%n;
const pow=(a,e)=>{let r=1n;for(a=mod(a);e;e>>=1n,a=mod(a*a)) if(e&1n) r=mod(r*a);return r;};
const inv=x=>pow(x,n-2n);
const e=BigInt('0x'+Buffer.from(m).toString('hex'));
const s=p256.sign(m,priv,{prehash:false,lowS:false});
assert.equal(s.r.toString(16),'efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716');
assert.equal(s.s.toString(16),'f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8');
// With the known TEST private key, calculate the implied nonce and compare RFC.
const k=mod((e+s.r*d)*inv(s.s));
assert.equal(k.toString(16),'a6e3c57dd01abe90086538398355dd4c3b17aa873382b0f24d6129493d8aad60');
assert.deepEqual(s.toCompactRawBytes(),p256.sign(m,priv,{prehash:false,lowS:false}).toCompactRawBytes());
assert.notEqual(s.r,p256.sign(sha256(Buffer.from('test')),priv,{prehash:false,lowS:false}).r);
// Algebraic illustration only: two synthetic signatures with same nonzero nonce.
const toyD=17n,toyK=23n,r=mod(p256.Point.BASE.multiply(toyK).toAffine().x);
const e1=101n,e2=202n,s1=mod(inv(toyK)*(e1+r*toyD)),s2=mod(inv(toyK)*(e2+r*toyD));
const recoveredNonce=mod((e1-e2)*inv(s1-s2)),recoveredKey=mod((s1*recoveredNonce-e1)*inv(r));
assert.equal(recoveredNonce,toyK);assert.equal(recoveredKey,toyD);
console.log('RFC r:',s.r.toString(16),'s:',s.s.toString(16),'k:',k.toString(16));
console.log('Synthetic nonce reuse exposes demo scalar:',String(recoveredKey),'PASS.');
/*
 RFC6979 derives k via HMAC-DRBG from key and message hash instead of external random-only nonce.
 A deterministic nonce for the SAME key/message is expected; reusing k across distinct message hashes breaks ECDSA.
 Exercise: sign "test" also, check r changes. Answer: distinct nonces expected.
 Do not generalize deterministic ECDSA nonces to multi-party protocols; MuSig2/FROST need fresh session nonces.
*/
