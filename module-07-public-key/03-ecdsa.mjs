/*
 LAB 7.03 — ECDSA on secp256k1 (25 min)
 Goal: sign digest, verify, inspect r/s and recover public key.
 Reference: https://csrc.nist.gov/pubs/fips/186-5/final (ECDSA algorithm; secp256k1 is blockchain curve)
*/
import assert from 'node:assert/strict';
import {sha256} from '@noble/hashes/sha256';
import {secp256k1 as ec} from '@noble/curves/secp256k1';
const H=x=>sha256(Buffer.from(x));
const privateKey=ec.utils.randomPrivateKey(),pub=ec.getPublicKey(privateKey,true);
const msg='chain=lab;nonce=7;to=Bob;amount=10',digest=H(msg);
const sig=ec.sign(digest,privateKey,{prehash:false,lowS:true});
assert(ec.verify(sig,digest,pub,{prehash:false,lowS:true}));
assert(!ec.verify(sig,H(msg.replace('10','100')),pub,{prehash:false,lowS:true}));
assert(!ec.verify(sig,digest,ec.getPublicKey(ec.utils.randomPrivateKey()),{prehash:false,lowS:true}));
const raw=sig.toCompactRawBytes(),der=sig.toDERRawBytes();
assert.equal(raw.length,64);assert(ec.Signature.fromDER(der).r===sig.r);
assert.deepEqual(sig.recoverPublicKey(digest).toBytes(true),pub);
console.log({r:sig.r.toString(16),s:sig.s.toString(16),recovery:sig.recovery,compactBytes:raw.length,derBytes:der.length});
console.log('PASS: signature, altered data, wrong pubkey, recovery.');
/*
 Equations: R=kG, r=R.x mod n, s=k^-1(e+r*d) mod n.
 Verify: w=s^-1, u1=e*w, u2=r*w, check x(u1G+u2Q) mod n == r.
 Expected: compact 64 bytes, DER typically 70-72 bytes (variable), recovery bit(s) separate.
 Exercise: change one byte of digest. Answer: verification fails.
 Real Bitcoin/Ethereum signing uses specific hash, transaction serialization and recovery encoding.
*/
