/*
 LAB 8.07 — MuSig2 (BIP327) two-round multisignature (30 min)
 Goal: independent keys -> aggregate x-only key, public nonce rounds, partial verification,
 one BIP340-compatible aggregate signature. Uses @scure/btc-signer BIP327 implementation.
 Reference: https://bips.dev/327/
*/
import assert from 'node:assert/strict';
import * as musig from '@scure/btc-signer/musig2.js';
import {schnorr,secp256k1} from '@noble/curves/secp256k1';
import {sha256} from '@noble/hashes/sha256';
const secrets=Array.from({length:3},()=>secp256k1.utils.randomPrivateKey());
const pubs=secrets.map(musig.IndividualPubkey);
const aggKey=musig.keyAggExport(musig.keyAggregate(pubs));
const msg=sha256(Buffer.from('MuSig2: funding vault 42'));
// Round 1: each participant generates one secret nonce pair and sends ONLY public nonce.
const nonces=secrets.map((sk,i)=>musig.nonceGen(pubs[i],sk,aggKey,msg));
const pubNonces=nonces.map(n=>n.public);
const aggNonce=musig.nonceAggregate(pubNonces);
const session=new musig.Session(aggNonce,pubs,msg);
// Round 2: confirm identical ordered public key list/message/nonce transcript, then sign once.
const partials=secrets.map((sk,i)=>session.sign(nonces[i].secret,sk));
partials.forEach((p,i)=>assert(session.partialSigVerify(p,pubNonces,i)));
const wrong=Buffer.from(partials[0]);wrong[31]^=1;
assert(!session.partialSigVerify(wrong,pubNonces,0));
const signature=session.partialSigAgg(partials);
assert.equal(signature.length,64);
assert(schnorr.verify(signature,msg,aggKey));
assert(!schnorr.verify(signature,sha256(Buffer.from('changed')),aggKey));
console.log('Individual pubkeys:',pubs.length,'aggregate key bytes:',aggKey.length,
 'public nonce bytes each:',pubNonces[0].length,'partial bytes:',partials[0].length,'signature bytes:',signature.length);
console.log('PASS: all partials verified; final BIP340 signature verified.');
/*
 MuSig2 is n-of-n, not general t-of-n. Key aggregation coefficients defend against rogue keys.
 Expected: 3 x 32-byte partial scalars -> ONE 64-byte BIP340 signature (not concatenation).
 Exercise: change ordered key list or message in session. Answer: transcript mismatch/verification failure.
 Never reuse secret nonce material; atomically consume it before returning partial signature.
 No distributed transport, hardware signer or durable nonce store here. Do not deploy this script.
*/
