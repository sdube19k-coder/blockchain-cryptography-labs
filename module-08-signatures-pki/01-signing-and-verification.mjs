/*
 LAB 8.01 — Signing and verification (20 min)
 Goal: construct an unambiguous transaction signing payload; verify with known identity.
 Demonstrates Ed25519 using Node crypto, not an actual chain transaction format.
 Reference: https://www.rfc-editor.org/rfc/rfc8032
*/
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign,verify,createPublicKey} from 'node:crypto';
const alice=generateKeyPairSync('ed25519'),mallory=generateKeyPairSync('ed25519');
const frame=x=>{const b=Buffer.from(String(x));const len=Buffer.alloc(4);len.writeUInt32BE(b.length);return Buffer.concat([len,b]);};
const encode=tx=>Buffer.concat(['blockchain-lab/tx/v1',tx.chainId,tx.sender,tx.receiver,tx.amount,tx.nonce].map(frame));
const tx={chainId:42,sender:'alice',receiver:'bob',amount:10,nonce:0};
const sig=sign(null,encode(tx),alice.privateKey);
const trusted=alice.publicKey.export({type:'spki',format:'pem'});
const identities=new Map([['alice',createPublicKey(trusted)]]);
const valid=(t,s)=>identities.has(t.sender)&&verify(null,encode(t),identities.get(t.sender),s);
assert(valid(tx,sig));
assert(!valid({...tx,amount:1000},sig));
assert(!valid({...tx,chainId:43},sig));
assert(!valid(tx,sign(null,encode(tx),mallory.privateKey)));
assert(valid(tx,sig)); // still cryptographically valid when replayed
console.log('Public identity:',trusted.trim(),'Signature:',sig.toString('hex'));
console.log('PASS: signature and context. Replays need transaction state.');
/*
 A signature proves possession of an authorized private key for exact message bytes.
 It does not hide data or by itself prove intent, legality, trust, or freshness.
 Exercise: include recipient and nonce in verification; tamper them. Answer: signature fails.
 Real blockchain verification additionally checks balance, nonce/state, chain ID, authorization and consensus.
*/
