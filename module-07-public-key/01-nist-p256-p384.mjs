/*
 LAB 7.01 — NIST P-256 and P-384 (20 min)
 Goal: compare elliptic-curve group operations, ECDH and key encodings.
 Reference: https://csrc.nist.gov/pubs/sp/800/186/final
 Run: node module-07-public-key/01-nist-p256-p384.mjs
*/
import assert from 'node:assert/strict';
import {randomBytes,hkdfSync} from 'node:crypto';
import {p256,p384} from '@noble/curves/nist';
const rows=[];
for(const [name,curve,width] of [['P-256',p256,32],['P-384',p384,48]]){
  const a=curve.utils.randomPrivateKey(),b=curve.utils.randomPrivateKey();
  const A=curve.getPublicKey(a,true),B=curve.getPublicKey(b,true);
  const point=curve.Point.fromHex(A);point.assertValidity();
  assert(point.equals(curve.Point.fromHex(point.toBytes(false))));
  assert.equal(A.length,width+1);assert.equal(point.toBytes(false).length,2*width+1);
  // ECDH: library returns encoded shared point; extract fixed-width x coordinate.
  const Sa=curve.getSharedSecret(a,B,true).subarray(1);
  const Sb=curve.getSharedSecret(b,A,true).subarray(1);
  assert.deepEqual(Sa,Sb);
  const salt=randomBytes(32),hash=width===32?'sha256':'sha384';
  const derive=s=>Buffer.from(hkdfSync(hash,s,salt,Buffer.from('ecdh-lab/v1/'+name),32));
  assert.deepEqual(derive(Sa),derive(Sb));
  // Group law: 2G = G+G and nG=identity (check via (n-1)G+G).
  const G=curve.Point.BASE,n=curve.CURVE.n;
  assert(G.multiply(2n).equals(G.add(G)));
  assert(G.multiply(n-1n).add(G).equals(curve.Point.ZERO));
  rows.push({curve:name,scalarBytes:a.length,compressedBytes:A.length,uncompressedBytes:point.toBytes(false).length,ecdhXBytes:Sa.length});
}
console.table(rows);console.log('PASS: both curves, point encoding, ECDH and derived-key agreement.');
/*
 Expected: 33/65 bytes (P-256), 49/97 bytes (P-384); approximate classical security 128/192 bits.
 P-256 is secp256r1, NOT secp256k1 (Bitcoin/Ethereum ECDSA). ECDH is not authentication.
 Exercise: try parsing a P-384 key as P-256. Answer: invalid length/point.
 Production must authenticate peers, validate points and bind protocol transcript to key derivation.
*/
