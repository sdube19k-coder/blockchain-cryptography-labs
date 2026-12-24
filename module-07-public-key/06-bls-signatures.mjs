/*
 LAB 7.06 — BLS signatures on BLS12-381 (25 min)
 Goal: hash-to-curve, pairings and verify individual signatures.
 Model: minimal-public-key-size variant (G1 public key, G2 signature).
 Reference: https://www.ietf.org/archive/id/draft-irtf-cfrg-bls-signature-05.html
*/
import assert from 'node:assert/strict';
import {bls12_381 as bls} from '@noble/curves/bls12-381';
const sk=bls.utils.randomPrivateKey(),pk=bls.getPublicKey(sk);
const msg=Buffer.from('validator attestation:slot=42');
const sig=bls.sign(msg,sk);
assert.equal(pk.length,48);assert.equal(sig.length,96);
assert(bls.verify(sig,msg,pk));
assert(!bls.verify(sig,Buffer.from('validator attestation:slot=43'),pk));
const P=bls.G1.Point.fromHex(pk),S=bls.G2.Point.fromHex(sig),H=bls.G2.hashToCurve(msg);
P.assertValidity();S.assertValidity();
// e(P,H(m)) = e(G1 generator,S)
assert(bls.fields.Fp12.eql(bls.pairing(P,H),bls.pairing(bls.G1.Point.BASE,S)));
console.log('Public key bytes:',pk.length,'Signature bytes:',sig.length,'Pairing equation valid');
console.log('PASS.');
/*
 BLS uses pairing-friendly curves; BLS requires hash-to-curve, not hash-to-scalar times a public generator.
 Ethereum consensus uses BLS12-381 with protocol-specific DST/SSZ signing roots and PoP variant.
 Exercise: verify with different public key. Answer: false.
 This generic BLS lab does not implement Ethereum consensus serialization or key registration.
*/
