/*
 LAB 7.08 — Hybrid encryption (KEM + DEM) (25 min)
 Goal: encrypt arbitrary-length plaintext with ML-KEM-768 + HKDF + AES-256-GCM.
 Uses real primitives; teaching-only packet format, NOT RFC 9180 HPKE.
 Reference: https://csrc.nist.gov/pubs/fips/203/final ; https://www.rfc-editor.org/rfc/rfc9180
*/
import assert from 'node:assert/strict';
import {generateKeyPairSync,encapsulate,decapsulate,hkdfSync,createHash,createCipheriv,createDecipheriv,randomBytes} from 'node:crypto';
const receiver=generateKeyPairSync('ml-kem-768');
const frame=x=>{const n=Buffer.alloc(4);n.writeUInt32BE(x.length);return Buffer.concat([n,x]);};
const header=(enc,pub)=>Buffer.concat([frame(Buffer.from('lab-kem-dem/v1/ml-kem-768/aes-256-gcm')),frame(pub.export({format:'der',type:'spki'})),frame(enc)]);
const derive=(secret,aad)=>Buffer.from(hkdfSync('sha256',secret,createHash('sha256').update(aad).digest(),Buffer.from('lab-key/v1'),32));
function encrypt(pub,plaintext){
  const {sharedKey,ciphertext:enc}=encapsulate(pub);
  const aad=header(enc,pub),key=derive(sharedKey,aad),nonce=randomBytes(12);
  const c=createCipheriv('aes-256-gcm',key,nonce,{authTagLength:16});c.setAAD(aad);
  return {enc,nonce,ct:Buffer.concat([c.update(plaintext),c.final()]),tag:c.getAuthTag()};
}
function decrypt(pair,p){
  assert.equal(p.enc.length,1088);assert.equal(p.nonce.length,12);assert.equal(p.tag.length,16);
  const aad=header(p.enc,pair.publicKey),key=derive(decapsulate(pair.privateKey,p.enc),aad);
  const d=createDecipheriv('aes-256-gcm',key,p.nonce,{authTagLength:16});d.setAAD(aad);d.setAuthTag(p.tag);
  return Buffer.concat([d.update(p.ct),d.final()]);
}
const msg=Buffer.alloc(4096,42),packet=encrypt(receiver.publicKey,msg);
assert.deepEqual(decrypt(receiver,packet),msg);
const bad=Buffer.from(packet.ct);bad[0]^=1;
assert.throws(()=>decrypt(receiver,{...packet,ct:bad}));
const enc=Buffer.from(packet.enc);enc[0]^=1;
assert.throws(()=>decrypt(receiver,{...packet,enc}));
assert.throws(()=>decrypt(generateKeyPairSync('ml-kem-768'),packet));
console.log('Encapsulation:',packet.enc.length,'ciphertext:',packet.ct.length,'nonce:',packet.nonce.length,'tag:',packet.tag.length);
console.log('PASS: KEM secret + symmetric payload encryption, tamper and wrong-key rejection.');
/*
 Public-key operation establishes a short secret; AEAD protects bulk data.
 Hybrid here means asymmetric + symmetric encryption, not a classical/PQ combined KEM.
 Exercise: encrypt larger payload; encapsulation remains 1088 bytes, ciphertext scales.
 No sender authentication or replay protection. Use standardized reviewed protocols for production.
*/
