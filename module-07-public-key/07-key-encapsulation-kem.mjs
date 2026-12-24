/*
 LAB 7.07 — Key encapsulation mechanisms (25 min)
 Goal: keygen, encapsulate, decapsulate; compare X25519 DHKEM and ML-KEM-768.
 Requires Node >=24.7 with appropriate OpenSSL provider.
 References: https://csrc.nist.gov/pubs/fips/203/final ; https://www.rfc-editor.org/rfc/rfc9180
*/
import assert from 'node:assert/strict';
import {generateKeyPairSync,encapsulate,decapsulate} from 'node:crypto';
const rows=[];
for(const type of ['x25519','ml-kem-768']){
  const receiver=generateKeyPairSync(type);
  // Sender only needs recipient's public key.
  const {sharedKey,ciphertext}=encapsulate(receiver.publicKey);
  const recovered=decapsulate(receiver.privateKey,ciphertext);
  assert.deepEqual(recovered,sharedKey);assert.equal(sharedKey.length,32);
  assert.equal(ciphertext.length,type==='x25519'?32:1088);
  const another=encapsulate(receiver.publicKey);
  assert.notDeepEqual(another.sharedKey,sharedKey);
  const wrong=generateKeyPairSync(type);
  assert.notDeepEqual(decapsulate(wrong.privateKey,ciphertext),sharedKey);
  const changed=Buffer.from(ciphertext);changed[0]^=1;
  let tampered;
  try {tampered=decapsulate(receiver.privateKey,changed);} catch {/* invalid encoding can be rejected */}
  if(tampered) assert.notDeepEqual(tampered,sharedKey);
  rows.push({type,encapsulationBytes:ciphertext.length,sharedKeyBytes:sharedKey.length,agreement:true});
}
console.table(rows);console.log('PASS: both KEMs and wrong-key/tamper checks.');
/*
 KEM returns (encapsulation, shared secret); it does NOT encrypt an arbitrary user message.
 ML-KEM uses implicit rejection: an invalid same-length ciphertext may yield a different pseudorandom
 shared secret rather than a visible error; authenticated encryption detects the mismatch.
 X25519 DHKEM is classical; ML-KEM is designed for post-quantum resistance.
 Exercise: encapsulate twice. Answer: fresh independent secrets. Authenticate recipient keys!
*/
