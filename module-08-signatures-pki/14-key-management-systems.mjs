/*
 LAB 8.14 — Key Management Systems (KMS): envelope encryption (25 min)
 Goal: separate KEK and DEK, key IDs/versions, AAD encryption context and rewrap.
 LOCAL software model, not a managed cloud KMS or authorized credentials.
 Reference: https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final
*/
import assert from 'node:assert/strict';
import {randomBytes,createCipheriv,createDecipheriv} from 'node:crypto';
function seal(key,plain,aad){
 const nonce=randomBytes(12),c=createCipheriv('aes-256-gcm',key,nonce,{authTagLength:16});c.setAAD(aad);
 return {nonce,ct:Buffer.concat([c.update(plain),c.final()]),tag:c.getAuthTag()};
}
function open(key,p,aad){
 const d=createDecipheriv('aes-256-gcm',key,p.nonce,{authTagLength:16});d.setAAD(aad);d.setAuthTag(p.tag);
 return Buffer.concat([d.update(p.ct),d.final()]);
}
const encode=(...args)=>Buffer.from(JSON.stringify(args));
class LocalKMS{
 #keys=new Map([['kek-v1',randomBytes(32)]]);#active='kek-v1';#version=1;
 #allowed(actor){assert.equal(actor,'app-service','AccessDenied');}
 generateDataKey(actor,context){
   this.#allowed(actor);const dek=randomBytes(32),id=this.#active;
   return {plaintextKey:dek,wrapped:{id,...seal(this.#keys.get(id),dek,encode('wrap/v1',id,context))}};
 }
 decryptDataKey(actor,wrapped,context){
   this.#allowed(actor);assert(this.#keys.has(wrapped.id),'Unknown key version');
   return open(this.#keys.get(wrapped.id),wrapped,encode('wrap/v1',wrapped.id,context));
 }
 rotate(actor){assert.equal(actor,'kms-admin');this.#active='kek-v'+(++this.#version);this.#keys.set(this.#active,randomBytes(32));}
 rewrap(actor,old,context){
   const dek=this.decryptDataKey(actor,old,context),id=this.#active;
   try{return {id,...seal(this.#keys.get(id),dek,encode('wrap/v1',id,context))};}finally{dek.fill(0);}
 }
 retire(actor,id){assert.equal(actor,'kms-admin');assert.notEqual(id,this.#active);this.#keys.delete(id);}
}
const kms=new LocalKMS(),actor='app-service',context='tenant-42/wallet-backup';
const data=kms.generateDataKey(actor,context),p=seal(data.plaintextKey,Buffer.from('demo encrypted wallet metadata'),encode('payload/v1',context));
data.plaintextKey.fill(0);
let record={wrapped:data.wrapped,payload:p};
// Storage only retains wrapped DEK, ciphertext, nonce, tag and context; master KEK stays in KMS model.
function read(contextToUse,stored=record){
 const dek=kms.decryptDataKey(actor,stored.wrapped,contextToUse);
 try{return open(dek,stored.payload,encode('payload/v1',contextToUse)).toString();}finally{dek.fill(0);}
}
assert.equal(read(context),'demo encrypted wallet metadata');
assert.throws(()=>kms.decryptDataKey('outsider',record.wrapped,context),/AccessDenied/);
assert.throws(()=>read('other-tenant'));
kms.rotate('kms-admin');
const old=record;record={...record,wrapped:kms.rewrap(actor,record.wrapped,context)};
assert.equal(record.wrapped.id,'kek-v2');assert.deepEqual(record.payload,old.payload);
assert.equal(read(context),'demo encrypted wallet metadata');
kms.retire('kms-admin','kek-v1');assert.throws(()=>read(context,old),/Unknown/);assert.equal(read(context),'demo encrypted wallet metadata');
console.log('Wrap version:',old.wrapped.id,'->',record.wrapped.id,'payload unchanged: true','PASS.');
/*
 KEK is managed master encryption key; DEK encrypts data. Envelope encryption supports rotation/rewrapping
 without rewriting the bulk encrypted payload. For key compromise, rotation alone may be insufficient.
 Exercise: try wrong encryption context. Answer: authenticated decryption rejects.
 Role strings are simulated policy labels, NOT authentication. Real KMS has IAM, audit logs, durable metadata,
 lifecycle permissions, provider APIs and HSM-backed options. Buffer.fill is best effort, not assured erasure.
*/
