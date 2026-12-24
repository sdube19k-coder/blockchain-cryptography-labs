/*
 LAB 8.15 — Key lifecycle management (25 min)
 Goal: generation, activation, rotation, deactivation, compromise and destruction.
 Model policy for signing keys with an educational trusted archive log.
 Reference: https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final
*/
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign,verify,createHash} from 'node:crypto';
const registry=new Map(),archive=new Set(),audit=[];
const transitions={PREACTIVE:['ACTIVE','DESTROYED'],ACTIVE:['DEACTIVATED','COMPROMISED'],DEACTIVATED:['COMPROMISED','DESTROYED'],COMPROMISED:['DESTROYED'],DESTROYED:[]};
const change=(id,from,to)=>{
 const item=registry.get(id);assert(item&&item.state===from&&transitions[from]?.includes(to),'Invalid state transition');
 item.state=to;audit.push({id,from,to});
};
const create=id=>{
 assert(!registry.has(id));const pair=generateKeyPairSync('ed25519');
 registry.set(id,{state:'PREACTIVE',...pair});audit.push({id,from:'NONE',to:'PREACTIVE'});
};
const encode=(id,m)=>Buffer.from(JSON.stringify(['key-lifecycle/v1',id,m]));
const logId=r=>createHash('sha256').update(encode(r.id,r.message)).update(r.sig).digest('hex');
function signActive(id,message){
 const k=registry.get(id);assert(k?.state==='ACTIVE'&&k.privateKey,'Key not active');
 const r={id,message,sig:sign(null,encode(id,message),k.privateKey)};
 archive.add(logId(r));return r; // trusted archive must protect/bind evidence at signing time
}
function verifyArchived(r){
 const k=registry.get(r.id);
 return !!k&&['ACTIVE','DEACTIVATED','DESTROYED'].includes(k.state)&&!k.revoked&&archive.has(logId(r))&&verify(null,encode(r.id,r.message),k.publicKey,r.sig);
}
create('v1');assert.throws(()=>signActive('v1','before activation'));
change('v1','PREACTIVE','ACTIVE');assert.throws(()=>change('v1','ACTIVE','PREACTIVE'));const first=signActive('v1','record A');
create('v2');change('v2','PREACTIVE','ACTIVE');change('v1','ACTIVE','DEACTIVATED');
assert.throws(()=>signActive('v1','old key'));assert(verifyArchived(first));
const second=signActive('v2','record B');assert(verifyArchived(second));
assert(!verifyArchived({...second,message:'forged record'}));
change('v1','DEACTIVATED','DESTROYED');delete registry.get('v1').privateKey;assert(verifyArchived(first));
change('v2','ACTIVE','COMPROMISED');registry.get('v2').revoked=true;assert(!verifyArchived(second));assert.throws(()=>signActive('v2','bad'));
change('v2','COMPROMISED','DESTROYED');delete registry.get('v2').privateKey;
assert(!verifyArchived(second)); // conservative policy keeps compromised historical key rejected
create('v3');change('v3','PREACTIVE','ACTIVE');assert(verifyArchived(signActive('v3','record C')));
console.table(audit);console.log('PASS: state transitions, rotation, old public verifiability, compromise rejection.');
/*
 Active key signs; deactivated private key no longer signs, public verification can remain needed.
 Revocation status must persist after private destruction. Actual archive needs trusted timestamps/audit log,
 not message-supplied time. Historical compromise evaluation depends on trusted evidence and policy.
 Exercise: attempt ACTIVE -> PREACTIVE. Answer: forbidden in this model. Rotation needs explicit authorization.
 In-memory deletion is not secure erasure; actual destruction includes backups/replicas and audit evidence.
*/
