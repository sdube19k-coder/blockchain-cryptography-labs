/*
 LAB 8.13 — Hardware Security Modules (HSMs): software boundary simulator (25 min)
 Goal: create/sign/destroy by opaque handle; private key stays in a worker.
 No physical HSM or SoftHSM installed: this process model is NOT an HSM, nor FIPS validated.
 Reference: https://docs.oasis-open.org/pkcs11/pkcs11-base/v3.1/os/pkcs11-base-v3.1-os.html
*/
import assert from 'node:assert/strict';
import {fork} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {generateKeyPairSync,randomUUID,sign,verify,createPublicKey} from 'node:crypto';
if(process.argv.includes('--worker')){
 // Represents PKCS#11 token boundary; private keys not returned over IPC.
 const keys=new Map();
 process.on('message',({request,op,handle,payload})=>{
   try{
     if(op==='generate'){
       const pair=generateKeyPairSync('ed25519'),id=randomUUID();
       keys.set(id,pair);
       process.send({request,ok:true,value:{handle:id,publicKey:pair.publicKey.export({type:'spki',format:'pem'})}});
     }else{
       if(!keys.has(handle))throw Error('Unknown key handle');
       const pair=keys.get(handle);
       if(op==='sign'){
         const m=Buffer.from(payload,'base64');if(m.length>4096)throw Error('Message too large');
         process.send({request,ok:true,value:sign(null,m,pair.privateKey).toString('base64')});
       }else if(op==='export-private')throw Error('Non-extractable key');
       else if(op==='destroy'){keys.delete(handle);process.send({request,ok:true,value:true});}
       else throw Error('Unsupported operation');
     }
   }catch(e){process.send({request,ok:false,error:e.message});}
 });
}else{
 const worker=fork(fileURLToPath(import.meta.url),['--worker'],{stdio:['ignore','inherit','inherit','ipc']});
 const pending=new Map();
 worker.on('message',({request,ok,value,error})=>{
   const job=pending.get(request);if(!job)return;
   pending.delete(request);ok?job.resolve(value):job.reject(Error(error));
 });
 worker.on('exit',()=>{for(const job of pending.values())job.reject(Error('Worker exited'));pending.clear();});
 function call(op,handle,payload){
   return new Promise((resolve,reject)=>{
     const request=randomUUID();pending.set(request,{resolve,reject});
     worker.send({request,op,handle,payload},err=>{if(err){pending.delete(request);reject(err);}});
   });
 }
 try{
   const {handle,publicKey}=await call('generate'),msg=Buffer.from('Fabric peer signing demonstration');
   const sig=Buffer.from(await call('sign',handle,msg.toString('base64')),'base64');
   assert(verify(null,msg,createPublicKey(publicKey),sig));assert(!verify(null,Buffer.from('changed'),createPublicKey(publicKey),sig));
   await assert.rejects(()=>call('export-private',handle),/Non-extractable/);
   await call('destroy',handle);await assert.rejects(()=>call('sign',handle,msg.toString('base64')),/Unknown/);
   console.log('Opaque handle:',handle,'signature bytes:',sig.length,'PASS: generate, sign, deny export, retire handle.');
 }finally{worker.kill();}
}
/*
 Real HSMs expose protected key objects (PKCS#11 C_GenerateKeyPair, C_SignInit/C_Sign),
 hardware-backed isolation, attestation/audit and policy options. CKA_EXTRACTABLE=false
 prevents permitted export; backup/replication depend on device policy.
 Exercise: try signing with an arbitrary handle. Answer: rejected. A saved public key verifies old signatures.
 Process isolation cannot defend against privileged OS access or memory inspection, lacks real user authentication,
 secure deletion, tamper resistance and hardware assurance. In Fabric, BCCSP/PKCS11 integration has provider-specific config.
 To extend with real hardware: install vendor PKCS#11 provider, initialize a lab token, login via secure prompt,
 generate non-extractable supported signing key, call C_Sign, verify externally and use vendor lifecycle controls.
*/
