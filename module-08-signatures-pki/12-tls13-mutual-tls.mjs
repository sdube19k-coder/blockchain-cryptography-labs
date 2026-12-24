/*
 LAB 8.12 — TLS 1.3 and mutual TLS (30 min)
 Goal: genuine local TLS 1.3 handshake, CA trust, hostname verification, client certificate.
 Requires OpenSSL 3.x CLI and Node TCP loopback; no external network.
 Reference: https://www.rfc-editor.org/rfc/rfc8446
*/
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,writeFileSync,readFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import tls from 'node:tls';
const dir=mkdtempSync(join(tmpdir(),'mtls-lab-'));
const file=p=>readFileSync(join(dir,p));
function ossl(...args){const r=spawnSync('openssl',args,{cwd:dir,encoding:'utf8'});if(r.status!==0)throw Error(r.error??r.stderr);}
function issue(name,serial,purpose,san){
 ossl('req','-new','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes','-keyout',name+'.key','-out',name+'.csr','-subj','/CN='+name);
 writeFileSync(join(dir,name+'.ext'),'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage='+purpose+'\nsubjectAltName='+san+'\n');
 ossl('x509','-req','-in',name+'.csr','-CA','root.pem','-CAkey','root.key','-set_serial',serial,'-days','2','-out',name+'.pem','-extfile',name+'.ext');
}
let server;
try{
 ossl('req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes','-keyout','root.key','-out','root.pem','-days','5','-subj','/CN=TLS Lab Root','-addext','basicConstraints=critical,CA:TRUE,pathlen:0','-addext','keyUsage=critical,keyCertSign,cRLSign');
 issue('server','0x1001','serverAuth','DNS:localhost,IP:127.0.0.1');
 issue('client','0x1002','clientAuth','URI:urn:lab:client:alice');
 const versions={minVersion:'TLSv1.3',maxVersion:'TLSv1.3'};
 // Mutual TLS verifies both server and client certificates; no global TLS bypass.
 server=tls.createServer({...versions,ca:file('root.pem'),key:file('server.key'),cert:file('server.pem'),requestCert:true,rejectUnauthorized:true},socket=>{
   assert(socket.authorized);assert.equal(socket.getProtocol(),'TLSv1.3');
   socket.end('mTLS authenticated: '+socket.getPeerCertificate().subject.CN);
 });
 server.on('tlsClientError',()=>{}); // expected on invalid test clients
 await new Promise((res,rej)=>{server.once('error',rej);server.listen(0,'127.0.0.1',res);});
 const port=server.address().port;
 function connect(extra={}){
   return new Promise((res,rej)=>{
     let response='',info;
     const c=tls.connect({host:'127.0.0.1',port,servername:'localhost',ca:file('root.pem'),rejectUnauthorized:true,...versions,...extra});
     c.setTimeout(5000,()=>c.destroy(Error('TLS timeout')));
     c.on('secureConnect',()=>{info={protocol:c.getProtocol(),cipher:c.getCipher().standardName,authorized:c.authorized};});
     c.on('data',d=>response+=d);c.on('error',rej);
     c.on('end',()=>response?res({response,info}):rej(Error('no authenticated response')));
   });
 }
 const creds={key:file('client.key'),cert:file('client.pem')};
 const yes=await connect(creds);
 assert.equal(yes.info.protocol,'TLSv1.3');assert(yes.info.authorized);assert.match(yes.response,/client$/);
 console.log('Accepted:',yes);
 await assert.rejects(()=>connect()); // no client certificate
 await assert.rejects(()=>connect({...creds,servername:'wrong.lab'})); // wrong server identity
 await assert.rejects(()=>connect({...creds,ca:[]})); // wrong trust store
 await assert.rejects(()=>connect({...creds,minVersion:'TLSv1.2',maxVersion:'TLSv1.2'})); // downgrade disallowed by server
 console.log('PASS: actual TLS 1.3 mTLS; absent client cert, hostname, untrusted CA and downgrade rejected.');
}finally{
 if(server?.listening) await new Promise(res=>server.close(res));
 rmSync(dir,{recursive:true,force:true});
}
/*
 TLS 1.3 uses ephemeral key agreement (for this fresh handshake), certificate signatures,
 handshake transcript authentication and AEAD record protection. mTLS also validates client identity.
 Exercise: configure server requestCert:false in local demo. Answer: server-only TLS no client authentication.
 Fabric peers/orderers and service APIs can use mTLS; application still enforces identity-level authorization.
*/
