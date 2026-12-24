/*
 LAB 8.09 — X.509 certificates (20 min)
 Goal: create a local self-signed EC certificate, parse fields, verify signature,
 inspect SAN, dates, serial and key fingerprint. Requires OpenSSL 3.x in PATH.
 Reference: https://www.rfc-editor.org/rfc/rfc5280
*/
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,readFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {X509Certificate,createHash,createPrivateKey} from 'node:crypto';
const dir=mkdtempSync(join(tmpdir(),'x509-lab-'));
function ossl(...args){
 const r=spawnSync('openssl',args,{cwd:dir,encoding:'utf8'});if(r.status!==0)throw Error(r.error??r.stderr);return r.stdout;
}
try{
 ossl('req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes','-keyout','leaf.key','-out','leaf.pem','-days','2','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost,IP:127.0.0.1','-addext','basicConstraints=critical,CA:FALSE','-addext','keyUsage=critical,digitalSignature','-addext','extendedKeyUsage=serverAuth');
 const cert=new X509Certificate(readFileSync(join(dir,'leaf.pem')));
 assert(cert.verify(cert.publicKey));assert(cert.checkPrivateKey(createPrivateKey(readFileSync(join(dir,'leaf.key')))));
 assert.equal(cert.checkHost('localhost'),'localhost');assert.equal(cert.checkIP('127.0.0.1'),'127.0.0.1');
 assert.equal(cert.checkHost('wrong.example'),undefined);assert(!cert.ca);
 const now=Date.now();assert(now>=Date.parse(cert.validFrom)&&now<Date.parse(cert.validTo));
 const fingerprint=createHash('sha256').update(cert.raw).digest('hex').toUpperCase();
 assert.equal(cert.fingerprint256.replaceAll(':',''),fingerprint);
 console.log({subject:cert.subject,issuer:cert.issuer,serial:cert.serialNumber,SAN:cert.subjectAltName,validFrom:cert.validFrom,validTo:cert.validTo,ca:cert.ca,fingerprint:cert.fingerprint256});
 console.log('PASS: actual certificate fields, signature, key match and hostname.');
}finally{rmSync(dir,{recursive:true,force:true});}
/*
 Self-signed means issuer signs its own public key certificate, not automatically trusted by a client.
 A cert includes identity, subject public key, issuer, validity, extensions and CA signature — NOT private key.
 Exercise: checkHost("other.example"). Answer: undefined. Public identity generally comes from SAN.
 Files are temporary and deleted; teaching certificates and keys must not be reused.
*/
