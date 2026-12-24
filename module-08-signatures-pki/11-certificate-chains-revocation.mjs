/*
 LAB 8.11 — Certificate chains and revocation (30 min)
 Goal: root -> intermediate -> leaf; validate chain, demonstrate CRL issuance and revocation.
 Requires OpenSSL 3.x CLI (local only). Reference: https://www.rfc-editor.org/rfc/rfc5280
*/
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdirSync,mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
const dir=mkdtempSync(join(tmpdir(),'chain-lab-'));
const run=(...args)=>spawnSync('openssl',args,{cwd:dir,encoding:'utf8'});
const ossl=(...args)=>{const r=run(...args);if(r.status!==0)throw Error(r.error??r.stderr);return r.stdout;};
const put=(p,s)=>writeFileSync(join(dir,p),s);
try{
 ossl('req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes','-keyout','root.key','-out','root.pem','-days','7','-subj','/CN=Lab Root CA','-addext','basicConstraints=critical,CA:TRUE,pathlen:1','-addext','keyUsage=critical,keyCertSign,cRLSign','-addext','subjectKeyIdentifier=hash');
 ossl('req','-new','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes','-keyout','int.key','-out','int.csr','-subj','/CN=Lab Intermediate CA');
 put('int.ext','basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n');
 ossl('x509','-req','-in','int.csr','-CA','root.pem','-CAkey','root.key','-set_serial','0x1000','-days','5','-out','int.pem','-extfile','int.ext');
 mkdirSync(join(dir,'newcerts'));put('index.txt','');put('serial','1001\n');put('crlnumber','1000\n');
 put('ca.cnf',`[ca]
default_ca=issuer
[issuer]
database=index.txt
new_certs_dir=newcerts
serial=serial
crlnumber=crlnumber
certificate=int.pem
private_key=int.key
default_md=sha256
default_days=2
default_crl_days=2
policy=policy_any
x509_extensions=leaf
[policy_any]
commonName=supplied
[leaf]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:peer.lab
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
`);
 ossl('req','-new','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes','-keyout','leaf.key','-out','leaf.csr','-subj','/CN=peer.lab');
 ossl('ca','-batch','-config','ca.cnf','-in','leaf.csr','-out','leaf.pem','-notext');
 const path=['verify','-CAfile','root.pem','-untrusted','int.pem','-purpose','sslserver','-verify_hostname','peer.lab'];
 console.log('Valid chain:',ossl(...path,'leaf.pem').trim());
 assert.notEqual(run('verify','-CAfile','root.pem','leaf.pem').status,0); // missing intermediate
 ossl('ca','-config','ca.cnf','-gencrl','-out','before.crl');
 assert.equal(run(...path,'-crl_check','-CRLfile','before.crl','leaf.pem').status,0);
 ossl('ca','-config','ca.cnf','-revoke','leaf.pem','-crl_reason','keyCompromise');
 ossl('ca','-config','ca.cnf','-gencrl','-out','after.crl');
 const rejected=run(...path,'-crl_check','-CRLfile','after.crl','leaf.pem');
 assert.notEqual(rejected.status,0);assert.match(rejected.stderr,/certificate revoked/i);
 // Without a configured revocation check the signature and chain still validate!
 assert.equal(run(...path,'leaf.pem').status,0);
 console.log('Revoked verification:',rejected.stderr.trim());console.log('PASS: valid chain, missing issuer, actual CRL revocation.');
}finally{rmSync(dir,{recursive:true,force:true});}
/*
 Root is trust anchor; intermediate is untrusted until path checked. CRL signed by issuing CA.
 This example checks the end-entity revocation with -crl_check, not every CA.
 OCSP is another status mechanism, not implemented. A CRL must be authentic, fresh and consulted.
 Exercise: verify without CRL after revocation. Answer: cryptographic path still passes, highlighting policy.
*/
