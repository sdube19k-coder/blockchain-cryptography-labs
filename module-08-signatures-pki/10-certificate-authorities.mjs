/*
 LAB 8.10 — Certificate Authorities and CSR issuance (25 min)
 Goal: self-signed root -> applicant CSR -> CA-issued leaf; verify with trusted root.
 Requires OpenSSL 3.x CLI. Local test CA only.
 Reference: https://www.rfc-editor.org/rfc/rfc5280 ; https://www.rfc-editor.org/rfc/rfc2986
*/
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,readFileSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {X509Certificate} from 'node:crypto';
const dir=mkdtempSync(join(tmpdir(),'ca-lab-'));
const run=(...args)=>spawnSync('openssl',args,{cwd:dir,encoding:'utf8'});
const ossl=(...args)=>{const r=run(...args);if(r.status!==0)throw Error(r.error??r.stderr);return r.stdout;};
try{
 ossl('req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes','-keyout','ca.key','-out','ca.pem','-days','5','-subj','/CN=Teaching Root CA','-addext','basicConstraints=critical,CA:TRUE,pathlen:0','-addext','keyUsage=critical,keyCertSign,cRLSign','-addext','subjectKeyIdentifier=hash');
 ossl('req','-new','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes','-keyout','peer.key','-out','peer.csr','-subj','/CN=peer.lab','-addext','subjectAltName=DNS:peer.lab');
 ossl('req','-in','peer.csr','-verify','-noout'); // proof of possession, NOT proof of identity
 // CA policy explicitly supplies extensions; never blindly trust applicant-requested CA rights.
 writeFileSync(join(dir,'leaf.ext'),'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:peer.lab\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n');
 ossl('x509','-req','-in','peer.csr','-CA','ca.pem','-CAkey','ca.key','-set_serial','0x1001','-days','2','-out','peer.pem','-extfile','leaf.ext');
 const root=new X509Certificate(readFileSync(join(dir,'ca.pem'))),leaf=new X509Certificate(readFileSync(join(dir,'peer.pem')));
 assert(root.ca&&!leaf.ca);assert(leaf.checkIssued(root));assert(leaf.verify(root.publicKey));assert(!leaf.verify(leaf.publicKey));
 console.log(ossl('verify','-CAfile','ca.pem','-purpose','sslserver','-verify_hostname','peer.lab','peer.pem').trim());
 assert.notEqual(run('verify','-CAfile','ca.pem','-verify_hostname','wrong.lab','peer.pem').status,0);
 assert.notEqual(run('verify','-no-CAfile','-no-CApath','-no-CAstore','peer.pem').status,0);
 console.log('Issuer:',leaf.issuer,'Subject:',leaf.subject,'PASS.');
}finally{rmSync(dir,{recursive:true,force:true});}
/*
 CSR signed by applicant proves possession. CA must separately validate identity/authorization
 and issue only permitted extensions; private key never needs to be supplied in CSR.
 Blockchain: Fabric CA enrolls identities for its MSP/trust configuration; this lab shows generic PKI.
 Exercise: request a CA:TRUE CSR extension. Answer: issuance policy overrides applicant extensions.
*/
