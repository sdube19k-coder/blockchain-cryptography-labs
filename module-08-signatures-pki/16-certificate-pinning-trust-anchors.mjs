/*
 LAB 8.16 — Certificate pinning and trust anchors (30 min)
 Goal: real X.509 path+hostname verification, SPKI pins, reissue, key rotation and rogue CA.
 Requires OpenSSL 3.x CLI. Reference: https://www.rfc-editor.org/rfc/rfc5280
*/
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,writeFileSync,readFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {X509Certificate,createHash,timingSafeEqual} from 'node:crypto';
const dir=mkdtempSync(join(tmpdir(),'pin-lab-'));
const run=(...args)=>spawnSync('openssl',args,{cwd:dir,encoding:'utf8'});
const ossl=(...args)=>{const r=run(...args);if(r.status!==0)throw Error(r.error??r.stderr);return r.stdout;};
const cert=p=>new X509Certificate(readFileSync(join(dir,p)));
const pin=p=>createHash('sha256').update(cert(p).publicKey.export({format:'der',type:'spki'})).digest();
const certHash=p=>createHash('sha256').update(cert(p).raw).digest();
try{
 for(const name of ['trusted','rogue'])ossl('req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes','-keyout',name+'.key','-out',name+'.pem','-days','5','-subj','/CN='+name+' Root','-addext','basicConstraints=critical,CA:TRUE,pathlen:0','-addext','keyUsage=critical,keyCertSign,cRLSign');
 for(const name of ['first','next'])ossl('req','-new','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes','-keyout',name+'.key','-out',name+'.csr','-subj','/CN=localhost');
 writeFileSync(join(dir,'server.ext'),'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n');
 function issue(csr,ca,out,serial){
   ossl('x509','-req','-in',csr+'.csr','-CA',ca+'.pem','-CAkey',ca+'.key','-set_serial',serial,'-days','2','-out',out+'.pem','-extfile','server.ext');
 }
 issue('first','trusted','initial','0x1001');issue('first','trusted','renewed','0x1002');
 issue('next','trusted','rotated','0x1003');issue('first','rogue','rogueleaf','0x2001');
 const activePin=pin('initial.pem'),backupPin=pin('rotated.pem');
 assert.deepEqual(activePin,pin('renewed.pem'));assert.notDeepEqual(certHash('initial.pem'),certHash('renewed.pem'));
 function validate(pem,pins,host='localhost'){
   // BOTH normal PKI validation and pin must pass. Never let a matching pin bypass trust.
   const chain=run('verify','-CAfile','trusted.pem','-purpose','sslserver','-verify_hostname',host,pem);
   if(chain.status!==0)return {ok:false,reason:'PKI'};
   const spki=pin(pem);
   return pins.some(p=>p.length===spki.length&&timingSafeEqual(p,spki))?{ok:true,reason:'PKI + pin'}:{ok:false,reason:'pin mismatch'};
 }
 const pins=[activePin,backupPin];
 assert(validate('initial.pem',pins).ok);assert(validate('renewed.pem',pins).ok);
 assert(!validate('rotated.pem',[activePin]).ok);assert(validate('rotated.pem',pins).ok);
 assert.deepEqual(pin('rogueleaf.pem'),activePin);assert.equal(validate('rogueleaf.pem',pins).reason,'PKI');
 assert.equal(validate('initial.pem',pins,'wrong.lab').reason,'PKI');
 console.log('sha256 SPKI primary:',activePin.toString('base64'),'backup:',backupPin.toString('base64'));
 console.table(['initial.pem','renewed.pem','rotated.pem','rogueleaf.pem'].map(p=>({cert:p,...validate(p,pins)})));
 console.log('PASS: root trust, SAN, same-key renewal and pin rotation.');
}finally{rmSync(dir,{recursive:true,force:true});}
/*
 Trust anchor = independently trusted CA/public key. Certificate pin = digest of a certificate or SPKI.
 Same-key renewal changes certificate fingerprint, not SPKI pin. New key requires backup/new pin first.
 Exercise: remove backup pin and validate rotated leaf. Answer: outage/pin mismatch.
 Do not bypass normal TLS validation to implement pinning. Do not use browser HPKP; manage app-level pins
 only with recovery/rollover plan. This lab verifies certificate files offline, not a live TLS socket.
*/
