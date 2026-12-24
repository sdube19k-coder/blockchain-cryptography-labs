/*
 LAB 8.08 — FROST two-round threshold Schnorr (40 min)
 Goal: 2-of-3 Ristretto255/SHA-512 signing, commitment binding, partial verification,
 and exact RFC 9591 Appendix E.3 test vector. Local classroom trusted dealer.
 Reference: https://www.rfc-editor.org/rfc/rfc9591.html
*/
import assert from 'node:assert/strict';
import {createHash,randomBytes} from 'node:crypto';
import {ristretto255} from '@noble/curves/ed25519';
const P=ristretto255.Point,G=P.BASE;
const q=2n**252n+27742317777372353535851937790883648493n;
const mod=x=>((x%q)+q)%q;
const hex=x=>Buffer.from(x).toString('hex'),B=x=>Buffer.from(x,'hex');
const fromLE=x=>BigInt('0x'+hex(Buffer.from(x).reverse()));
const le=x=>Buffer.from(mod(x).toString(16).padStart(64,'0'),'hex').reverse();
const mul=(p,k)=>mod(k)===0n?P.ZERO:p.multiply(mod(k));
const pow=(a,e)=>{let r=1n;for(a=mod(a);e;e>>=1n,a=mod(a*a))if(e&1n)r=mod(r*a);return r;};
const inv=x=>{assert(mod(x)!==0n);return pow(x,q-2n);};
const ctx=Buffer.from('FROST-RISTRETTO255-SHA512-v1');
const hash=(label,...parts)=>createHash('sha512').update(ctx).update(label).update(Buffer.concat(parts)).digest();
const scalar=(label,...parts)=>mod(fromLE(hash(label,...parts)));
const nonce=(sk,rand)=>scalar('nonce',rand,le(sk));
const lambda=(id,ids)=>ids.filter(j=>j!==id).reduce((a,j)=>mod(a*j*inv(j-id)),1n);
const challenge=(R,Y,m)=>scalar('chal',R.toBytes(),Y.toBytes(),m);
const randomScalar=()=>mod(fromLE(randomBytes(64)));
function setup(s,a){
 const ids=[1n,2n,3n],shares=new Map(ids.map(i=>[i,mod(s+a*i)]));
 return {Y:mul(G,s),shares,publicShares:new Map(ids.map(i=>[i,mul(G,shares.get(i))]))};
}
function session(group,ids,msg,randomness){
 assert(ids.length>=2&&new Set(ids).size===ids.length&&ids.every((id,i)=>group.publicShares.has(id)&&(i===0||id>ids[i-1])));
 // Round 1: fresh randomness per nonce; only D,E points are public.
 const round1=ids.map((id,i)=>{
   const sk=group.shares.get(id),d=nonce(sk,randomness?.[i][0]??randomBytes(32)),e=nonce(sk,randomness?.[i][1]??randomBytes(32));
   const D=mul(G,d),E=mul(G,e);assert(!D.equals(P.ZERO)&&!E.equals(P.ZERO));
   return {id,d,e,D,E,used:false};
 });
 const commitmentList=Buffer.concat(round1.flatMap(p=>[le(p.id),p.D.toBytes(),p.E.toBytes()]));
 const prefix=Buffer.concat([group.Y.toBytes(),hash('msg',msg),hash('com',commitmentList)]);
 const rho=new Map(ids.map(id=>[id,scalar('rho',prefix,le(id))]));
 const R=round1.reduce((sum,p)=>sum.add(p.D.add(mul(p.E,rho.get(p.id)))),P.ZERO);
 assert(!R.equals(P.ZERO));
 const c=challenge(R,group.Y,msg);
 // Round 2: signers bind their shares to the exact signer list, message and commitments.
 function signShare(p){
   assert(!p.used);p.used=true;
   const z=mod(p.d+rho.get(p.id)*p.e+lambda(p.id,ids)*group.shares.get(p.id)*c);
   p.d=0n;p.e=0n;return z; // illustrative state, not guaranteed secure erasure
 }
 const verifyShare=(p,z)=>z>=0n&&z<q&&mul(G,z).equals(p.D.add(mul(p.E,rho.get(p.id))).add(mul(group.publicShares.get(p.id),mod(c*lambda(p.id,ids)))));
 const zs=round1.map(signShare);
 assert.throws(()=>signShare(round1[0]));assert(round1.every((p,i)=>verifyShare(p,zs[i])));
 assert(!verifyShare(round1[0],mod(zs[0]+1n)));
 const z=zs.reduce((a,b)=>mod(a+b),0n);
 return {R,z,zs,signature:Buffer.concat([R.toBytes(),le(z)])};
}
function verify(signature,Y,msg){
 try{
   if(signature.length!==64||Y.equals(P.ZERO))return false;
   const R=P.fromHex(signature.subarray(0,32)),z=fromLE(signature.subarray(32));
   return !R.equals(P.ZERO)&&z<q&&mul(G,z).equals(R.add(mul(Y,challenge(R,Y,msg))));
 }catch{return false;}
}
// RFC 9591 E.3 — fixed PUBLIC test inputs only, never use for actual signing.
const test=setup(fromLE(B('1b25a55e463cfd15cf14a5d3acc3d15053f08da49c8afcf3ab265f2ebc4f970b')),
 fromLE(B('410f8b744b19325891d73736923525a4f596c805d060dfb9c98009d34e3fec02')));
assert.equal(hex(test.Y.toBytes()),'e2a62f39eede11269e3bd5a7d97554f5ca384f9f6d3dd9c3c0d05083c7254f57');
const randoms=[
 [B('f595a133b4d95c6e1f79887220c8b275ce6277e7f68a6640e1e7140f9be2fb5c'),B('34dd1001360e3513cb37bebfabe7be4a32c5bb91ba19fbd4360d039111f0fbdc')],
 [B('daa0cf42a32617786d390e0c7edfbf2efbd428037069357b5173ae61d6dd5d5e'),B('b4387e72b2e4108ce4168931cc2c7fcce5f345a5297368952c18b5fc8473f050')]
];
const vector=session(test,[1n,3n],Buffer.from('test'),randoms);
assert.equal(hex(vector.signature),'fc45655fbc66bbffad654ea4ce5fdae253a49a64ace25d9adb62010dd9fb25552164141787162e5b4cab915b4aa45d94655dbb9ed7c378a53b980a0be220a802');
assert(verify(vector.signature,test.Y,Buffer.from('test')));
const group=setup(randomScalar(),randomScalar()),msg=Buffer.from('threshold signing demonstration');
const fresh=session(group,[1n,2n],msg);
assert(verify(fresh.signature,group.Y,msg));assert(!verify(fresh.signature,group.Y,Buffer.from('changed')));
assert.throws(()=>session(group,[1n],msg));assert.throws(()=>session(group,[1n,1n],msg));
console.log('RFC E.3 signature:',hex(vector.signature));
console.log('Fresh signature bytes:',fresh.signature.length,'PASS.');
/*
 FROST: 2 rounds, two commitments per signer, per-signer binding factor, Lagrange weights.
 z_i=d_i+rho_i*e_i+lambda_i*share_i*c; aggregate z=sum(z_i); verify zG=R+cY.
 Expected: RFC vector exact match; any authorized 2-of-3 subset can sign without reconstructing secret.
 Exercise: change subset to [2n,3n] with FRESH randomness. Answer: valid under same group key.
 No DKG, network transcript validation, durable nonce store or hardened side-channel handling. Not production.
*/
