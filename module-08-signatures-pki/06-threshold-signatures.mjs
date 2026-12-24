/*
 LAB 8.06 — Threshold signatures: 2-of-3 threshold BLS (30 min)
 Goal: Shamir shares, signature shares and Lagrange interpolation ON POINTS.
 Classroom trusted dealer, not DKG or audited threshold BLS protocol.
*/
import assert from 'node:assert/strict';
import {bls12_381 as bls} from '@noble/curves/bls12-381';
const F=bls.fields.Fr,G=bls.G1.Point,S=bls.G2.Point;
const mod=x=>F.create(x),rand=()=>BigInt('0x'+Buffer.from(bls.utils.randomPrivateKey()).toString('hex'));
const secret=rand(),slope=rand(),ids=[1n,2n,3n];
const shares=new Map(ids.map(i=>[i,mod(secret+slope*i)]));
const groupPk=G.BASE.multiply(secret),sharePks=new Map(ids.map(i=>[i,G.BASE.multiply(shares.get(i))]));
const msg=Buffer.from('threshold vault:release 10'),H=bls.G2.hashToCurve(msg);
const lambda=(i,chosen)=>chosen.filter(j=>j!==i).reduce((v,j)=>mod(v*j*F.inv(mod(j-i))),1n);
const partial=(i)=>({i,sig:H.multiply(shares.get(i))});
const checkShare=(p)=>sharePks.has(p.i)&&bls.fields.Fp12.eql(bls.pairing(sharePks.get(p.i),H),bls.pairing(G.BASE,p.sig));
function combine(parts){
  const chosen=parts.map(p=>p.i);assert(chosen.length>=2&&new Set(chosen).size===chosen.length);
  assert(parts.every(checkShare));
  return parts.reduce((sum,p)=>sum.add(p.sig.multiply(lambda(p.i,chosen))),S.ZERO);
}
const p1=partial(1n),p2=partial(2n),p3=partial(3n);
const final13=combine([p1,p3]),final12=combine([p1,p2]);
assert(final13.equals(final12));
assert(bls.verify(final13.toBytes(),msg,groupPk.toBytes()));
assert(!bls.verify(p1.sig.toBytes(),msg,groupPk.toBytes()));
assert.throws(()=>combine([p1]));assert.throws(()=>combine([p1,p1]));
assert.throws(()=>combine([p1,{i:3n,sig:p2.sig}]));
console.log('2-of-3 subsets produce the SAME 96-byte group signature:',Buffer.from(final13.toBytes()).toString('hex'));
console.log('PASS.');
/*
 Dealer: f(x)=secret + slope*x mod r; share public keys Y_i = share_i*G.
 Each signer creates sigma_i=share_i*H(m). Coordinator combines points sum(lambda_i*sigma_i).
 Expected: any valid pair produces group signature; one share doesn't verify under group public key.
 Exercise: combine all 3. Answer: same signature. No reconstruction of private key is necessary for signing.
 Production needs DKG/verifiable sharing, authenticated participants, subgroup checks, policy and hardened implementation.
*/
