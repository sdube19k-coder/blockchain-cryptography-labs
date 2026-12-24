/*
 LAB 8.05 — Multisignatures (2-of-3 policy) (20 min)
 Goal: separate independent signatures with an explicit approval threshold.
 Models a smart-contract wallet policy, not an on-chain deployed contract.
*/
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign,verify} from 'node:crypto';
const members=new Map(['alice','bob','carol'].map(id=>[id,generateKeyPairSync('ed25519')]));
const policy={wallet:'vault-7',chainId:42,required:2,nonce:0,recipient:'Bob',amount:100};
const encode=p=>Buffer.from(JSON.stringify(['multisig-lab/v1',p.wallet,p.chainId,p.required,p.nonce,p.recipient,p.amount]));
const approval=(id,p)=>({id,sig:sign(null,encode(p),members.get(id).privateKey)});
const verifyPolicy=(p,approvals)=>{
 if(p.required!==policy.required||p.wallet!==policy.wallet||p.chainId!==policy.chainId||p.nonce!==policy.nonce)return false;
 const seen=new Set();
 for(const {id,sig} of approvals){
   if(seen.has(id)||!members.has(id)||!verify(null,encode(p),members.get(id).publicKey,sig))return false;
   seen.add(id);
 }
 return seen.size>=policy.required;
};
const a=approval('alice',policy),c=approval('carol',policy);
assert(verifyPolicy(policy,[a,c]));assert(!verifyPolicy(policy,[a]));
assert(!verifyPolicy(policy,[a,a]));assert(!verifyPolicy({...policy,amount:1000},[a,c]));
assert(!verifyPolicy({...policy,required:1},[a]));
console.log('Alice + Carol authorized:',verifyPolicy(policy,[a,c]),'Alice only:',verifyPolicy(policy,[a]));
console.log('PASS.');
/*
 Expected: two different registered signers needed; duplicate signatures do not count twice.
 Distinguish m-of-n multisig (independent signatures/keys) from threshold signature (one group key/signature).
 Exercise: rotate one authorized signer and retest old approval. Answer: reject or apply versioned policy.
 Real contract wallets need replay protection, trusted authorization state, domain/chain/contract binding.
*/
