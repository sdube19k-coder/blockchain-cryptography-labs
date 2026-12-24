/* Run labs independently: npm test | npm run test:public-key | npm run test:pki */
import {readdirSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {join} from 'node:path';
const root=fileURLToPath(new URL('.',import.meta.url)),selected=process.argv[2];
if(selected&&!['07','08'].includes(selected))throw Error('Choose 07 or 08');
const dirs=['module-07-public-key','module-08-signatures-pki'].filter(d=>!selected||d.includes('-'+selected+'-'));
let total=0,passed=0;
for(const dir of dirs)for(const file of readdirSync(join(root,dir)).filter(f=>f.endsWith('.mjs')).sort()){
 total++;
 const r=spawnSync(process.execPath,[join(root,dir,file)],{cwd:root,encoding:'utf8',timeout:60_000});
 if(r.status===0){console.log('PASS',dir+'/'+file);passed++;}
 else console.error('FAIL',dir+'/'+file,'\n',r.error??'',r.stderr,r.stdout);
}
console.log('\n'+passed+'/'+total+' labs passed');
if(passed!==total||total===0)process.exitCode=1;
