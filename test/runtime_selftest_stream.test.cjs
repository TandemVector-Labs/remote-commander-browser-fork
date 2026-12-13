'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const os=require('node:os');
const path=require('node:path');
const {spawnSync}=require('node:child_process');
const source=fs.readFileSync(path.join(__dirname,'../scripts/runtime-self-test.sh'),'utf8');
function runCase(mode) {
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'rc-native-stderr-'));
 try {
   for(const dir of ['scripts','build/bin','fakebin'])fs.mkdirSync(path.join(root,dir),{recursive:true});
   fs.writeFileSync(path.join(root,'scripts/runtime-self-test.sh'),source,{mode:0o700});
   fs.writeFileSync(path.join(root,'build/bin/chrome-sandbox'),'fixture\n');
   fs.writeFileSync(path.join(root,'build/bin/chatgpt-cef-v2'),[
     '#!/usr/bin/env bash','set -euo pipefail',
     'for arg in "$@"; do case "$arg" in --cgwa-profile-dir=*) profile="$(printf %s "$arg" | cut -d= -f2-)";; esac; done',
     'if [[ "$QA_MOCK_MODE" != stale-log ]]; then printf "CGWA_SELFTEST PASS\\nCGWA_SHUTDOWN FINALIZE\\nCGWA_SHUTDOWN WINDOW_DESTROYED\\n" > "$profile/chrome_debug.log"; fi',
     'if [[ "$QA_MOCK_MODE" == log-fatal ]]; then printf "FATAL PRIVATE_SENTINEL_DO_NOT_ECHO\\n" >> "$profile/chrome_debug.log"; fi',
     'case "$QA_MOCK_MODE" in stack) printf "*** stack smashing detected ***: terminated\\n" >&2;; fatal) printf "FATAL child SIGSEGV\\n" >&2;; esac','exit 0',''
   ].join('\n'),{mode:0o700});
   fs.writeFileSync(path.join(root,'fakebin/stat'),[
     '#!/usr/bin/env bash',
     'if [[ "$1" == "-Lc" && "$2" == "%a %U %G" && "$3" == */chrome-sandbox ]]; then',
     ' printf "4755 root root\\n"',
     'else exec /usr/bin/stat "$@"; fi',''
   ].join('\n'),{mode:0o700});
   fs.writeFileSync(path.join(root,'fakebin/grep'),[
     '#!/usr/bin/env bash',
     'if [[ "${QA_MOCK_GREP_FATAL_ERROR:-0}" == "1" && "$1" == "-Eq" ]]; then exit 2; fi',
     'exec /usr/bin/grep "$@"',''
   ].join('\n'),{mode:0o700});
   if(mode==='stale-log'){
     fs.mkdirSync(path.join(root,'.qa'),{recursive:true});
     fs.writeFileSync(path.join(root,'.qa','chrome_debug.log'),
       'CGWA_SELFTEST PASS\nCGWA_SHUTDOWN FINALIZE\nCGWA_SHUTDOWN WINDOW_DESTROYED\n');
   }
   const witness='EXTERNAL_OWNER_WITNESS_PRESERVE\n';
   const external=path.join(root,'external-owner-witness');
   if(mode==='qa-links'){
     fs.writeFileSync(external,witness,{mode:0o600});
     fs.mkdirSync(path.join(root,'.qa'),{recursive:true});
     fs.symlinkSync(external,path.join(root,'.qa','runtime-selftest.out'));
     fs.symlinkSync(external,path.join(root,'.qa','chrome_debug.log'));
   }
   if(mode==='qa-dir-link'){
     const externalDir=path.join(root,'external-qa-directory');
     fs.mkdirSync(externalDir);
     fs.symlinkSync(externalDir,path.join(root,'.qa'),'dir');
   }
   const result=spawnSync('bash',[path.join(root,'scripts/runtime-self-test.sh')],{
     cwd:root,encoding:'utf8',timeout:8000,
     env:{...process.env,DISPLAY:':mock-x11',QA_MOCK_MODE:mode,QA_MOCK_GREP_FATAL_ERROR:mode==='scan-error'?'1':'0',PATH:path.join(root,'fakebin')+':'+process.env.PATH}
   });
   if(mode==='qa-links'){
     result.ownerWitness=fs.readFileSync(external,'utf8');
     result.qaOutputIsLink=fs.lstatSync(path.join(root,'.qa','runtime-selftest.out')).isSymbolicLink();
     result.qaLogIsLink=fs.lstatSync(path.join(root,'.qa','chrome_debug.log')).isSymbolicLink();
   }
   if(mode==='qa-dir-link'){
     result.externalOutputCreated=fs.existsSync(path.join(root,'external-qa-directory','runtime-selftest.out'));
   }
   return result;
 }finally{fs.rmSync(root,{recursive:true,force:true});}
}
const skip=process.platform!=='linux';
test('runtime self-test allows clean fixture',{skip},()=>{
 const x=runCase('normal');
 assert.equal(x.status,0,x.stdout+x.stderr);
 assert.match(x.stdout,/RUNTIME_SELFTEST=PASS/);
});
test('runtime self-test blocks stderr stack smashing even when parent returns zero',{skip},()=>{
 const x=runCase('stack');
 assert.equal(x.status,30,x.stdout+x.stderr);
 assert.match(x.stderr,/fatal child diagnostic/);
});
test('runtime self-test blocks FATAL SIGSEGV even when parent returns zero',{skip},()=>{
 const x=runCase('fatal');
 assert.equal(x.status,30,x.stdout+x.stderr);
 assert.match(x.stderr,/fatal child diagnostic/);
});

test('runtime self-test redacts fatal CEF log instead of echoing private data',{skip},()=>{
 const x=runCase('log-fatal');
 assert.equal(x.status,29,x.stdout+x.stderr);
 assert.match(x.stderr,/fatal CEF log diagnostic/);
 assert.doesNotMatch(x.stderr,/PRIVATE_SENTINEL_DO_NOT_ECHO/);
});
test('runtime self-test refuses failed CEF log scan',{skip},()=>{
 const x=runCase('scan-error');
 assert.equal(x.status,31,x.stdout+x.stderr);
 assert.match(x.stderr,/CEF log scan error/);
});

test('runtime self-test denies a stale QA success log when the current profile produces none',{skip},()=>{
 const x=runCase('stale-log');
 assert.equal(x.status,25,x.stdout+x.stderr);
 assert.match(x.stderr,/CEF debug log not produced/);
 assert.doesNotMatch(x.stdout,/RUNTIME_SELFTEST=PASS/);
});

test('runtime self-test never overwrites unrelated files through existing QA symlinks',{skip},()=>{
 const x=runCase('qa-links');
 assert.equal(x.status,0,x.stdout+x.stderr);
 assert.equal(x.ownerWitness,'EXTERNAL_OWNER_WITNESS_PRESERVE\n');
 assert.equal(x.qaOutputIsLink,false);
 assert.equal(x.qaLogIsLink,false);
});

test('runtime self-test denies a QA directory symlink before external writes',{skip},()=>{
 const x=runCase('qa-dir-link');
 assert.equal(x.status,31,x.stdout+x.stderr);
 assert.match(x.stderr,/untrusted QA directory/);
 assert.equal(x.externalOutputCreated,false);
});
