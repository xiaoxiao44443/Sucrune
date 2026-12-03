'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const net = require('node:net');
const {Worker} = require('node:worker_threads');
const {spawn} = require('node:child_process');
const root = fs.mkdtempSync('/runtime-integration-sessions-');
const marker = path.join(root, 'parent');
fs.writeFileSync(marker, 'parent-preserved');
const workerSource = `
  const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path');
  const {workerData,parentPort}=require('node:worker_threads');
  for(let n=0;n<48;n++) {
    const p=path.join(workerData.root,'same-name'),text=workerData.id+':'+n;
    fs.writeFileSync(p,text);const fd=fs.openSync(p,'r');
    try {assert.equal(fs.fstatSync(fd).size,text.length);assert.equal(fs.readFileSync(fd,'utf8'),text);}
    finally {fs.closeSync(fd);}
    assert.equal(fs.statSync(p).size,text.length);fs.unlinkSync(p);
  }
  parentPort.postMessage({id:workerData.id,rounds:48});
`;
const childSource = `
  const assert=require('node:assert/strict'),fs=require('node:fs');
  for(let n=0;n<32;n++) {
    const text=process.argv[1]+':'+n;fs.writeFileSync('same-name',text);
    const fd=fs.openSync('same-name','r');
    try {assert.equal(fs.fstatSync(fd).size,text.length);assert.equal(fs.readFileSync(fd,'utf8'),text);}
    finally {fs.closeSync(fd);}
    fs.unlinkSync('same-name');
  }
  process.stdout.write('child-ok:'+process.argv[1]);
`;
const workers = [], children = [];
let server, socket;
(async () => {
  try {
    const work = [];
    for (let id=0;id<4;id++) {
      const dir=path.join(root,'worker-'+id);fs.mkdirSync(dir);
      const worker=new Worker(workerSource,{eval:true,workerData:{root:dir,id}});workers.push(worker);
      work.push(new Promise((resolve,reject)=>{
        let receipt;
        worker.on('message',value=>{receipt=value;});worker.once('error',reject);
        worker.once('exit',code=>{try{assert.equal(code,0);assert.deepEqual(receipt,{id,rounds:48});resolve();}catch(e){reject(e);}});
      }));
    }
    for (let id=0;id<2;id++) {
      const dir=path.join(root,'child-'+id);fs.mkdirSync(dir);
      const child=spawn(process.execPath,['-e',childSource,String(id)],{cwd:dir,stdio:['ignore','pipe','pipe']});children.push(child);
      work.push(new Promise((resolve,reject)=>{
        let out='',err='';child.stdout.on('data',b=>out+=b);child.stderr.on('data',b=>err+=b);
        child.once('error',reject);child.once('close',(code,signal)=>{
          try{assert.equal(code,0);assert.equal(signal,null);assert.equal(out,'child-ok:'+id);assert.equal(err,'');resolve();}catch(e){reject(e);}
        });
      }));
    }
    server=net.createServer(connection=>{connection.on('error',()=>{});connection.pipe(connection);});
    await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});
    const echoWork=new Promise((resolve,reject)=>{
      socket=net.connect(server.address().port,'127.0.0.1');let pending='',echoes=0;
      socket.once('error',reject);
      socket.once('connect',()=>socket.write('echo-0\n'));
      socket.on('data',data=>{
        try {
          pending+=data;let at;
          while((at=pending.indexOf('\n'))>=0){
            const line=pending.slice(0,at);pending=pending.slice(at+1);assert.equal(line,'echo-'+echoes);
            const fd=fs.openSync(marker,'r');
            try{assert.equal(fs.fstatSync(fd).size,16);assert.equal(fs.readFileSync(fd,'utf8'),'parent-preserved');}
            finally{fs.closeSync(fd);}
            if(++echoes===16){socket.end();resolve();}else socket.write('echo-'+echoes+'\n');
          }
        } catch(error){reject(error);}
      });
    });
    await Promise.all([...work,echoWork]);
    await new Promise((resolve,reject)=>server.close(error=>error?reject(error):resolve()));server=undefined;
    for(let round=0;round<64;round++) {
      const fd=fs.openSync(marker,'r');
      try{assert.equal(fs.statSync(marker).size,16);assert.equal(fs.fstatSync(fd).size,16);assert.equal(fs.readFileSync(fd,'utf8'),'parent-preserved');}
      finally{fs.closeSync(fd);}
    }
    assert.equal(fs.readFileSync(marker,'utf8'),'parent-preserved');
  } finally {
    if(socket)socket.destroy();if(server)server.close();
    await Promise.all(workers.map(worker=>worker.terminate()));
    for(const child of children)if(child.exitCode===null&&child.signalCode===null)child.kill('SIGKILL');
    fs.rmSync(root,{recursive:true,force:true});
  }
  assert(!fs.existsSync(root));
  console.log(JSON.stringify({fixture:'runtime-integration-sessions',ok:true,workers:4,children:2,echoes:16,workerRounds:48,postSpawnRounds:64,removed:true}));
})().catch(error=>{console.error(error.stack);process.exitCode=1;});
