'use strict';

// Unmodified Node APIs only: no socket substitute or Sugar process adapter.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const {fork}=require('node:child_process');
const owned=new Set();
const directory=process.env.IPC_FIXTURE_DIRECTORY||process.cwd();
const version=process.version;
function mailbox(channel){
  const messages=[],waiters=[];
  channel.on('message',message=>{const waiter=waiters.shift();if(waiter){clearTimeout(waiter.timer);waiter.resolve(message);}else messages.push(message);});
  return ()=>messages.length?Promise.resolve(messages.shift()):new Promise((resolve,reject)=>{
    const waiter={resolve,reject};waiter.timer=setTimeout(()=>{const i=waiters.indexOf(waiter);if(i>=0)waiters.splice(i,1);reject(Error('IPC message deadline'));},12000);waiters.push(waiter);
  });
}
function send(channel,value){return new Promise((resolve,reject)=>channel.send(value,error=>error?reject(error):resolve()));}
function peer(role,serialization='advanced'){
  const child=fork(__filename,['peer',role],{execArgv:[],serialization,stdio:['ignore','pipe','pipe','ipc']});
  owned.add(child);
  const errors=[],next=mailbox(child);let stdout='',stderr='',spawns=0,disconnects=0;
  child.on('error',error=>errors.push(error.code||error.name));child.on('spawn',()=>spawns++);
  child.stdout.on('data',data=>{stdout+=data;if(stdout.length>4096)child.kill('SIGKILL');});
  child.stderr.on('data',data=>{stderr+=data;if(stderr.length>4096)child.kill('SIGKILL');});
  const disconnected=new Promise(resolve=>child.once('disconnect',()=>{disconnects++;resolve();}));
  const closed=new Promise(resolve=>child.once('close',(code,signal)=>{owned.delete(child);resolve({code,signal});}));
  return {child,next,disconnected,closed,async finish(){
    const result=await closed;assert.deepEqual(result,{code:0,signal:null});assert.deepEqual(errors,[]);
    assert.equal(stdout,'');assert.equal(stderr,'');assert.equal(spawns,1);assert.equal(disconnects,1);
  }};
}
async function ready(connection){
  const value=await connection.next();assert.equal(value.type,'ready');assert.equal(value.pid,connection.child.pid);
  assert.equal(value.ppid,process.pid);assert(value.pid>0&&value.pid!==process.pid);return value;
}
function heartbeat(name){
  const file=path.join(directory,name+'.heartbeat');fs.writeFileSync(file,'started\n');
  setInterval(()=>fs.appendFileSync(file,'x'),50);
  // Only a last-resort bound for failed tests. Android cancellation assertions
  // finish well before this deadline, so natural expiry cannot pass cleanup.
  setTimeout(()=>process.exit(90),45000).unref();
}
async function childMain(role){
  assert.equal(typeof process.send,'function');assert.equal(process.connected,true);
  const next=mailbox(process);
  if(role==='heartbeat-leaf'){
    heartbeat('grandchild');await send(process,{type:'ready',pid:process.pid,ppid:process.ppid});return;
  }
  if(role==='heartbeat-parent'){
    const leaf=peer('heartbeat-leaf');const info=await ready(leaf);heartbeat('child');
    await send(process,{type:'ready',pid:process.pid,ppid:process.ppid,grandchild:info.pid});return;
  }
  await send(process,{type:'ready',pid:process.pid,ppid:process.ppid});
  if(role==='disconnect'){process.disconnect();return;}
  if(role==='bulk'){
    const until=Date.now()+250;while(Date.now()<until){} // force a bounded producer/consumer overlap
    let bytes=0;
    for(let sequence=0;sequence<4;sequence++){
      const request=await next();assert.equal(request.sequence,sequence);assert(Buffer.isBuffer(request.buffer));
      assert.equal(request.buffer.length,1048576);assert.equal(request.buffer[0],sequence);assert.equal(request.buffer.at(-1),sequence);bytes+=request.buffer.length;
    }
    await send(process,{type:'bulk',bytes});
  }else if(role==='nested'){
    const request=await next();assert.equal(request.type,'run');
    const leaf=peer('echo');const info=await ready(leaf);await send(leaf.child,{payload:{from:'middle',value:19n}});
    assert.deepEqual((await leaf.next()).payload,{from:'middle',value:19n});await send(leaf.child,{type:'done'});await leaf.finish();
    await send(process,{type:'nested',pid:process.pid,grandchild:info.pid,grandchildParent:info.ppid});
  }else{
    const request=await next();await send(process,{type:'echo',payload:request.payload,pid:process.pid});
  }
  assert.equal((await next()).type,'done');process.disconnect();
}
async function parentMain(mode){
  if(mode==='hold'){
    const connection=peer('heartbeat-parent');const info=await ready(connection);heartbeat('parent');
    assert(info.grandchild>0&&info.grandchild!==info.pid&&info.grandchild!==process.pid);
    console.log('IPC_TREE_READY parent='+process.pid+' child='+info.pid+' grandchild='+info.grandchild);return;
  }
  const connection=peer(mode==='json'||mode==='advanced'?'echo':mode,mode==='json'?'json':'advanced');
  await ready(connection);let callbacks=0,backpressure=0;
  if(mode==='disconnect'){
    await connection.disconnected;assert.equal(connection.child.connected,false);
    const code=await new Promise(resolve=>connection.child.send({after:'disconnect'},error=>resolve(error?.code)));
    assert.equal(code,'ERR_IPC_CHANNEL_CLOSED');await connection.finish();
  }else{
    if(mode==='json'){
      const payload={text:'中文🙂',nil:null,bool:true,number:42,array:[1,'two',{three:3}]};
      await send(connection.child,{payload});assert.deepEqual((await connection.next()).payload,payload);callbacks++;
    }else if(mode==='advanced'){
      const payload={buffer:Buffer.from([0,1,128,255]),typed:new Uint16Array([1,65535]),big:2n**65n,map:new Map([['key',13n]]),set:new Set(['one',2]),date:new Date('2026-01-02T03:04:05.000Z')};payload.self=payload;
      await send(connection.child,{payload});const echoed=(await connection.next()).payload;
      assert.deepEqual(echoed,payload);assert.equal(echoed.self,echoed);assert(Buffer.isBuffer(echoed.buffer));callbacks++;
    }else if(mode==='bulk'){
      const completions=[];
      for(let sequence=0;sequence<4;sequence++)completions.push(new Promise((resolve,reject)=>{
        const accepted=connection.child.send({sequence,buffer:Buffer.alloc(1048576,sequence)},error=>{callbacks++;error?reject(error):resolve();});
        if(!accepted)backpressure++;
      }));
      await Promise.all(completions);assert.equal(callbacks,4);assert(backpressure>0);
      assert.deepEqual(await connection.next(),{type:'bulk',bytes:4194304});
    }else if(mode==='nested'){
      await send(connection.child,{type:'run'});const nested=await connection.next();
      assert.equal(nested.type,'nested');assert.equal(nested.pid,connection.child.pid);assert.equal(nested.grandchildParent,nested.pid);
      assert(nested.grandchild>0&&nested.grandchild!==nested.pid&&nested.grandchild!==process.pid);
    }else throw Error('Unknown fixture mode');
    await send(connection.child,{type:'done'});await connection.finish();
  }
  console.log(JSON.stringify({ok:true,kind:'node-fork-ipc',mode,version,callbacks,backpressure,connected:false,children:mode==='nested'?2:1}));
}
(process.argv[2]==='peer'?childMain(process.argv[3]):parentMain(process.argv[2])).catch(error=>{
  console.error('IPC_FIXTURE_FAIL '+String(error.code||error.name)+': '+String(error.message).slice(0,240));
  for(const child of owned)try{child.kill('SIGKILL');}catch{}
  process.exitCode=1;setTimeout(()=>process.exit(1),500).unref();
});
