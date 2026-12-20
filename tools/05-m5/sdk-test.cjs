const assert = require("node:assert/strict");
const {Session,watchNetwork,watchPlayback,readNetwork} = require("../../out/05m5/sdk-test/core.js");
const sessionId="a".repeat(32),protocol="1.0";
const state={sequence:0,width:360,height:720,focused:true,visibility:"foreground",
  fontScale:1,keyboard:null,safeArea:[0,0,0,0],viewport:[0,0,360,720],dark:false,reducedMotion:true};
function client(operations) {
  const calls=[];
  let receive;
  const session=new Session({
    hello:()=>JSON.stringify({protocol,sessionId,state,capabilities:{protocol,api:1,operations}}),
    listen(fn){receive=fn;return ()=>{}},
    send(frame){calls.push(JSON.parse(frame))}
  });
  function reply(i,result){
    receive(JSON.stringify({kind:"response",protocol,sessionId,requestId:calls[i].requestId,status:"ok",result}));
  }
  function revoke(){
    receive(JSON.stringify({kind:"event",protocol,sessionId,name:"capabilityRevoked",
      capability:"device.request",reason:"background",sequence:1,payload:{...state,sequence:1}}));
  }
  return {session,calls,reply,revoke};
}
(async()=>{
 const old=client([]);
 for(const op of ["audio.play","audio.pause","audio.resume","audio.status","audio.stop","network.get","network.poll","network.cancel","network.read","network.observe","network.snapshot","network.unwatch"]){
   await assert.rejects(old.session.request(op,{}),e=>e.code==="UNSUPPORTED")
 }
 assert.equal(old.calls.length,0);
 console.log("PASS unsupported 12, outgoing 0");
 const c=client(["network.observe","network.snapshot","network.unwatch"]);
 const history=[];
 const sub=watchNetwork(c.session,v=>history.push(v),e=>history.push(e));
 c.reply(0,{handle:"a"});
 const stop=await sub;
 assert.equal(c.calls[1].operation,"network.snapshot");
 const finish=stop();
 c.reply(1,{state:"Verified",generation:"1"});
 c.reply(2,null);await finish;await stop();
 assert.equal(history.length,0);assert.equal(c.calls.length,3);
 console.log("PASS late callback suppressed and cancellation idempotent")
 const a=client(["audio.status"]);
 const detach=watchPlayback(a.session,"example",x=>history.push(x),x=>history.push(x));
 detach();detach();a.reply(0,{playing:true});
 await Promise.resolve();
 assert.equal(history.length,0);
 const r=client(["network.poll","network.cancel"]);
 const controller=new AbortController();
 const read=readNetwork(r.session,"example",controller.signal);
 controller.abort();
 await Promise.resolve();
 assert.equal(r.calls.at(-1).operation,"network.cancel");
 r.reply(r.calls.length-1,null);
 await assert.rejects(read,e=>e.code==="CANCELLED");
 r.reply(0,{ready:true,status:200,size:1});
 assert.equal(r.calls.filter(x=>x.operation==="network.cancel").length,1);
 console.log("PASS playback detach, aborted GET releases once and ignores late poll")
})().catch(e=>{console.error(e);process.exitCode=1});
