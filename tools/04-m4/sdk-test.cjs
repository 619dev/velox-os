const assert = require("node:assert/strict");
const {Session,watchMotion} = require("../../out/04m4/sdk-test/core.js");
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
  const old=client(["storage.get"]);
  for(let i=0;i<10;i++)
    await assert.rejects(old.session.request("device.request",{}),{code:"UNSUPPORTED"});
  assert.equal(old.calls.length,0);
  old.session.close();
  console.log("PASS older host: unsupported x10, zero outgoing requests");
  for(const mode of ["revoked","cancelled"]){
    const c=client(["sensors.subscribe","sensors.drain","sensors.cancel"]);
    const seen=[],end=[];
    const sub=watchMotion(c.session,"opaque",25,b=>seen.push(b),e=>end.push(e));
    c.reply(0,{stream:"token",generation:1,hz:25});
    const cancel=await sub;
    assert.equal(c.calls[1].operation,"sensors.drain");
    if(mode==="revoked"){c.revoke();c.revoke();}
    else {
      const stop=cancel();
      assert.equal(c.calls[2].operation,"sensors.cancel");
      c.reply(2,null);
      await stop;
    }
    c.reply(1,{frames:[{sequence:42}],lost:0});
    await cancel();
    await new Promise(r=>setTimeout(r,150));
    assert.deepEqual(seen,[]);
    assert.deepEqual(end,[mode==="revoked"?"background":"cancelled"]);
    assert.equal(c.calls.length,mode==="revoked"?2:3);
    assert.equal(c.session.counts[0],0);
    c.session.close();
    console.log("PASS",mode,"late batch discarded, no resubscription");
  }
})().catch(e=>{console.error(e);process.exitCode=1});
