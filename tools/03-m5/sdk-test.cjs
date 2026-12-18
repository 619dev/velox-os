// Compile sdk/core.ts to out/03m5/sdk before running this isolated transport test.
const {Session}=require("../../out/03m5/sdk/core.js")
const assert=require("node:assert/strict")
let receive
const sessionId="a".repeat(32)
const state={sequence:0,width:360,height:720,focused:true,visibility:"foreground",
  fontScale:1,keyboard:null,safeArea:[0,0,0,0],viewport:[0,0,360,720],dark:false,reducedMotion:true}
const requests=[]
const app=new Session({
  hello:()=>JSON.stringify({protocol:"1.0",sessionId,state,capabilities:{
    protocol:"1.0",api:1,operations:["files.read","files.pick","storage.commit"]}}),
  listen(fn){receive=fn;return ()=>{}},
  send(raw){
    const m=JSON.parse(raw)
    requests.push(m)
    const reply={kind:"response",protocol:"1.0",sessionId,requestId:m.requestId}
    if(m.operation==="files.read"){
      assert.ok(m.params.length<=12288)
      const bytes=Array(m.params.length).fill(255)
      receive(JSON.stringify({...reply,status:"ok",result:{bytes,eof:false}}))
    }else{
      receive(JSON.stringify({...reply,status:"error",error:{code:"DENIED",retryable:false}}))
    }
  }
})
async function run(){
  await assert.rejects(app.request("files.pick",{types:["image/jpeg"]}),{code:"DENIED"})
  assert.equal(requests.at(-1).deadlineMs,120000)
  await assert.rejects(app.request("storage.commit",{}),{code:"DENIED"})
  assert.equal(requests.at(-1).deadlineMs,15000)
  await assert.rejects(app.request("camera.capture",{}),{code:"UNAVAILABLE"})
  const data=await app.readFile({handle:"opaque",offset:0,length:1048576})
  assert.equal(data.bytes.length,1048576)
  assert.equal(data.bytes.at(-1),255)
  assert.equal(requests.at(-1).params.offset+requests.at(-1).params.length,1048576)
  await assert.rejects(app.readFile({handle:"opaque",offset:0,length:1048577}),{code:"INVALID_ARGUMENT"})
  const seen=[]
  const off=app.onRevoked((...args)=>seen.push(args))
  const event=JSON.stringify({kind:"event",name:"capabilityRevoked",protocol:"1.0",sessionId,
    capability:"files.pick",reason:"background",sequence:1,payload:{...state,sequence:1}})
  receive(event)
  receive(event)
  off()
  assert.deepEqual(seen,[["files.pick","background"]])
  assert.equal(app.counts[0],0)
  app.close()
  console.log("SDK deadlines, denial, unavailable, 1 MiB chunking, revoke dedup PASS")
}
run().catch(e=>{console.error(e);process.exitCode=1})
