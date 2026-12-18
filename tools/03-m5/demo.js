const app = document.getElementById("app")
app.innerHTML = '<button id="pick">Choose photo</button><p><button id="take">Test camera</button></p><article id="status">Ready</article>'
const statusBox = document.getElementById("status")
const jobs = new Map()
let serial = 0, sid
function request(operation, params = {}) {
  const requestId = (++serial).toString(16).padStart(32,"0")
  return new Promise((resolve,reject) => {
    jobs.set(requestId,{resolve,reject})
    window.veloxPort.send(JSON.stringify({kind:"request",protocol:"1.0",sessionId:sid,requestId,operation,params,deadlineMs:["files.pick","camera.capture"].includes(operation)?30000:5000}))
  })
}
async function show() {
  const note = await request("storage.get",{key:"note"})
  if (!note) return
  const file = await request("files.read",{attachmentId:note.attachments[0].attachmentId,offset:0,length:8192})
  if (file.bytes[0]!==255 || file.bytes[1]!==216) throw Error("Invalid JPEG")
  statusBox.textContent = note.value+" · revision "+note.revision+" · "+file.bytes.length+" bytes"
}
async function save(op) {
  try {
    const {handle} = await request(op,op==="files.pick"?{types:["image/jpeg"]}:{})
    const old = await request("storage.get",{key:"note"})
    const transactionId=crypto.randomUUID().replaceAll("-","")
    await request("storage.commit",{transactionId,changes:[{key:"note",expectedRevision:old?.revision??null,value:"今天去公园",attachments:[{handle}]}]})
    await request("files.release",{handle})
    await request("storage.status",{transactionId})
    await show()
  } catch(e) {statusBox.textContent=String(e)}
}
addEventListener("veloxready",()=>{
  sid=JSON.parse(window.veloxPort.hello("1.0")).sessionId
  window.veloxPort.listen(raw=>{
    const m=JSON.parse(raw), job=jobs.get(m.requestId)
    if (!job)return
    jobs.delete(m.requestId)
    if(m.error) job.reject(m.error.code)
    else job.resolve(m.result)
  })
  document.getElementById("pick").onclick=()=>save("files.pick")
  document.getElementById("take").onclick=()=>save("camera.capture")
  show().catch(e=>statusBox.textContent=String(e))
})
