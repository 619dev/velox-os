// Only bundled in the two diagnostic VAPPs. Use the public bridge exclusively.
import {connect} from "../core";
export function audit(mount: (run: () => void) => (s: string) => void) {
  async function start() {
    const session = connect();
    if (!session?.capabilities.operations.includes("storage.get")) return;
    const vue = location.hostname === "org.example.notesvue.velox.invalid";
    const me = vue ? "B" : "A", other = vue ? "A" : "B";
    const foreign = "https://org.example.notes" + (vue ? "" : "vue") + ".velox.invalid/";
    const render = mount(() => void run().catch(fail));
    function mark(s:string) {
      document.documentElement.dataset.test = "PAIR " + me + " " + s;
      render(s);
    }
    function fail(e:unknown) {
      mark("FAIL " + String((e as any)?.code || (e as Error)?.message || "unknown").replace(/[^a-zA-Z0-9]/g,"_").slice(0,50));
    }
    const ask = session.request.bind(session);
    const get = (key:string) => ask("storage.get",{key});
    let handle = "", round = 0;
    async function run() {
      if (handle) {
        const read = await get("owner");
        if (read?.value !== me + round || await get("only"+other)) throw Error("after");
        try {
          await ask("files.read",{handle,offset:0,length:1});
          throw Error("stale");
        } catch(e) {
          if ((e as any).code !== "EXPIRED") throw e;
        }
        const blob = await ask("files.read",{attachmentId:read.attachments[0].attachmentId,offset:0,length:2});
        if (blob.bytes.join()!=="255,216") throw Error("jpeg");
        mark("PASS "+round);
        return;
      }
      const photo = await ask("camera.capture",{});
      handle = photo.handle;
      const old = await get("owner");
      const changes:any[] = [{key:"owner",expectedRevision:old?.revision??null,value:me+round,attachments:[{handle}]}];
      if (!old) changes.push({key:"only"+me,expectedRevision:null,value:me});
      await ask("storage.commit",{transactionId:crypto.randomUUID().replaceAll("-",""),changes});
      mark("SAVED "+round);
    }
    try {
      if (location.hostname !== "org.example.notes"+(vue?"vue":"")+".velox.invalid") throw Error("origin");
      const denied = new Set<string>();
      document.addEventListener("securitypolicyviolation",e=>denied.add(e.effectiveDirective));
      try {new Worker("/app/worker.js")} catch {}
      await fetch(foreign+"app/index.html").then(()=>{throw Error("fetch")},()=>{});
      for(let i=0;i<50 && denied.size<2;i++)await new Promise(r=>setTimeout(r,100));
      for(const kind of ["worker-src","connect-src"]) if (!denied.has(kind)) throw Error("csp_"+kind);
      const old=await get("owner");
      if (await get("only"+other) || old && !String(old.value).startsWith(me)) throw Error("foreign");
      round=old?Number(String(old.value).slice(1))+1:1;
      mark("READY "+round);
    } catch(e) {fail(e)}
  }
  if(window.veloxPort)void start();
  else addEventListener("veloxready",start,{once:true});
}
