// Installed diagnostic package. Verify the result seen by the public SDK.
import {connect} from "../core";
export function audit(mount: (run: () => void) => (s: string) => void) {
  function start() {
    const session=connect();
    if (!session?.capabilities.operations.includes("storage.get")) return;
    const ask=session.request.bind(session);
    const render=mount(()=>void run().catch(e=>mark("FAIL "+(e.code || "unexpected"))));
    function mark(s:string) {
      document.documentElement.dataset.test="CUT "+s;
      render(s);
    }
    let i=1;
    async function run() {
      if(i<=10) {
        try {
          await ask("camera.capture",{});
          throw Error("delivered");
        } catch(e) {
          if((e as any).code!=="EXPIRED") throw e;
        }
        mark("REVOKED "+i++);
      } else {
        const {handle}=await ask("camera.capture",{});
        const part=await ask("files.read",{handle,offset:0,length:2});
        if(part.bytes.join()!=="255,216") throw Error("JPEG");
        await ask("files.release",{handle});
        mark("RECOVERED");
      }
    }
    mark("READY");
  }
  if(window.veloxPort)start();
  else addEventListener("veloxready",start,{once:true});
}
