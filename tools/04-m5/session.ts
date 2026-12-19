import { connect, BridgeError } from "../core";

export type View = {
  action: string; disabled: boolean; message: string;
  percent: number; level: string; axes: [string,string][];
};
export function audit(mount: (run: () => void) => (s: View) => void) {
  function start() {
    const session = connect();
    if (!session) return;
    const me = location.hostname.includes("motionvue") ? "Vue" : "React";
    const ask = session.request.bind(session);
    let handle = "", stream = "", busy = false;
    const paint = mount(() => {
      if (busy) return;
      busy = true;
      void run().catch(error => {
        handle = stream = ""; mark(error instanceof BridgeError ? error.code : "FAIL");
      }).finally(() => { busy = false; });
    });
    const theme = () => {
      document.documentElement.classList.toggle("dark",session.snapshot().dark);
      document.body.style.fontSize = 16 * session.snapshot().fontScale + "px";
    };
    theme();
    session.subscribe(theme);
    function mark(status: string, percent=-1, xyz:number[]=[]) {
      document.documentElement.dataset.test = "HAL " + me + " " + status;
      const active = status.startsWith("Live");
      const labels:Record<string,string> = {
        Start:"Allow access to read a battery and motion sample.",
        Diagnostic:"25 Hz · Sample from the current session.",
        UNSUPPORTED:"This system does not support device access.",
        UNAVAILABLE:"Device unavailable. Check the connection.",
        NOT_DECLARED:"This version has no device permissions.",
        DENIED:"Access denied.", Revoked:"Access revoked.",
        DISCONNECTED:"Device disconnected.", CANCELLED:"Request cancelled.",
      };
      paint({action: active ? "Cancel subscription" : "Request device access",
        disabled:active || ["UNSUPPORTED","NOT_DECLARED"].includes(status),
        message:active ? "Phone · 25 Hz" : labels[status]??status,level:percent<0?"—":percent+"%",percent:Math.max(percent,0),
        axes:["X","Y","Z"].map((k,i)=>[k,xyz[i]?.toFixed(3)??"—"])});

    }
    async function expired(promise: Promise<unknown>) {
      try { await promise; }
      catch (error) {
        if (error instanceof BridgeError && error.code === "EXPIRED") return;
        throw error;
      }
      throw Error("unexpected access");
    }
    session.onRevoked((op) => {
      if (op !== "device.request") return;
      const stale = { handle, stream };
      handle = stream = "";
      mark("Stopped");
      if (session.snapshot().focused) {
        void expired(ask("sensors.drain", stale)).then(() => mark("Revoked"), () => mark("FAIL"));
      }
    });
    async function run() {
      const grant = await ask("device.request", {});
      if(grant.source.sensor!=="Phone" || grant.source.battery!=="Phone")throw Error();
      handle = grant.handle;
      const sub = await ask("sensors.subscribe",{handle,hz:25});
      stream = sub.stream;
      let next=0, first=0, last=0, count=0, gap=0, prev=0, checks=0, percent=-1, power=-1, ref=0;
      while(handle===grant.handle){
        if(performance.now()>=next){
          const b=await ask("battery.snapshot",{handle});
          if(b.expired)throw Error();
          percent=b.percent;power=b.powered;checks++;ref=last;
          next=performance.now()+15000;
        }
        const batch=await ask("sensors.drain",{handle,stream});
        if(handle!==grant.handle)return;
        for(const f of batch.frames){
          if(f.generation!==sub.generation || f.sequence<=last)throw Error();
          first ||= f.sequence;
          last=f.sequence;
          if(prev)gap=Math.max(gap,Math.round((Number(f.at)-prev)/1e6));
          prev=Number(f.at);
          count++;
        }
        const f=batch.frames.at(-1);
        if(f)mark(["Live",sub.generation,first,last,count,gap,checks,ref,percent,power].join(" "),percent,[f.x,f.y,f.z]);
        await new Promise(resolve=>setTimeout(resolve,130));
      }
    }
    mark("Start");
  }
  if(window.veloxPort) start();
  else addEventListener("veloxready",start,{once:true});
}
