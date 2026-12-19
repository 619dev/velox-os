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
        mark(error instanceof BridgeError ? error.code : "FAIL");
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
      const active = status === "Diagnostic";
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
        disabled:["UNSUPPORTED","NOT_DECLARED"].includes(status),
        message:labels[status]??status,level:percent<0?"—":percent+"%",percent:Math.max(percent,0),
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
      if (handle) {
        await ask("sensors.cancel", {handle, stream});
        await ask("sensors.cancel", {handle, stream});
        await expired(ask("sensors.drain", {handle, stream}));
        await ask("device.release", {handle});
        await expired(ask("battery.snapshot", {handle}));
        handle = stream = "";
        mark("Cancelled");
        return;
      }
      const grant = await ask("device.request", {});
      handle = grant.handle;
      const battery = await ask("battery.snapshot", {handle});
      const sub = await ask("sensors.subscribe", {handle, hz:25});
      stream = sub.stream;
      try {
        for (let n=0;n<2;n++) {
          await expired(ask("battery.snapshot",{handle:"test-foreign"}));
          await expired(ask("sensors.drain",{handle,stream:"test-foreign"}));
        }
      } catch(error) {
        if (!(error instanceof BridgeError && error.code==="UNAVAILABLE")) throw error;
      }
      await new Promise(resolve => setTimeout(resolve, 320));
      const batch = await ask("sensors.drain", {handle, stream});
      if (battery.percent !== 73 || battery.expired || grant.source.sensor !== "Controlled" ||
          !batch.frames.length || !batch.frames.every(f => f.z === 9.807 && f.generation === sub.generation)) throw Error();
      const owner = await ask("storage.get", {key:"owner"});
      if (owner && owner.value !== me) throw Error();
      if (!owner) await ask("storage.commit", {transactionId:handle, changes:[{key:"owner",value:me,expectedRevision:null}]});
      if (!handle || !stream) return;
      const {x,y,z}=batch.frames.at(-1)!;
      mark("Diagnostic",battery.percent,[x,y,z]);
    }
    mark(session.capabilities.operations.includes("device.request") ? "Start" : "UNSUPPORTED");
  }
  if (window.veloxPort) start();
  else addEventListener("veloxready",start,{once:true});
}
