import { connect, BridgeError, readNetwork } from "../core";
export type View={message:string,disabled:boolean,action:string};
export function mount(name:string,render:(v:View)=>void){
 function start(){
  const session=connect();
  if(!session)return;
  const s=session,ask=s.request.bind(s);
  let busy=false,step=0,active=true;
  const buttons=["Play sound","Observe network","Read test site","Take photo"];
  function mark(message:string){
    if(!active)return;
    document.documentElement.dataset.test="Media "+name+" "+message;
    render({message,disabled:busy,action:buttons[step]});
  }
  function theme(){
    document.documentElement.classList.toggle("dark",s.snapshot().dark);
    document.body.style.fontSize=16*s.snapshot().fontScale+"px";
  }
  const unsub=s.subscribe(theme);
  theme();
  const held=new Map<string,string>();
  const off=s.onRevoked(op=>{
    held.delete(op);
    if(!held.size)mark("Revoked");
  });
  addEventListener("pagehide",()=>{active=false;unsub();off();s.close();},{once:true});
  async function run(hold:boolean){
    if(step===0){
      const {handle}=await ask("audio.play",{resource:"app/tone.wav"});
      if(hold){held.set("audio.play",handle);return;}
      const state=await ask("audio.status",{handle});
      if(state.frames===0&&!state.playing||state.volume!==25)throw Error();
      await ask("audio.stop",{handle});
    }else if(step===1){
      const {handle}=await ask("network.observe",{});
      if(hold){held.set("network.observe",handle);return;}
      const link=await ask("network.snapshot",{handle});
      if(link.source!=="Guest")throw Error();
      await ask("network.unwatch",{handle});
    }else if(step===2){
      const {handle}=await ask("network.get",{origin:"https://velox.test:8443",path:"/ok"});
      if(hold){held.set("network.get",handle);return;}
      const b=await readNetwork(s,handle);
      if(b.length!==65536||!b.every((v,i)=>v==="Velox05!".charCodeAt(i%8)))throw Error();
    }else{
      const f=await ask("camera.capture",{});
      if(hold){held.set("camera.capture",f.handle);return;}
      const {bytes}=await ask("files.read",{handle:f.handle,offset:0,length:2});
      if(bytes[0]!==255||bytes[1]!==216)throw Error();
      const old=await ask("storage.get",{key:"photo"});
      if(old&&old.value!==name)throw Error();
      await ask("storage.commit",{transactionId:f.handle,changes:[{key:"photo",value:name,expectedRevision:old?.revision??null,attachments:[{handle:f.handle}]}]});
      await ask("files.release",{handle:f.handle});
    }
  }
  document.addEventListener("click",async event=>{
    if(busy||!(event.target instanceof HTMLButtonElement))return;
    busy=true;mark("Waiting");
    const hold=event.target.dataset.keep==="yes";
    try{await run(hold);const result=["Audio","Link","HTTPS","JPEG"][step];step=(step+1)%4;busy=false;mark(hold?"Held "+result:result);}
    catch(e){
      busy=false;
      if(e instanceof BridgeError&&e.code==="NOT_DECLARED")step=(step+1)%4;
      mark(e instanceof BridgeError?e.code:"FAIL");
    }
  });
  mark("Start");
 }
 if(window.veloxPort)start();else addEventListener("veloxready",start,{once:true});
}
