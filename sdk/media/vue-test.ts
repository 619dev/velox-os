import {createApp,h,shallowRef} from "vue";
import {mount,type View} from "./session";
import "./style.css";
const view=shallowRef<View>();
createApp({render(){
 const v=view.value;
 return v?h("main",[
   h("button",{disabled:v.disabled},v.action),
   h("button",{disabled:v.disabled,"data-keep":"yes"},"Keep access for stop test"),
   h("header",[h("h1","Vue Media"),h("small","QEMU")]),
   h("section",[h("p","ALSA · Guest link · Vivid"),h("p",{role:"status"},v.message)])
 ]):h("p","Opening…");
}}).mount("#app");
mount("Vue",v=>{view.value=v;});
