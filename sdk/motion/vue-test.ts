import { createApp, h, shallowRef } from "vue";
import { audit, type View } from "./session";
import "./style.css";

audit(run => {
  const view = shallowRef<View>();
  createApp({render:()=>{
    const v = view.value;
    if (!v) return h("p","Opening Vue Motion…");
    return h("main",{lang:"en"},[
      h("button",{disabled:v.disabled,onClick:run},v.action),
      h("header",[h("h1","Vue Motion"),h("small","Diagnostic")]),
      h("section",[h("p","Battery"),h("strong",v.level),
        h("meter",{"aria-label":"Battery charge",min:0,max:100,value:v.percent})]),
      h("section",[h("p","Acceleration · m/s²"),
        h("dl",v.axes.flatMap(([key,value])=>[h("dt",key),h("dd",value)]))]),
      h("p",{role:"status"},v.message)
    ]);
  }}).mount("#app");
  return v=>{view.value=v;};
});
