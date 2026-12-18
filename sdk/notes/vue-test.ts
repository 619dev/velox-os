import { h, createApp, ref } from "vue";
import { audit } from "./audit";
import "./style.css";
audit((run) => {
  const label = ref("Vue");
  createApp({
    render: () =>
      h("section", [
        h("button", { class: "primary", onClick: run }, label.value),
      ]),
  }).mount("#app");
  return (s) => {
    label.value = "Vue · " + s;
  };
});
