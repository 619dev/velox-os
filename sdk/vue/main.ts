import { createApp, h, onUnmounted, shallowRef } from "vue";
import { connect } from "../core";

createApp({
  setup() {
    const state = shallowRef<import("../core").State>();
    let cancel = () => {};
    function attach() {
      cancel();
      const session = connect();
      state.value = session?.snapshot();
      if (session)
        cancel = session.subscribe(() => {
          state.value = session.snapshot();
        });
    }
    window.addEventListener("veloxready", attach);
    attach();
    onUnmounted(() => {
      cancel();
      window.removeEventListener("veloxready", attach);
    });
    return () =>
      h("main", { "data-dark": state.value?.dark }, [
        h("h1", "Velox"),
        h(
          "p",
          { role: "status" },
          state.value
            ? state.value.visibility === "foreground"
              ? "前台运行"
              : "后台运行"
            : "系统能力不可用"
        ),
      ]);
  },
}).mount("#app");
