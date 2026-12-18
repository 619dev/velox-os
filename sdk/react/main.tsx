import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { connect } from "../core";
import { VeloxContext, useVelox } from "../react";

function App() {
  const state = useVelox();
  return (
    <main data-dark={state?.dark}>
      <h1>Velox</h1>
      <p role="status">
        {state
          ? state.visibility === "foreground"
            ? "前台运行"
            : "后台运行"
          : "系统能力不可用"}
      </p>
    </main>
  );
}
const root = createRoot(document.getElementById("app")!);
function attach() {
  const session = connect();
  root.render(
    <StrictMode>
      <VeloxContext.Provider value={session}>
        <App />
      </VeloxContext.Provider>
    </StrictMode>
  );
}
window.addEventListener("veloxready", attach);
attach();
