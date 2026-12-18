import { createRoot } from "react-dom/client";
import { audit } from "./audit";
import "./style.css";
audit((run) => {
  const root = createRoot(document.getElementById("app")!);
  return (s) =>
    root.render(
      <section>
        <button className="primary" onClick={run}>
          React · {s}
        </button>
      </section>
    );
});
