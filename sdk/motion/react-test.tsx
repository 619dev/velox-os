import { createRoot } from "react-dom/client";
import { audit } from "./session";
import "./style.css";

audit(run => {
  const root = createRoot(document.getElementById("app")!);
  return v => root.render(<main lang="en">
    <button disabled={v.disabled} onClick={run}>{v.action}</button>
    <header><h1>React Motion</h1><small>Diagnostic</small></header>
    <section><p>Battery</p><strong>{v.level}</strong>
      <meter aria-label="Battery charge" min={0} max={100} value={v.percent}/></section>
    <section><p>Acceleration · m/s²</p>
      <dl>{v.axes.flatMap(([key,value])=>[<dt key={key}>{key}</dt>,<dd key={key+"-v"}>{value}</dd>])}</dl>
    </section>
    <p role="status">{v.message}</p>
  </main>);
});
