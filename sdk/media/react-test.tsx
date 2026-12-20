import {createRoot} from "react-dom/client";
import {mount} from "./session";
import "./style.css";
const root=createRoot(document.getElementById("app")!);
mount("React",v=>root.render(<main>
  <button disabled={v.disabled}>{v.action}</button>
  <button data-keep="yes" disabled={v.disabled}>Keep access for stop test</button>
  <header><h1>React Media</h1><small>QEMU</small></header>
  <section><p>ALSA · Guest link · Vivid</p><p role="status">{v.message}</p></section>
</main>));
