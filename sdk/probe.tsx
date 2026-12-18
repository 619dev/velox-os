import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { flushSync } from "react-dom";
import { createApp, h, onUnmounted, shallowRef } from "vue";
import {
  Session,
  connect,
  BridgeError,
  decode,
  operations,
  type Port,
} from "./core";
import { VeloxContext, useVelox, useQuery } from "./react";
import { examples } from "./contracts";
import vectors from "../shell/src/bin/counter/web/vectors.json";
function check(x: unknown, label: string): asserts x {
  if (!x) throw Error(label);
}
function boundaries() {
  for (const [raw, n, expected] of vectors as [string, number, boolean][]) {
    const s =
      raw === "depth"
        ? '{"x":'.repeat(n) + "0" + "}".repeat(n)
        : raw === "length"
        ? "{}".padEnd(n)
        : raw;
    const bytes =
      raw === "invalid-utf8"
        ? Uint8Array.of(123, 34, 255, 34, 58, 49, 125)
        : new TextEncoder().encode(s);
    let ok = true;
    try {
      decode(bytes);
    } catch {
      ok = false;
    }
    check(ok === expected, "vector " + raw + n);
  }
}
async function run() {
  boundaries();
  check(typeof window.veloxPort === "object", "transport");
  const port = window.veloxPort;
  check(JSON.parse(port.hello("2.0")).error === "UNSUPPORTED", "negotiation");
  const session = connect()!;
  const [snap, caps] = await Promise.all([
    session.app.getState(),
    session.app.getCapabilities(),
  ]);
  check(
    snap.width > 0 && caps.operations.join() === operations.join(),
    "native"
  );
  for (const name in examples)
    check(!caps.operations.includes(name), "contract");
  const div = document.createElement("div");
  document.body.append(div);
  let aborted = false;
  const read = async (s: Session, signal: AbortSignal) => {
    try {
      await s.getState({ signal });
    } catch (e) {
      aborted = signal.aborted;
      throw e;
    }
  };
  function View() {
    const state = useVelox();
    useQuery(read, () => {});
    return <span>{state?.visibility}</span>;
  }
  const root = createRoot(div);
  flushSync(() =>
    root.render(
      <StrictMode>
        <VeloxContext.Provider value={session}>
          <View />
        </VeloxContext.Provider>
      </StrictMode>
    )
  );
  check(
    session.counts[1] === 1 && div.textContent === snap.visibility,
    "react"
  );
  root.unmount();
  await Promise.resolve();
  check(aborted && session.counts.join() === "0,0", "react cleanup");
  const app = createApp({
    setup() {
      const r = shallowRef(session.snapshot());
      onUnmounted(
        session.subscribe(() => {
          r.value = session.snapshot();
        })
      );
      return () => h("span", r.value.visibility);
    },
  });
  app.mount(div);
  check(session.counts[1] === 1 && div.textContent === snap.visibility, "vue");
  app.unmount();
  div.remove();
  check(session.counts.join() === "0,0", "vue cleanup");
  const calls = Array.from({ length: 32 }, () => session.getState());
  await failure(session.getState(), "BUSY");
  await Promise.all(calls);
  check(session.counts.join() === "0,0", "native drain");
  const ready = new Promise<void>((resolve) =>
    window.addEventListener("veloxready", () => resolve(), { once: true })
  );
  const old = JSON.parse(port.hello("1.0"));
  const outstanding = failure(session.getState(), "DISCONNECTED");
  session.close();
  await outstanding;
  await ready;
  check(
    window.veloxPort !== port &&
      JSON.parse(window.veloxPort!.hello("1.0")).sessionId !== old.sessionId,
    "rekey"
  );
  const restored = connect()!;
  check((await restored.getState()).width === snap.width, "restore");
  const target = window as Window & { observedSequence?: number };
  target.observedSequence = 0;
  restored.subscribe(() => {
    target.observedSequence = restored.snapshot().sequence;
  });
  // Explicit deterministic fault double. Never included in either template.
  const hello = old;
  let receive!: (s: string | null) => void;
  let request = hello;
  const fake: Port = {
    hello: () => JSON.stringify(hello),
    listen(fn) {
      receive = fn;
      return () => {};
    },
    send(s) {
      const m = JSON.parse(s);
      if (m.kind === "request") request = m;
    },
  };
  const client = new Session(fake);
  const reply = (sequence = 0) =>
    receive(
      JSON.stringify({
        ...request,
        kind: "response",
        status: "ok",
        result: { ...snap, sequence },
      })
    );
  let focusEvents = 0;
  const unsubscribe = client.app.subscribe("focusChanged", () => focusEvents++);
  const change = JSON.stringify({
    kind: "event",
    name: "focusChanged",
    protocol: "1.0",
    sessionId: hello.sessionId,
    sequence: 1,
    payload: { ...snap, sequence: 1, focused: !snap.focused },
  });
  receive(change);
  receive(change);
  unsubscribe();
  unsubscribe();
  check(focusEvents === 1, "one focus notification");
  const abort = new AbortController();
  const first = failure(client.getState({ signal: abort.signal }), "CANCELLED");
  abort.abort();
  reply();
  await first;
  await failure(client.getState({ deadlineMs: 1 }), "TIMEOUT");
  reply();
  let count = 0;
  const late = client.getState().then(() => count++);
  reply();
  reply();
  await late;
  check(count === 1, "late");
  let updates = 0;
  client.subscribe(() => updates++);
  const seq = client.snapshot().sequence + 2;
  const gap = JSON.stringify({
    kind: "event",
    name: "windowChanged",
    protocol: "1.0",
    sessionId: hello.sessionId,
    sequence: seq,
    payload: { ...snap, sequence: seq },
  });
  receive(gap);
  reply(seq);
  await Promise.resolve();
  receive(gap);
  check(
    updates === 1 &&
      client.generation === 1 &&
      client.snapshot().sequence === seq,
    "gap"
  );
  const pending = failure(client.getState(), "DISCONNECTED");
  receive(null);
  reply();
  await pending;
  check(client.counts.join() === "0,0", "cleanup");
}
async function failure(call: Promise<unknown>, code: string) {
  try {
    await call;
  } catch (e) {
    if (e instanceof BridgeError && e.code === code) return;
    throw e;
  }
  throw Error("expected " + code);
}
const result = window as Window & { probeStatus?: string };
void run().then(
  () => (result.probeStatus = "PASS"),
  (e) => (result.probeStatus = String(e))
);
