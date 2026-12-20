import type { DataOperations, DeviceOperations, MediaOperations } from "./contracts";
type Operations = DataOperations & DeviceOperations & MediaOperations;
export type { DeviceOperations, DeviceGrant, BatterySnapshot, Acceleration, Rate, Stream } from "./contracts";
export type Code =
  | "NOT_DECLARED"
  | "NOT_FOREGROUND"
  | "DENIED"
  | "EXPIRED"
  | "CONFLICT"
  | "NO_SPACE"
  | "QUOTA_EXCEEDED"
  | "STORAGE_OFFLINE"
  | "INVALID_ARGUMENT"
  | "LIMIT_EXCEEDED"
  | "UNSUPPORTED"
  | "UNAVAILABLE"
  | "BUSY"
  | "CANCELLED"
  | "TIMEOUT"
  | "DISCONNECTED";
export class BridgeError extends Error {
  constructor(public code: Code, public retryable = false) {
    super(code);
  }
}
function invalid(): never {
  throw new BridgeError("INVALID_ARGUMENT");
}
export type State = Readonly<{
  sequence: number;
  visibility: "foreground" | "background";
  focused: boolean;
  width: number;
  height: number;
  safeArea: readonly number[];
  viewport: readonly number[];
  keyboard: readonly number[] | null;
  dark: boolean;
  fontScale: number;
  reducedMotion: boolean;
}>;
export const operations = [
  "app.getState",
  "app.getCapabilities",
  "app.subscribe",
] as const;
export type Capabilities = {
  api: 1;
  protocol: "1.0";
  operations: readonly string[];
};
type Options = { signal?: AbortSignal; deadlineMs?: number };
export interface Port {
  hello(version: string): string;
  send(frame: string): void;
  listen(receiver: (frame: string | null) => void): () => void;
}
declare global {
  interface Window {
    veloxPort?: Port;
  }
}
const encoder = new TextEncoder();
const idPattern = /^[0-9a-f]{32}$/;
function object(x: unknown): asserts x is Record<string, unknown> {
  if (!x || typeof x !== "object" || Array.isArray(x)) invalid();
}
// Scan tokens before JSON.parse can collapse equivalent escaped keys.
export function decode(bytes: Uint8Array) {
  if (bytes.length > 65536) throw new BridgeError("LIMIT_EXCEEDED");
  try {
    const raw = new TextDecoder("utf-8", {
      fatal: true,
      ignoreBOM: true,
    }).decode(bytes);
    const scopes: Set<string>[] = [];
    for (const match of raw.matchAll(/"(?:[^"\\]|\\.)*"|[{}[\]]/gs)) {
      const t = match[0];
      if (t === "{" || t === "[") {
        if (scopes.push(new Set()) > 16) invalid();
      } else if (t === "}" || t === "]") scopes.pop();
      else {
        const str: string = JSON.parse(t);
        if (/[\uD800-\uDFFF]/u.test(str)) invalid();
        if (/^\s*:/.test(raw.slice(match.index + t.length))) {
          const keys = scopes.at(-1)!;
          if (keys.has(str)) invalid();
          keys.add(str);
        }
      }
    }
    const data: unknown = JSON.parse(raw, (_, x) => {
      if (
        typeof x === "number" &&
        (!Number.isFinite(x) || Math.abs(x) > Number.MAX_SAFE_INTEGER)
      )
        invalid();
      return x;
    });
    object(data);
    return data;
  } catch {
    return invalid();
  }
}
function read(s: string) {
  if (/[\uD800-\uDFFF]/u.test(s)) invalid();
  return decode(encoder.encode(s));
}
function state(x: unknown): State {
  object(x);
  const rect = (v: unknown) =>
    Array.isArray(v) &&
    v.length === 4 &&
    v.every((n) => Number.isSafeInteger(n) && n >= 0);
  if (
    !Number.isSafeInteger(x.sequence) ||
    Number(x.sequence) < 0 ||
    (x.visibility !== "foreground" && x.visibility !== "background") ||
    ![x.focused, x.dark, x.reducedMotion].every(
      (v) => typeof v === "boolean"
    ) ||
    ![x.width, x.height, x.fontScale].every(
      (v) => typeof v === "number" && v > 0
    ) ||
    !rect(x.safeArea) ||
    !rect(x.viewport) ||
    (x.keyboard !== null && !rect(x.keyboard))
  )
    invalid();
  for (const key of ["safeArea", "viewport", "keyboard"]) Object.freeze(x[key]);
  return Object.freeze(x) as State;
}
function capabilities(x: unknown): Capabilities {
  object(x);
  if (
    x.api !== 1 ||
    x.protocol !== "1.0" ||
    !Array.isArray(x.operations) ||
    !x.operations.every((v) => typeof v === "string")
  )
    invalid();
  Object.freeze(x.operations);
  return Object.freeze(x) as Capabilities;
}
type Pending = {
  finish: (error?: BridgeError, value?: unknown) => void;
  op: string;
};
const eventFields = {
  focusChanged: ["focused"],
  visibilityChanged: ["visibility"],
  windowChanged: ["width", "height", "safeArea", "viewport", "keyboard"],
  appearanceChanged: ["dark", "fontScale", "reducedMotion"],
} as const;
export type EventName = keyof typeof eventFields;
function deadline(operation: string) {
  if (["audio.play","network.observe","network.get"].includes(operation) || operation === "device.request" || operation === "camera.capture" || operation === "files.pick") return 120000;
  return operation === "storage.commit" ? 15000 : 5000;
}

type RevocationListener = (name: string, reason: string) => void;

export class Session {
  private revoked = new Set<RevocationListener>();
  onRevoked(fn: RevocationListener) {
    if (this.closed) throw new BridgeError("DISCONNECTED");
    this.revoked.add(fn);
    return () => { this.revoked.delete(fn); };
  }
  private pending = new Map<string, Pending>();
  private listeners = new Set<() => void>();
  private sid: string;
  private current: State;
  private detach: () => void = () => {};
  private closed = false;
  private target = 0;
  private syncing = false;
  private serial = 0n;
  generation = 0;
  readonly capabilities: Capabilities;
  constructor(private port: Port, version = "1.0") {
    const hello = read(port.hello(version));
    if (version !== "1.0" || hello.protocol !== version)
      throw new BridgeError("UNSUPPORTED");
    if (typeof hello.sessionId !== "string" || !idPattern.test(hello.sessionId))
      invalid();
    this.sid = hello.sessionId;
    this.current = state(hello.state);
    this.capabilities = capabilities(hello.capabilities);
    this.detach = port.listen((s) => this.receive(s));
  }
  get counts() {
    return [this.pending.size, this.listeners.size] as const;
  }
  snapshot = () => this.current;
  subscribe = (fn: () => void) => {
    if (this.closed) throw new BridgeError("DISCONNECTED");
    this.listeners.add(fn);
    return () => {
      this.listeners.delete(fn);
    };
  };
  private publish(next: State) {
    if (next.sequence <= this.current.sequence) return;
    this.current = next;
    for (const f of [...this.listeners]) {
      try {
        f();
      } catch (e) {
        console.error(e);
      }
    }
  }
  private async resync() {
    this.syncing = true;
    this.generation++;
    try {
      const fresh = await this.getState();
      if (fresh.sequence < this.target) {
        this.close();
        return;
      }
      if (!this.closed) this.publish(fresh);
    } catch {
      this.close();
    } finally {
      this.syncing = false;
    }
  }
  private receive(raw: string | null) {
    if (raw === null) {
      this.close();
      return;
    }
    try {
      const m = read(raw);
      if (m.sessionId !== this.sid || this.closed) return;
      if (m.protocol !== "1.0") invalid();
      if (m.kind === "event") {
        const next = state(m.payload);
        if (m.sequence !== next.sequence || typeof m.name !== "string")
          invalid();
        if (next.sequence <= this.current.sequence) return;
        if (
          m.name === "capabilityRevoked" &&
          typeof m.capability === "string" &&
          typeof m.reason === "string"
        ) {
          for (const fn of this.revoked) {
            try {
              fn(m.capability, m.reason);
            } catch (e) {
              console.error(e);
            }
          }
        }
        this.target = Math.max(next.sequence, this.target);
        if (this.syncing) return;
        if (next.sequence > this.current.sequence + 1) {
          void this.resync();
          return;
        }
        this.publish(next);
        return;
      }
      if (
        m.kind !== "response" ||
        typeof m.requestId !== "string" ||
        !idPattern.test(m.requestId)
      )
        invalid();
      const p = this.pending.get(m.requestId);
      if (!p) return;
      if (m.status === "ok" && !("error" in m)) {
        p.finish(
          undefined,
          p.op === "app.getState" ? state(m.result) : p.op === "app.getCapabilities" ? capabilities(m.result) : m.result
        );
      } else if (m.status === "error" && !("result" in m)) {
        object(m.error);
        if (
          typeof m.error.code !== "string" ||
          ![
            "NOT_DECLARED",
            "NOT_FOREGROUND",
            "DENIED",
            "EXPIRED",
            "CONFLICT",
            "NO_SPACE",
            "QUOTA_EXCEEDED",
            "STORAGE_OFFLINE",
            "INVALID_ARGUMENT",
            "LIMIT_EXCEEDED",
            "UNSUPPORTED",
            "UNAVAILABLE",
            "BUSY",
            "CANCELLED",
            "TIMEOUT",
            "DISCONNECTED",
          ].includes(m.error.code) ||
          typeof m.error.retryable !== "boolean"
        )
          invalid();
        p.finish(new BridgeError(m.error.code as Code, m.error.retryable));
      } else invalid();
    } catch {
      this.close();
    }
  }
  close = () => {
    if (this.closed) return;
    this.closed = true;
    this.generation++;
    this.detach();
    this.listeners.clear();
    this.revoked.clear();
    for (const p of this.pending.values())
      p.finish(new BridgeError("DISCONNECTED"));
  };
  private call<T>(
    operation: string,
    { signal, deadlineMs = deadline(operation) }: Options = {},
    params: unknown = {}
  ): Promise<T> {
    return new Promise((resolve, reject) => {
      if (this.closed) throw new BridgeError("DISCONNECTED");
      if (signal?.aborted) throw new BridgeError("CANCELLED");
      if (!Number.isInteger(deadlineMs) || deadlineMs < 1 || deadlineMs > deadline(operation))
        invalid();
      if (this.pending.size >= 32) throw new BridgeError("BUSY", true);
      const requestId = (++this.serial).toString(16).padStart(32, "0");
      const common = { protocol: "1.0", sessionId: this.sid, requestId };
      const cancel = (code: Code) => {
        if (!this.pending.has(requestId)) return;
        finish(new BridgeError(code));
        try {
          this.port.send(JSON.stringify({ ...common, kind: "cancel" }));
        } catch {
          this.close();
        }
      };
      const abort = () => cancel("CANCELLED");
      const timer = setTimeout(() => cancel("TIMEOUT"), deadlineMs);
      const finish = (e?: BridgeError, v?: unknown) => {
        if (!this.pending.delete(requestId)) return;
        clearTimeout(timer);
        signal?.removeEventListener("abort", abort);
        if (e) reject(e);
        else resolve(v as T);
      };
      this.pending.set(requestId, { finish, op: operation });
      signal?.addEventListener("abort", abort, { once: true });
      try {
        this.port.send(
          JSON.stringify({
            ...common,
            kind: "request",
            operation,
            deadlineMs,
            params,
          })
        );
      } catch {
        this.close();
      }
    });
  }
  // A coalesced native snapshot may change several properties at once.
  // Compare all fields so a background transition also revokes input focus.
  private on = (name: EventName, listener: (snapshot: State) => void) => {
    if (!Object.hasOwn(eventFields, name) || typeof listener !== "function")
      invalid();
    let last = this.current;
    return this.subscribe(() => {
      const next = this.current;
      const changed = eventFields[name].some(
        (key) => JSON.stringify(last[key]) !== JSON.stringify(next[key])
      );
      last = next;
      if (changed) listener(next);
    });
  };
  request<K extends keyof Operations>(
    op: K,
    params: Operations[K][0],
    options?: Options
  ): Promise<Operations[K][1]> {
    if (!this.capabilities.operations.includes(op))
      return Promise.reject(new BridgeError(/^(device|battery|sensors|audio|network)\./.test(op) ? "UNSUPPORTED" : "UNAVAILABLE"));
    return this.call(op, options, params);
  }
  async readFile(params: DataOperations["files.read"][0], options?: Options) {
    if (!Number.isSafeInteger(params.length) || params.length < 1 || params.length > 1048576)
      invalid();
    const bytes = new Uint8Array(params.length);
    let used = 0, eof = false;
    while (used < params.length && !eof) {
      const part = await this.request("files.read", {
        ...params,
        offset: params.offset + used,
        length: Math.min(12288, params.length - used),
      }, options);
      if (!part.eof && !part.bytes.length) invalid();
      bytes.set(part.bytes, used);
      used += part.bytes.length;
      eof = part.eof;
    }
    return { bytes: bytes.slice(0, used), eof };
  }
  getState = (o?: Options) => this.call<State>("app.getState", o);
  getCapabilities = (o?: Options) =>
    this.call<Capabilities>("app.getCapabilities", o);
  readonly app = Object.freeze({
    getState: this.getState,
    getCapabilities: this.getCapabilities,
    subscribe: this.on,
  });
}
export function connect(): Session | null {
  return typeof window !== "undefined" &&
    window === window.top &&
    window.veloxPort
    ? new Session(window.veloxPort)
    : null;
}

/** Pull bounded batches without overlapping calls. Stop on revocation or failure. */
export async function watchMotion(
  session: Session,
  handle: string,
  hz: import("./contracts").Rate,
  receive: (batch: DeviceOperations["sensors.drain"][1]) => void,
  stopped: (reason: string) => void,
) {
  let active = true;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const finish = (reason: string) => {
    if (!active) return;
    active = false;
    clearTimeout(timer);
    detach();
    stopped(reason);
  };
  const detach = session.onRevoked((op, reason) => {
    if (op === "device.request") finish(reason);
  });
  const sub = await session.request("sensors.subscribe", { handle, hz })
    .catch(error => { detach(); throw error; });
  const key = { handle, stream: sub.stream };
  const poll = async () => {
    if (!active) return;
    try {
      const batch = await session.request("sensors.drain", key);
      if (!active) return;
      receive(batch);
      if (active) timer = setTimeout(poll, 100);
    } catch (error) {
      if (active) {
        finish(error instanceof BridgeError ? error.code : "DISCONNECTED");
        await session.request("sensors.cancel", key).catch(() => {});
      }
    }
  };
  void poll();
  return async () => {
    if (!active) return;
    finish("cancelled");
    await session.request("sensors.cancel", key);
  };
}

export type { MediaOperations, LinkState, AudioState, MediaAccess } from "./contracts";

// Poll only while subscribed. A late response cannot call the unmounted view.
export async function watchNetwork(s: Session, changed:(v:import("./contracts").LinkState)=>void,
  failed:(reason:string)=>void, signal?:AbortSignal) {
  const {handle}=await s.request("network.observe",{},{signal});
  let timer:ReturnType<typeof setTimeout>|undefined, stopped=false, previous="";
  const detach=s.onRevoked(op=>{if(op==="network.observe"&&!stopped){void stop(); failed("EXPIRED");}});
  async function stop(){
    if(stopped)return;
    stopped=true;
    clearTimeout(timer);detach();signal?.removeEventListener("abort",stop);
    await s.request("network.unwatch",{handle}).catch(()=>{});
  }
  async function poll(){
    try{
      const v=await s.request("network.snapshot",{handle},{signal});
      if(stopped)return;
      const key=v.generation+":"+v.state;
      if(previous!==key){previous=key;changed(v);}
      if(!stopped)timer=setTimeout(poll,400);
    }catch(e){if(!stopped){void stop();failed(e instanceof BridgeError?e.code:"DISCONNECTED");}}
  }
  if(signal?.aborted)await stop();
  else {signal?.addEventListener("abort",stop,{once:true});void poll();}
  return stop;
}

export async function readNetwork(s:Session,handle:string,signal?:AbortSignal){
  const start=Date.now();
  try{
    for(;;){
      if(Date.now()-start>=10000)throw new BridgeError("TIMEOUT");
      const r=await s.request("network.poll",{handle},{signal});
      if(!r.ready){await new Promise(resolve=>setTimeout(resolve,50));continue;}
      if(!Number.isSafeInteger(r.size)||r.size<1||r.size>1048576)invalid();
      const b=new Uint8Array(r.size);
      for(let offset=0;offset<b.length;){
        const length=Math.min(8192,b.length-offset);
        const {bytes}=await s.request("network.read",{handle,offset,length},{signal});
        if(bytes.length!==length)invalid();
        b.set(bytes,offset);offset+=length;
      }
      return b;
    }
  }finally{await s.request("network.cancel",{handle}).catch(()=>{});}
}

// The caller owns playback. Detaching this observer does not resume or replay it.
export function watchPlayback(s:Session,handle:string,
  changed:(state:import("./contracts").AudioState)=>void, failed:(reason:string)=>void) {
  let active=true,timer:ReturnType<typeof setTimeout>|undefined;
  const detach=s.onRevoked(op=>{if(active&&op==="audio.play"){stop();failed("EXPIRED");}});
  function stop(){
    if(!active)return;
    active=false;clearTimeout(timer);detach();
  }
  async function poll(){
    try{
      const state=await s.request("audio.status",{handle});
      if(!active)return;
      changed(state);
      if(!state.playing&&!state.paused)stop();
      if(active)timer=setTimeout(poll,300);
    }catch(e){if(active){stop();failed(e instanceof BridgeError?e.code:"DISCONNECTED");}}
  }
  void poll();
  return stop;
}
