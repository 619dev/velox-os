// Diagnostic packages only. All persistent operations use the public Session.
import { BridgeError, connect, type Session } from "../core";
import { blank, Library, position, errorCode, type Entry } from "./model";
export function check(ok: unknown, message: string): asserts ok {
  if (!ok) throw Error(message);
}
async function reject(call: Promise<unknown>, code: string) {
  try {
    await call;
  } catch (e) {
    check(errorCode(e) === code, code);
    return;
  }
  throw Error("accepted-" + code);
}
export function audit(mount: (run: () => void) => (s: string) => void) {
  const start = () => {
    const session = connect();
    if (!session?.capabilities.operations.includes("storage.get")) return;
    const real = session.request.bind(session);
    let lose = false,
      queries = 0;
    const api: Pick<Session, "request"> = {
      request: async (op, p, opts) => {
        const result = await real(op, p, opts);
        if (op === "storage.status") queries++;
        if (lose && op === "storage.commit") {
          lose = false;
          throw new BridgeError("TIMEOUT");
        }
        return result;
      },
    };
    const lib = new Library(api);
    let i = 0,
      stage = "",
      a: Entry;
    const render = mount(() => void run().catch(fail));
    function mark(s: string) {
      stage = s;
      document.documentElement.dataset.test = s;
      render(s);
    }
    function fail(e: unknown) {
      mark("ERROR " + (e instanceof Error ? e.message : "exception"));
    }
    async function verify(entry: Entry, round: number) {
      check(
        entry.note.body === "你好🙂\n" + round &&
          entry.note.start === 2 &&
          entry.note.end === 4,
        "body"
      );
      check(entry.photos.length === 1, "count");
      const meta = entry.photos[0];
      const { bytes, eof } = await session!.readFile({
        attachmentId: meta.attachmentId,
        offset: 0,
        length: meta.size,
      });
      const digest = Array.from(
        new Uint8Array(
          await crypto.subtle.digest("SHA-256", new Uint8Array(bytes))
        ),
        (x) => x.toString(16).padStart(2, "0")
      ).join("");
      check(
        eof && bytes.length === meta.size && digest === meta.sha256,
        "digest"
      );
    }
    async function next() {
      if (i === 10) {
        mark("COMPLETE");
        return;
      }
      i++;
      const draft = blank();
      draft.note.body = "初稿" + i;
      draft.note.title = "验证 " + i;
      a = await lib.save(draft);
      mark("DENY " + i);
    }
    async function run() {
      if (!stage.startsWith("DENY") && !stage.startsWith("ALLOW")) return;
      const first = stage.startsWith("DENY");
      mark("BUSY " + i);
      const photo = real("camera.capture", {});
      if (first) {
        await reject(photo, "DENIED");
        const old = await lib.open(a.note.id);
        check(
          old.revision === a.revision &&
            old.photos.length === 0 &&
            old.note.body === a.note.body,
          "denial"
        );
        mark("ALLOW " + i);
        return;
      }
      const { handle } = await photo;
      const note = position(
        { ...a.note, body: "你好🙂\n" + i },
        "body",
        2,
        4,
        0
      );
      lose = true;
      const b = await lib.save({ ...a, note }, handle);
      check(queries === i && a.revision !== b.revision, "receipt");
      await real("files.release", { handle });
      await reject(lib.save(b, handle), "EXPIRED");
      await reject(lib.save(a), "CONFLICT");
      const reopened = new Library(session!);
      await reopened.load();
      await verify(await reopened.open(note.id), i);
      mark("PASS " + i);
      setTimeout(() => void next().catch(fail), 1800);
    }
    async function init() {
      await lib.load();
      if (lib.catalog.rows.length === 10) {
        for (let n = 1; n <= 10; n++) {
          await verify(await lib.open(lib.catalog.rows[10 - n].id), n);
          await new Promise((r) => setTimeout(r, 150));
        }
        mark("COLD");
        return;
      }
      await next();
    }
    void init().catch(fail);
  };
  if (window.veloxPort) start();
  else addEventListener("veloxready", start, { once: true });
}
