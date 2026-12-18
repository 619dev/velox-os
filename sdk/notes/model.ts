import { BridgeError, type Session } from "../core";
import type { DataOperations } from "../contracts";

type RecordData = NonNullable<DataOperations["storage.get"][1]>;
export type Photo = RecordData["attachments"][number];
export type Note = {
  id: string;
  title: string;
  body: string;
  field: "title" | "body";
  start: number;
  end: number;
  scroll: number;
};
export type Summary = {
  id: string;
  title: string;
  excerpt: string;
  photos: number;
};
export type Entry = { note: Note; revision: string | null; photos: Photo[] };
type Catalog = { recent: string | null; rows: Summary[] };
type Change = DataOperations["storage.commit"][0]["changes"][number];
type Batch = DataOperations["storage.commit"][0];
type API = Pick<Session, "request">;

export const uuid = () => crypto.randomUUID().replaceAll("-", "");
export const bytes = (v: unknown) =>
  new TextEncoder().encode(JSON.stringify(v)).length;
export const errorCode = (e: unknown) =>
  e instanceof BridgeError ? e.code : "FAILED";
export const blank = (): Entry => ({
  note: {
    id: uuid(),
    title: "",
    body: "",
    start: 0,
    end: 0,
    scroll: 0,
    field: "body",
  },
  revision: null,
  photos: [],
});

// DOM positions are UTF-16 code units. Persist only whole grapheme boundaries.
const segmenter = new Intl.Segmenter("zh", { granularity: "grapheme" });
export function boundary(text: string, offset: number) {
  if (offset <= 0) return 0;
  return segmenter.segment(text).containing(offset)?.index ?? text.length;
}
function short(text: string, limit: number) {
  return text.slice(0, boundary(text, limit));
}
export function position(
  n: Note,
  field: Note["field"],
  a: number,
  b: number,
  scroll: number
) {
  return {
    ...n,
    field,
    start: boundary(n[field], a),
    end: boundary(n[field], b),
    scroll: Math.max(0, Math.round(scroll)),
  };
}
export class Library {
  catalog: Catalog = { recent: null, rows: [] };
  private revision: string | null = null;
  constructor(readonly api: API) {}
  async load() {
    const r = await this.api.request("storage.get", { key: "catalog" });
    this.catalog = r ? (r.value as Catalog) : { recent: null, rows: [] };
    this.revision = r?.revision ?? null;
  }
  async open(id: string): Promise<Entry> {
    const r = await this.api.request("storage.get", { key: "n." + id });
    if (!r) throw new BridgeError("CONFLICT");
    return {
      note: r.value as Note,
      revision: r.revision,
      photos: r.attachments,
    };
  }
  async search(term: string, stopped: () => boolean = () => false) {
    const q = term.trim().toLocaleLowerCase();
    if (!q) return this.catalog.rows;
    for (let attempt = 0; ; attempt++) {
      try {
        const hits = new Set<string>();
        let cursor: string | undefined;
        do {
          const page: DataOperations["storage.list"][1] =
            await this.api.request("storage.list", {
              prefix: "n.",
              cursor,
              limit: 8,
            });
          if (stopped()) return [];
          await Promise.all(
            page.items.map(async ({ key }) => {
              const id = key.slice(2);
              const { note } = await this.open(id);
              if (
                (note.title + "\n" + note.body).toLocaleLowerCase().includes(q)
              )
                hits.add(id);
            })
          );
          cursor = page.cursor ?? undefined;
          // Yield between pages so a search never monopolizes the host bridge.
          if (cursor) await new Promise((resolve) => setTimeout(resolve, 80));
        } while (cursor && !stopped());
        return this.catalog.rows.filter((row) => hits.has(row.id));
      } catch (e) {
        if (errorCode(e) !== "CONFLICT" || attempt >= 2) throw e;
        await this.load();
      }
    }
  }
  private async commit(batch: Batch) {
    try {
      return await this.api.request("storage.commit", batch);
    } catch (e) {
      if (
        !["TIMEOUT", "DISCONNECTED", "STORAGE_OFFLINE"].includes(errorCode(e))
      )
        throw e;
      const tx = await this.api.request("storage.status", {
        transactionId: batch.transactionId,
      });
      if (tx.status === "committed" && tx.result) return tx.result;
      // No blind replay. A matching transaction stamp proves the atomic write.
      const dir = await this.api.request("storage.get", { key: "catalog" });
      if (
        (dir?.value as { stamp?: string })?.stamp !== batch.transactionId ||
        !dir
      )
        throw new BridgeError("CONFLICT");
      return {
        transactionId: batch.transactionId,
        revisions: [dir.revision, dir.revision],
      };
    }
  }
  async save(entry: Entry, handle?: string, remove = false) {
    const { note, photos, revision } = entry;
    const rows = this.catalog.rows.filter((r) => r.id !== note.id);
    const transactionId = uuid();
    const key = "n." + note.id;
    const attachments: { attachmentId: string }[] = photos.map(
      ({ attachmentId }) => ({ attachmentId })
    );
    if (!remove)
      rows.unshift({
        id: note.id,
        title: short(note.title, 36),
        excerpt: short(note.body.trim(), 36),
        photos: photos.length + Number(!!handle),
      });
    const catalog = {
      rows,
      recent: remove ? null : note.id,
      stamp: transactionId,
    };
    if (
      bytes(note) > 32768 ||
      bytes(catalog) > 32768 ||
      photos.length + Number(!!handle) > 8
    )
      throw new BridgeError("LIMIT_EXCEEDED");
    const change: Change = remove
      ? { key, delete: true, expectedRevision: revision! }
      : {
          key,
          value: note,
          expectedRevision: revision,
          attachments: handle ? [...attachments, { handle }] : attachments,
        };
    const batch = {
      transactionId,
      changes: [
        change,
        { key: "catalog", value: catalog, expectedRevision: this.revision },
      ],
    };
    if (bytes(batch) > 65000) throw new BridgeError("LIMIT_EXCEEDED");
    const result = await this.commit(batch);
    this.catalog = catalog;
    this.revision = result.revisions[1];
    if (handle) return this.open(note.id);
    return { note, revision: result.revisions[0], photos };
  }
}
