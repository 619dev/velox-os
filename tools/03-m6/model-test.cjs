const { test } = require("node:test");
const assert = require("node:assert/strict");
const { Book } = require("../../out/03m6/node/notes/book");
const { boundary, blank, Library } = require("../../out/03m6/node/notes/model");
const { BridgeError } = require("../../out/03m6/node/core");
global.window = global;
test("UTF16 boundaries", () => {
  for (const s of ["🙂", "👨‍👩‍👧", "e\u0301", "🇨🇳"]) {
    for (let i = 0; i < s.length; i++)
      assert.equal(boundary("你" + s, 1 + i), 1);
    assert.equal(boundary("你" + s, 1 + s.length), 1 + s.length);
  }
});
test("composition, changes during save, explicit save and debounce", async () => {
  const b = new Book({ subscribe() {} });
  await b.open();
  let finish;
  b.library.save = (entry) =>
    new Promise((done) => {
      finish = () => done({ ...entry, revision: "1" });
    });
  b.composing = true;
  b.edit({ ...b.entry.note, body: "一" });
  assert.equal(await b.save(), false);
  b.composing = false;
  const pending = b.save();
  b.edit({ ...b.entry.note, body: "二" });
  finish();
  assert.equal(await pending, false);
  assert.equal(b.dirty, true);
  assert.equal(b.entry.note.body, "二");
  assert.equal(b.entry.revision, "1");
  b.library.save = async (entry) => ({ ...entry, revision: "2" });
  await new Promise((r) => setTimeout(r, 850));
  assert.equal(b.dirty, false);
  assert.equal(b.entry.revision, "2");
});
test("conflict, copy, reload and overflow preserve user content", async () => {
  const b = new Book({
    subscribe() {},
    request: async () => {
      throw new BridgeError("CONFLICT");
    },
  });
  await b.open();
  const old = b.entry.note.id;
  b.edit({ ...b.entry.note, title: "x" });
  assert.equal(await b.save(), false);
  assert.equal(b.status, "冲突");
  b.library.load = async () => {};
  b.library.save = async (entry) => ({ ...entry, revision: "1" });
  await b.resolve(true);
  assert.notEqual(b.entry.note.id, old);
  assert.equal(b.entry.note.title, "x 副本");
  const saved = b.entry;
  b.library.catalog.rows = [{ id: saved.note.id }];
  b.library.open = async () => saved;
  b.edit({ ...saved.note, title: "y" });
  b.fail(new BridgeError("CONFLICT"));
  await b.resolve(false);
  assert.equal(b.entry.note.title, "x 副本");
  const e = blank();
  e.note.body = "你".repeat(12000);
  await assert.rejects(new Library({}).save(e), { code: "LIMIT_EXCEEDED" });
  assert.equal(e.note.body.length, 12000);
});
test("expired cursor restarts pagination", async () => {
  let n = 0;
  const lib = new Library({
    request: async (op, p) => {
      if (op === "storage.get") return { value: { rows: [] }, revision: "1" };
      if (p.cursor) throw new BridgeError("CONFLICT");
      return { items: [], cursor: ++n === 1 ? "stale" : null };
    },
  });
  assert.deepEqual(await lib.search("x"), []);
  assert.equal(n, 2);
});
test("retry an interrupted autosave once after focus returns", async () => {
  let resume,
    focused = false,
    n = 0;
  const b = new Book({
    subscribe(f) {
      resume = f;
    },
    snapshot: () => ({ focused, visibility: "foreground" }),
  });
  await b.open();
  b.library.save = async (e) => {
    n++;
    if (!focused) throw new BridgeError("NOT_FOREGROUND");
    return { ...e, revision: "1" };
  };
  b.edit({ ...b.entry.note, body: "你🙂\n", start: 4, end: 4 });
  assert.equal(await b.save(), false);
  assert.equal(b.dirty, true);
  focused = true;
  resume();
  await new Promise((resolve) => setTimeout(resolve, 850));
  assert.equal(n, 2);
  assert.equal(b.status, "已保存");
});
