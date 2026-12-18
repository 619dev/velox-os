// Included only in diagnostic packages 7 and 8.
import type { Book } from "./book";
import { blank, position, uuid, errorCode, Library } from "./model";
import { check } from "./audit";
const pause = (ms = 350) => new Promise((resolve) => setTimeout(resolve, ms));
const mark = (s: string) => (document.documentElement.dataset.test = s);
async function layouts() {
  const app = document.getElementById("app")!;
  const root = document.documentElement;
  const old = root.className;
  const size = root.style.fontSize;
  let n = 0;
  for (const width of [320, 360, 390, 430])
    for (const landscape of [false, true])
      for (const dark of [false, true])
        for (const scale of [1, 1.5, 2]) {
          app.style.width = (landscape ? width * 2 : width) + "px";
          app.style.height = (landscape ? width : width * 2) + "px";
          root.classList.toggle("dark", dark);
          root.style.fontSize = 16 * scale + "px";
          const list = document.querySelector<HTMLElement>(".list")!;
          check(list.offsetWidth > 0 === landscape, "columns" + n);
          check(app.scrollWidth <= app.clientWidth, "overflow" + n);
          check(
            getComputedStyle(root).colorScheme === (dark ? "dark" : "light"),
            "theme"
          );
          for (const b of app.querySelectorAll("button")) {
            if (b.offsetWidth)
              check(b.offsetWidth >= 48 && b.offsetHeight >= 48, "target" + n);
          }
          n++;
        }
  app.removeAttribute("style");
  root.className = old;
  root.style.fontSize = size;
  check(n === 48, "matrix");
}
async function seed(book: Book, count: number) {
  const lib = book.library;
  while (lib.catalog.rows.length < count) {
    const rows = [...lib.catalog.rows];
    const changes = [];
    while (changes.length < 25 && rows.length < count) {
      const { note } = blank();
      note.title = "本机 " + rows.length;
      note.body = "样本记录";
      rows.push({
        id: note.id,
        title: note.title,
        excerpt: note.body,
        photos: 0,
      });
      changes.push({
        key: "n." + note.id,
        value: note,
        expectedRevision: null,
      });
    }
    const dir = await lib.api.request("storage.get", { key: "catalog" });
    await lib.api.request("storage.commit", {
      transactionId: uuid(),
      changes: [
        ...changes,
        {
          key: "catalog",
          value: { rows, recent: null },
          expectedRevision: dir?.revision ?? null,
        },
      ],
    });
    await lib.load();
    await pause();
  }
}
export async function suite(book: Book, version: number) {
  try {
    if (version === 3) {
      check(
        !document.querySelector("#camera") && book.entry?.photos.length === 1,
        "upgrade"
      );
      try {
        await book.session.request("camera.capture", {});
        throw Error("accepted");
      } catch (e) {
        check(errorCode(e) === "NOT_DECLARED", "removed");
      }
      mark("REMOVED PASS");
      return;
    }
    for (const count of [0, 1, 100]) {
      await seed(book, count);
      check(book.library.catalog.rows.length === count, "seed");
      await book.open();
      const note = book.entry!.note;
      book.edit({ ...note, title: "<img src=x> 标题", body: "全文标记" });
      check(await book.save(), "create");
      await pause();
      check(
        (await book.library.search("全文标记"))[0]?.id === note.id,
        "search"
      );
      book.edit(
        position(
          { ...note, title: "修改标题", body: "你🙂\n第二行" },
          "body",
          1,
          3,
          0
        )
      );
      check(await book.save(), "edit");
      await book.back();
      await book.start();
      await pause();
      const reopened = book.entry!.note;
      const area = document.querySelector("textarea")!;
      check(
        reopened.title === "修改标题" &&
          area.value === "你🙂\n第二行" &&
          area.selectionStart === 1 &&
          area.selectionEnd === 3,
        "reopen"
      );
      if (count === 100) await layouts();
      const del = () =>
        document
          .querySelector<HTMLButtonElement>(".editor footer .danger")!
          .click();
      del();
      await pause();
      document.querySelector<HTMLButtonElement>("dialog button")!.click();
      await pause();
      check(book.entry && !document.querySelector("dialog"), "cancel");
      del();
      await pause();
      document.querySelector<HTMLButtonElement>("dialog .danger")!.click();
      for (let i = 0; i < 40 && book.entry; i++) await pause();
      const lib = new Library(book.session);
      await lib.load();
      check(
        !book.entry &&
          lib.catalog.rows.length === count &&
          !(await lib.api.request("storage.get", { key: "n." + note.id })),
        "delete"
      );
      mark("DATA " + count + " PASS");
      await pause(1800);
    }
    mark("SUITE 0 1 100 48 PASS");
  } catch (e) {
    mark("ERROR " + (e instanceof Error ? e.message : "suite"));
  }
}
