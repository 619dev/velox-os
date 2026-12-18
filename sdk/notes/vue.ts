import { createApp, h, ref } from "vue";
import { connect } from "../core";
import { Book } from "./book";
import { position } from "./model";
import "./style.css";

function boot() {
  const session = connect();
  if (!session || !session.capabilities.operations.includes("storage.get"))
    return;
  const book = new Book(session);
  const serial = ref(0);
  book.subscribe(() => serial.value++);
  createApp({
    setup() {
      void book.start();
      return () => {
        void serial.value;
        const entry = book.entry;
        return h("section", { class: "editor body" }, [
          h("h1", "Vue · 本机笔记"),
          h("small", { role: "status" }, book.notice || book.status),
          entry
            ? h("textarea", {
                "aria-label": "正文",
                value: entry.note.body,
                onInput: (e: Event) => {
                  const el = e.target as HTMLTextAreaElement;
                  book.edit(
                    position(
                      { ...entry.note, body: el.value },
                      "body",
                      el.selectionStart,
                      el.selectionEnd,
                      el.scrollTop
                    )
                  );
                },
              })
            : h("button", { onClick: () => book.open() }, "新建"),
          entry
            ? h("footer", [
                h("button", { onClick: () => book.save() }, "保存"),
                h("button", { onClick: () => book.attach(true) }, "拍照"),
                h("button", { onClick: () => book.attach(false) }, "选图"),
                h("small", "附件 " + entry.photos.length),
              ])
            : null,
        ]);
      };
    },
  }).mount("#app");
}
if (window.veloxPort) boot();
else addEventListener("veloxready", boot, { once: true });
