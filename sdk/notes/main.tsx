/// <reference types="vite/client" />
import {
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  useSyncExternalStore,
} from "react";
import { createRoot } from "react-dom/client";
import { connect } from "../core";
import { Book } from "./book";
import { position, type Photo, type Summary } from "./model";
import "./style.css";
import { suite } from "./suite";

declare const __VERSION__: number;
declare const __AUDIT__: boolean;
const version = __VERSION__;
const root = createRoot(document.getElementById("app")!);

function Preview({ book, photo }: { book: Book; photo: Photo }) {
  const canvas = useRef<HTMLCanvasElement>(null);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    let live = true;
    async function load() {
      const bytes = new Uint8Array(photo.size);
      for (let i = 0; i < photo.size && live; ) {
        const part = await book.session.readFile({
          attachmentId: photo.attachmentId,
          offset: i,
          length: Math.min(1048576, photo.size - i),
        });
        if (!part.bytes.length) throw Error();
        bytes.set(part.bytes, i);
        i += part.bytes.length;
      }
      if (!live) return;
      const bitmap = await createImageBitmap(
        new Blob([bytes], { type: "image/jpeg" })
      );
      const c = canvas.current;
      if (c) {
        c.width = Math.min(640, bitmap.width);
        c.height = Math.max(
          1,
          Math.round((c.width * bitmap.height) / bitmap.width)
        );
        c.getContext("2d")?.drawImage(bitmap, 0, 0, c.width, c.height);
        c.dataset.ready = "true";
      }
      bitmap.close();
    }
    load().catch(() => {
      if (live) setFailed(true);
    });
    return () => {
      live = false;
    };
  }, [photo.attachmentId, book]);
  return failed ? (
    <p>未能读取附件</p>
  ) : (
    <canvas aria-label="照片预览" ref={canvas} />
  );
}

function List({ book }: { book: Book }) {
  const [query, setQuery] = useState("");
  const [results, setResults] = useState<Summary[]>([]);
  const [page, setPage] = useState(0);
  const [loading, setLoading] = useState(false);
  const rows = book.library.catalog.rows;
  useEffect(() => {
    let stale = false;
    setPage(0);
    setLoading(!!query.trim());
    const timer = setTimeout(
      () =>
        void book.library
          .search(query, () => stale)
          .then((v) => {
            if (!stale) setResults(v);
          })
          .catch((e) => {
            if (!stale) book.fail(e);
          })
          .finally(() => {
            if (!stale) setLoading(false);
          }),
      240
    );
    return () => {
      stale = true;
      clearTimeout(timer);
    };
  }, [query, rows, book]);
  const items = query.trim() ? results : rows;
  return (
    <section className="list" aria-label="笔记列表">
      <header>
        <div>
          <h1>笔记</h1>
          <small>本机 · {rows.length} 篇</small>
        </div>
        <button
          id="new"
          className="primary"
          disabled={book.busy || book.dirty}
          onClick={() => void book.open()}
        >
          ＋ 新建
        </button>
      </header>
      <input
        type="search"
        aria-label="搜索标题和正文"
        placeholder="搜索标题和正文"
        value={query}
        onChange={(e) => setQuery(e.target.value)}
      />
      {loading ? (
        <p role="status">正在查找…</p>
      ) : items.length === 0 ? (
        <div className="empty">
          <div className="paper" aria-hidden="true">
            <i />
            <i />
            <i />
          </div>
          <h2>{query ? "没有匹配的笔记" : "写下第一篇笔记"}</h2>
          <p>{query ? "试试其他关键词" : "离线编辑，自动保存在本机"}</p>
        </div>
      ) : (
        <div className="rows">
          {items.slice(page * 3, page * 3 + 3).map((r) => (
            <button
              key={r.id}
              disabled={book.busy || book.dirty}
              aria-current={r.id === book.entry?.note.id}
              onClick={() => void book.open(r.id)}
            >
              <strong>{r.title || "无标题"}</strong>
              <small>
                {r.photos ? "▧ " + r.photos + " · " : ""}
                {r.excerpt || "空白笔记"}
              </small>
            </button>
          ))}
        </div>
      )}
      {items.length > 3 && (
        <footer>
          <button disabled={!page} onClick={() => setPage(page - 1)}>
            上一页
          </button>
          <small>
            {page + 1} / {Math.ceil(items.length / 3)}
          </small>
          <button
            disabled={(page + 1) * 3 >= items.length}
            onClick={() => setPage(page + 1)}
          >
            下一页
          </button>
        </footer>
      )}
    </section>
  );
}
function Editor({ book }: { book: Book }) {
  const { note: n, photos } = book.entry!;
  const title = useRef<HTMLInputElement>(null),
    body = useRef<HTMLTextAreaElement>(null);
  const [sheet, setSheet] = useState<"delete" | "photos" | "">("");
  const [index, setIndex] = useState(0);
  const [pre, setPre] = useState("");
  const [focus, setFocus] = useState("");
  const photo = photos[Math.min(index, photos.length - 1)];
  useLayoutEffect(() => {
    const el = n.field === "title" ? title.current : body.current;
    el?.setSelectionRange(n.start, n.end);
    if (body.current) body.current.scrollTop = n.scroll;
  }, [n.id]);
  function bind(field: "title" | "body") {
    type Input = HTMLInputElement | HTMLTextAreaElement;
    function change(el: Input) {
      if (book.composing || !book.entry) return;
      const before = book.entry.note;
      book.edit(
        position(
          { ...before, [field]: el.value },
          field,
          el.selectionStart ?? 0,
          el.selectionEnd ?? 0,
          body.current?.scrollTop ?? 0
        )
      );
    }
    return {
      value: n[field],
      onChange: (e: React.ChangeEvent<Input>) => change(e.currentTarget),
      onSelect: (e: React.SyntheticEvent<Input>) => change(e.currentTarget),
      onScroll: (e: React.UIEvent<Input>) => {
        if (e.currentTarget === document.activeElement) change(e.currentTarget);
      },
      onFocus: () => setFocus(field),
      onBlur: () => {
        book.composing = false;
        setPre("");
        book.schedule();
      },
      onCompositionStart: () => {
        book.composing = true;
      },
      onCompositionUpdate: (e: React.CompositionEvent) => setPre(e.data),
      onCompositionEnd: (e: React.CompositionEvent<Input>) => {
        book.composing = false;
        setPre("");
        change(e.currentTarget);
        book.schedule();
      },
    };
  }
  return (
    <section className={"editor " + focus} aria-label="笔记编辑">
      <header>
        <button onClick={() => void book.back()} disabled={book.busy}>
          ‹ 列表
        </button>
        <small
          role="status"
          className={book.status === "已保存" ? "success" : ""}
        >
          {book.status}
        </small>
        <button
          className="primary"
          disabled={book.busy || book.status === "冲突"}
          onClick={() => void book.save()}
        >
          保存
        </button>
      </header>
      {book.notice && <div role="alert">{book.notice}</div>}
      {book.status === "冲突" && (
        <footer>
          <button onClick={() => void book.resolve(false)}>重新载入</button>
          <button onClick={() => void book.resolve(true)}>另存副本</button>
        </footer>
      )}
      <input
        ref={title}
        aria-label="标题"
        placeholder="标题"
        {...bind("title")}
      />
      {pre && <output>{pre}</output>}
      <textarea
        ref={body}
        aria-label="正文"
        placeholder="开始记录…"
        {...bind("body")}
      />
      <footer>
        {version !== 3 && (
          <button
            id="camera"
            disabled={book.busy}
            onClick={() => void book.attach(true)}
          >
            拍照
          </button>
        )}
        {version >= 2 && (
          <button
            id="pick"
            disabled={book.busy}
            onClick={() => void book.attach(false)}
          >
            选图
          </button>
        )}
        <button
          disabled={!photos.length || book.busy}
          onClick={() => {
            setIndex(0);
            setSheet("photos");
          }}
        >
          附件 {photos.length}
        </button>
        <button
          className="danger"
          disabled={book.busy}
          onClick={() => setSheet("delete")}
        >
          删除
        </button>
      </footer>
      {sheet && (
        <dialog
          ref={(d) => {
            if (d && !d.open) d.showModal();
          }}
          onCancel={() => setSheet("")}
        >
          {sheet === "delete" ? (
            <>
              <h2>删除这篇笔记？</h2>
              <p>正文和仅由它使用的照片将被删除。</p>
              <footer>
                <button onClick={() => setSheet("")}>取消</button>
                <button
                  className="danger"
                  onClick={() => {
                    setSheet("");
                    void book.save(undefined, true);
                  }}
                >
                  确认删除
                </button>
              </footer>
            </>
          ) : (
            <>
              <header>
                <h2>
                  照片 {index + 1} / {photos.length}
                </h2>
                <button onClick={() => setSheet("")}>关闭</button>
              </header>
              {photo && <Preview book={book} photo={photo} />}
              <footer>
                <button disabled={!index} onClick={() => setIndex(index - 1)}>
                  上一张
                </button>
                <button
                  disabled={index + 1 >= photos.length}
                  onClick={() => setIndex(index + 1)}
                >
                  下一张
                </button>
                <button
                  className="danger"
                  onClick={() => {
                    setSheet("");
                    book.detach(index);
                  }}
                >
                  移除
                </button>
              </footer>
            </>
          )}
        </dialog>
      )}
    </section>
  );
}
function App({ book }: { book: Book }) {
  useSyncExternalStore(book.subscribe, book.snapshot);
  const state = useSyncExternalStore(
    book.session.subscribe,
    book.session.snapshot
  );
  useLayoutEffect(() => {
    const el = document.documentElement;
    el.classList.toggle("keyboard", !!state.keyboard);
    el.classList.toggle("dark", state.dark);
    el.classList.toggle("reduced", state.reducedMotion);
    el.style.fontSize = 16 * state.fontScale + "px";
  }, [state]);
  if (book.status === "载入失败")
    return <button onClick={() => void book.start()}>读取失败 · 重试</button>;
  if (book.status === "正在载入") return <p>正在载入…</p>;
  return (
    <main className={book.entry ? "editing" : ""}>
      <List book={book} />
      {book.entry ? (
        <Editor key={book.entry.note.id} book={book} />
      ) : (
        book.notice && <p role="alert">{book.notice}</p>
      )}
    </main>
  );
}
function boot() {
  const session = connect();
  if (!session) return;
  if (!session.capabilities.operations.includes("storage.get")) {
    root.render(<p>正在检查离线资源…</p>);
    return;
  }
  const book = new Book(session);
  root.render(<App book={book} />);
  void book.start().then(() => {
    if (__AUDIT__) {
      if (version === 1) {
        book.subscribe(() => {
          const n = book.entry?.note;
          document.documentElement.dataset.test =
            book.status === "已保存" &&
            !book.dirty &&
            n?.body === "你🙂\n" &&
            n.start === 4 &&
            n.end === 4
              ? "EDIT SAVED"
              : "";
        });
      } else void suite(book, version);
    }
  });
}
if (window.veloxPort) boot();
else addEventListener("veloxready", boot, { once: true });
