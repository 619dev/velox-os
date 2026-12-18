import {
  blank,
  bytes,
  errorCode,
  Library,
  type Entry,
  type Note,
} from "./model";
import type { Session } from "../core";

export const messages: Record<string, string> = {
  CONFLICT: "版本冲突，请重新载入或另存副本",
  LIMIT_EXCEEDED: "超出存储限制，请缩短内容或移除附件",
  NO_SPACE: "存储空间不足",
  QUOTA_EXCEEDED: "应用配额已满",
  EXPIRED: "附件已过期，请重新选择",
  DENIED: "已拒绝授权，正文保留",
  NOT_DECLARED: "此版本未申请该权限",
  CANCELLED: "已取消",
  UNAVAILABLE: "设备不可用",
  NOT_FOREGROUND: "返回前台后请重试",
  DISCONNECTED: "连接已断开，请重新打开",
  TIMEOUT: "等待超时，请核对存储状态",
};
export class Book {
  readonly library: Library;
  entry?: Entry;
  status = "正在载入";
  notice = "";
  dirty = false;
  busy = false;
  composing = false;
  private generation = 0;
  private timer?: number;
  private serial = 0;
  private awaitingFocus = false;
  private retryGeneration = -1;
  private resumeSave = () => {
    if (!this.awaitingFocus) return;
    const state = this.session.snapshot();
    if (!state.focused || state.visibility !== "foreground") return;
    this.awaitingFocus = false;
    this.schedule();
  };
  private listeners = new Set<() => void>();
  constructor(readonly session: Session) {
    this.library = new Library(session);
    session.subscribe(this.resumeSave);
  }
  subscribe = (fn: () => void) => {
    this.listeners.add(fn);
    return () => {
      this.listeners.delete(fn);
    };
  };
  snapshot = () => this.serial;
  publish() {
    this.serial++;
    this.listeners.forEach((f) => f());
  }
  fail(e: unknown) {
    const code = errorCode(e);
    this.notice = messages[code] ?? "操作未完成，请重试";
    if (code === "CONFLICT") this.status = "冲突";
    else if (this.dirty || this.busy) this.status = "保存失败";
    this.publish();
  }
  async start() {
    try {
      await this.library.load();
      const id = this.library.catalog.recent;
      if (id) {
        await this.open(id);
        if (!this.entry) this.status = "载入失败";
      } else this.status = "就绪";
    } catch (e) {
      this.status = "载入失败";
      this.fail(e);
    }
    this.publish();
  }
  async open(id?: string) {
    if (this.busy || this.dirty || this.composing) return;
    this.busy = true;
    this.publish();
    try {
      this.entry = id ? await this.library.open(id) : blank();
      this.notice = "";
      this.status = id ? "已保存" : "新笔记";
    } catch (e) {
      this.fail(e);
    } finally {
      this.busy = false;
      this.publish();
    }
  }
  edit(note: Note) {
    const e = this.entry;
    if (!e || JSON.stringify(e.note) === JSON.stringify(note)) return;
    this.entry = { ...e, note };
    this.dirty = true;
    this.generation++;
    this.notice = bytes(note) > 30000 ? "接近单篇 32 KiB 上限" : "";
    if (this.status !== "冲突") {
      this.status = "未保存";
      this.schedule();
    }
    this.publish();
  }
  schedule() {
    clearTimeout(this.timer);
    if (this.dirty && !this.composing && this.status !== "冲突")
      this.timer = window.setTimeout(() => void this.save(), 700);
  }
  async save(handle?: string, remove = false): Promise<boolean> {
    if (this.busy || this.composing || !this.entry || this.status === "冲突")
      return false;
    clearTimeout(this.timer);
    this.awaitingFocus = false;
    const snapshot = this.entry,
      serial = this.generation;
    this.busy = true;
    this.status = "保存中";
    this.notice = "";
    this.publish();
    try {
      if (remove && !snapshot.revision) this.entry = undefined;
      else {
        const saved = await this.library.save(snapshot, handle, remove);
        this.entry = remove ? undefined : { ...saved, note: this.entry.note };
      }
      this.dirty = this.generation !== serial;
      this.status = this.dirty ? "未保存" : "已保存";
      if (this.dirty) this.schedule();
      return !this.dirty;
    } catch (e) {
      // Rotation can briefly revoke focus while a debounced write is queued.
      // Only retry a definite rejection, never an uncertain transaction or grant.
      if (
        errorCode(e) === "NOT_FOREGROUND" &&
        this.dirty &&
        !handle &&
        !remove &&
        this.retryGeneration !== serial
      ) {
        this.retryGeneration = serial;
        this.awaitingFocus = true;
        this.status = "未保存";
        this.resumeSave();
      } else this.fail(e);
      return false;
    } finally {
      this.busy = false;
      this.publish();
    }
  }
  async back() {
    if (this.busy || this.composing || (this.dirty && !(await this.save())))
      return;
    this.entry = undefined;
    this.notice = "";
    this.publish();
  }
  async resolve(copy: boolean) {
    if (!this.entry || this.busy) return;
    try {
      const old = this.entry;
      await this.library.load();
      if (copy) {
        const copyEntry = blank();
        this.entry = {
          ...copyEntry,
          note: {
            ...old.note,
            id: copyEntry.note.id,
            title: old.note.title + " 副本",
          },
          photos: old.photos,
        };
        this.status = "未保存";
        this.dirty = true;
        await this.save();
      } else {
        this.dirty = false;
        if (this.library.catalog.rows.some((r) => r.id === old.note.id))
          await this.open(old.note.id);
        else await this.back();
      }
    } catch (e) {
      this.fail(e);
    }
  }
  async attach(camera: boolean) {
    if (!this.entry || this.busy || this.composing || this.status === "冲突")
      return;
    if (this.entry.photos.length >= 8) {
      this.notice = "每篇最多 8 个附件";
      this.publish();
      return;
    }
    clearTimeout(this.timer);
    this.busy = true;
    this.publish();
    try {
      // Request on this gesture, before any asynchronous save.
      const file = await (camera
        ? this.session.request("camera.capture", {})
        : this.session.request("files.pick", { types: ["image/jpeg"] }));
      this.busy = false;
      try {
        await this.save(file.handle);
      } finally {
        await this.session
          .request("files.release", { handle: file.handle })
          .catch(() => {});
      }
    } catch (e) {
      this.busy = false;
      this.fail(e);
      this.schedule();
    }
  }
  detach(index: number) {
    if (this.busy || !this.entry) return;
    this.entry = {
      ...this.entry,
      photos: this.entry.photos.filter((_, i) => i !== index),
    };
    this.dirty = true;
    this.generation++;
    void this.save();
  }
}
