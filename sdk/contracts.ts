type Attachment = { handle: string } | { attachmentId: string };
type RecordValue = {
  value: unknown;
  revision: string;
  attachments: { attachmentId: string; size: number; mime: string; sha256: string }[];
};
type FileRef = {
  handle: string;
  name: string;
  mime: string;
  size: number;
  expiresInMs: number;
};
type Mutation = { key: string; delete: true; expectedRevision: string } | {
  key: string;
  value: unknown;
  expectedRevision: string | null;
  attachments?: Attachment[];
};
export interface DataOperations {
  "storage.get": [{ key: string }, RecordValue | null];
  "storage.list": [
    { prefix: string; cursor?: string; limit: number },
    { items: { key: string; revision: string }[]; cursor: string | null }
  ];
  "storage.commit": [
    { transactionId: string; changes: Mutation[] },
    { transactionId: string; revisions: (string | null)[] }
  ];
  "storage.status": [
    { transactionId: string },
    {
      status: "pending" | "committed" | "aborted" | "unknown";
      result?: { transactionId: string; revisions: (string | null)[] };
    }
  ];
  "files.pick": [{ types: string[] }, FileRef];
  "camera.capture": [Record<string, never>, FileRef];
  "files.read": [Attachment & { offset: number; length: number }, { bytes: number[]; eof: boolean }];
  "files.release": [{ handle: string }, null];
}
export const examples = {
  "storage.get": { key: "note" },
  "storage.list": { prefix: "", limit: 10 },
  "storage.commit": {
    transactionId: "a".repeat(32),
    changes: [{ key: "note", value: "你好", expectedRevision: null }],
  },
  "storage.status": { transactionId: "a".repeat(32) },
  "files.pick": { types: ["image/jpeg"] },
  "camera.capture": {},
  "files.read": { handle: "opaque", offset: 0, length: 1024 },
  "files.release": { handle: "opaque" },
} satisfies { [K in keyof DataOperations]: DataOperations[K][0] };
