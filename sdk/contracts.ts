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

export type Source = "Linux" | "Controlled" | "Phone";
export type DeviceGrant = { handle: string; source: { battery: Source; sensor: Source } };
export type BatterySnapshot = {
  generation: number; percent: number; powered: -1 | 0 | 1;
  state: "Charging" | "Discharging" | "Full" | "Idle" | "Unknown";
  at: string; age: string; expired: boolean;
};
export type Acceleration = {
  generation: number; sequence: number; at: string; accuracy: number;
  x: number; y: number; z: number;
};
export type Rate = 10 | 25 | 50;
export type Stream = { stream: string; hz: Rate; generation: number };
type Access = { handle: string };
type Subscription = Access & { stream: string };
export interface DeviceOperations {
  "device.request": [Record<string, never>, DeviceGrant];
  "battery.snapshot": [Access, BatterySnapshot];
  "sensors.subscribe": [Access & { hz: Rate }, Stream];
  "sensors.drain": [Subscription, { frames: Acceleration[]; lost: number }];
  "sensors.cancel": [Subscription, null];
  "device.release": [Access, null];
}

export type MediaAccess = { handle: string; expiresInMs: number };
export type AudioState = { playing: boolean; paused: boolean; volume: number; frames: number };
export type LinkState = {
  source: "Guest"; generation: string; metered: null;
  state: "Absent"|"Unknown"|"Down"|"Configuring"|"Local"|"Unverified"|"Verified"|"Restricted";
};
export interface MediaOperations {
  "audio.play": [{resource:string},MediaAccess];
  "audio.pause": [Access,AudioState];
  "audio.resume": [Access,AudioState];
  "audio.status": [Access,AudioState];
  "audio.stop": [Access,null];
  "network.observe": [Record<string,never>,MediaAccess];
  "network.snapshot": [Access,LinkState];
  "network.unwatch": [Access,null];
  "network.get": [{origin:string;path:string},MediaAccess];
  "network.poll": [Access,{ready:false}|{ready:true;status:200;size:number}];
  "network.read": [Access & {offset:number;length:number},{bytes:number[]}];
  "network.cancel": [Access,null];
}
