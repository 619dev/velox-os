// Independent TypeScript decoder and terminal state model for the Rust fixtures.
import { schema, Status, Operation } from "./types.ts";

function validate(bytes: Uint8Array): Status {
    if (bytes.length > schema.max) return Status.TooLarge;
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.length);
    const word = (n: number) => view.getUint32(n*4,true);
    if (bytes.length < 32 || word(7) !== bytes.length) return Status.Malformed;
    if (bytes[0] !== schema.major || bytes[3] & 128) return Status.Version;
    if (bytes[2] > Operation.Revoke || !word(1) || word(5)>30000) return Status.Invalid;
    if (!word(5)) return Status.Timeout;
    if (word(2)!==1) return Status.Denied;
    if (word(3)!==1 || word(4)!==1) return Status.Stale;
    if (word(1)<=1) return Status.Duplicate;
    if (bytes[2]===Operation.Hello) return Status.Handshake;
    if (bytes[2]===Operation.Cancel || bytes[2]===Operation.Complete) return Status.Gone;
    return Status.Ok;
}

export function vector(args: number[]): string {
    const [size, major, minor, op, flags, id, app, epoch, channel, ms, target, len, action] = args;
    const bytes = new Uint8Array(Math.max(32,size)).fill(90);
    bytes.set([major,minor,op,flags]);
    const v = new DataView(bytes.buffer);
    [id,app,epoch,channel,ms,target,len].forEach((x,i)=>v.setUint32(4*i+4,x,true));
    const result = validate(bytes.subarray(0,size));
    if (result!==Status.Ok || op!==Operation.Hold) return String(result);
    const pending = new Set([channel+":"+id]);
    const codes:(Status|string)[]=[];
    function finish(c: number, state: Status, ack=true) {
        if (!pending.delete(c+":"+id)) codes.push(Status.Gone);
        else {
            codes.push(state);
            if (ack) codes.push(Status.Ok);
        }
    }
    switch(action) {
        case 1: finish(channel,Status.Cancelled); finish(channel,Status.Ok); break;
        case 2: finish(channel,Status.Ok); finish(channel,Status.Cancelled); break;
        case 3: finish(channel,Status.Timeout,false); finish(channel,Status.Ok); break;
        case 4: pending.clear(); codes.push("disconnect",Status.Stale); break;
        case 5: pending.clear(); codes.push(Status.Ok,Status.Denied); break;
        case 6: finish(channel+1,Status.Cancelled); finish(channel,Status.Cancelled); break;
        default: throw Error("unknown trace");
    }
    if (pending.size) throw Error("leaked call");
    return codes.join(",");
}
