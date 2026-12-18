// Evaluated only in the verified document's unique Chromium execution context.
(hello => {
  if (window !== top || window.veloxPort) throw Error("wrong document")
  let receiver, closed = false
  const queue = new Map()
  const close = () => {
    if (closed) return
    closed = true
    queue.clear()
    delete window.veloxPort
    receiver?.(null)
    receiver = undefined
  }
  const port = Object.freeze({
    hello: version => JSON.stringify(!closed && version === hello.protocol ? hello : {error:"UNSUPPORTED"}),
    listen(fn) {
      if (closed || receiver) throw Error("channel busy")
      receiver = fn
      return () => { if (receiver === fn) close() }
    },
    send(frame) {
      if (closed || typeof frame !== "string" || new TextEncoder().encode(frame).length > 65536)
        throw Error("invalid frame")
      const msg = JSON.parse(frame)
      if (msg.kind === "cancel") {
        if (!queue.delete(msg.requestId) && queue.size < 32) queue.set(msg.requestId, frame)
        return
      } else if (queue.size >= 32) throw Error("busy")
      queue.set(msg.requestId, frame)
    }
  })
  Object.defineProperty(window,"veloxPort",{value:port,configurable:true})
  addEventListener("pagehide", close,{once:true})
  dispatchEvent(new Event("veloxready"))
  return frames=>{
    if(closed)return null
    for (const frame of frames) {
      if (frame.kind === "event") hello.state = frame.payload
      receiver?.(JSON.stringify(frame))
    }
    const outgoing = Array.from(queue.values())
    queue.clear()
    return outgoing
  }
})
