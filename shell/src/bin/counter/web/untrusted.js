// Lab only. Run on ordinary about:blank before serving the trusted document.
(async () => {
  if ("veloxPort" in window || location.href !== "about:blank") return false;
  const child = document.createElement("iframe");
  document.body.append(child);
  if ("veloxPort" in child.contentWindow) return false;
  const external = new Promise((resolve) => {
    addEventListener(
      "message",
      (e) => {
        if (e.source === child.contentWindow && e.origin === "null")
          resolve(e.data);
      },
      { once: true }
    );
    child.src =
      "data:text/html," +
      encodeURIComponent(
        '<script>parent.postMessage(typeof window.veloxPort,"*")</script>'
      );
  });
  const worker = new Worker(
    URL.createObjectURL(
      new Blob(["postMessage(typeof self.veloxPort)"], {
        type: "text/javascript",
      })
    )
  );
  const result = await Promise.all([
    external,
    new Promise((resolve) => (worker.onmessage = (e) => resolve(e.data))),
  ]);
  child.remove();
  worker.terminate();
  return result.every((x) => x === "undefined");
})();
