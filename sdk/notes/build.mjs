import { build } from "vite";
import { fileURLToPath } from "node:url";
const root = fileURLToPath(new URL(".", import.meta.url));
for (const [id, entry, version] of [
  ["1", "main.tsx", 1],
  ["2", "main.tsx", 2],
  ["3", "main.tsx", 3],
  ["4", "vue.ts", 1],
  ["5", "react-test.tsx", 1],
  ["6", "vue-test.ts", 1],
  ["7", "main.tsx", 2],
  ["8", "main.tsx", 3],
  ["9", "main.tsx", 1],
]) {
  await build({
    root,
    base: "./",
    configFile: false,
    define: {
      __VERSION__: String(version),
      __AUDIT__: String(Number(id) >= 7),
    },
    plugins: [
      {
        name: "notes-entry",
        transformIndexHtml: {
          order: "pre",
          handler: (s) => s.replace("./main.tsx", "./" + entry),
        },
      },
    ],
    esbuild: { jsx: "automatic" },
    build: {
      modulePreload: false,
      outDir: root + "../../out/03m6/dist/" + id,
      emptyOutDir: true,
      assetsInlineLimit: 0,
    },
  });
}
