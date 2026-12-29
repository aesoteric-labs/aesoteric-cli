import { build } from "esbuild";
import fs from "node:fs";
import { builtinModules } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkgDir = path.resolve(__dirname, "..");
const outfile = path.join(pkgDir, "dist", "bin.js");

const nodeExternals = [
  ...new Set([
    ...builtinModules,
    ...builtinModules.map((m) => (m.startsWith("node:") ? m : `node:${m}`)),
    "node:sqlite",
    "sqlite",
  ]),
];

/**
 * `@earendil-works/pi-ai` declares a partial `sideEffects` array while also lazily
 * dynamically importing internal modules (`openai-completions.lazy`, `anthropic-messages.lazy`).
 * When esbuild splits those modules into `__esm(...)` wrappers, `sideEffects: false` can cause
 * static importers to omit `init_*()` before calling exported factories like `createModels()`.
 * Marking resolved `@earendil-works/*` modules `sideEffects: true` guarantees initialization order.
 */
const preserveEarendilInitPlugin = {
  name: "preserve-earendil-init",
  setup(b) {
    b.onResolve({ filter: /.*/ }, async (args) => {
      if (args.pluginData?.skipPreserveInit) return null;
      const resolved = await b.resolve(args.path, {
        kind: args.kind,
        resolveDir: args.resolveDir,
        importer: args.importer,
        pluginData: { skipPreserveInit: true },
      });
      if (resolved.errors.length > 0 || resolved.external) return null;
      if (resolved.path.includes(`${path.sep}@earendil-works${path.sep}`)) {
        return { path: resolved.path, sideEffects: true };
      }
      return null;
    });
  },
};

await build({
  absWorkingDir: pkgDir,
  entryPoints: [path.join(pkgDir, "src", "bin.ts")],
  outfile,
  bundle: true,
  platform: "node",
  target: "node24",
  format: "esm",
  external: nodeExternals,
  minifySyntax: true,
  legalComments: "none",
  plugins: [preserveEarendilInitPlugin],
  banner: {
    js: [
      'import { createRequire as __aesotericCreateRequire } from "node:module";',
      "const require = __aesotericCreateRequire(import.meta.url);",
    ].join("\n"),
  },
});

fs.chmodSync(outfile, 0o644);

console.log("[action] Bundled self-contained dist/bin.js");
