// Bundles the Ledger signer with esbuild into the directory given as the first argument. It runs only in
// podman (build.sh), with no network, from the vendored packages:
//   ledger-sign.html   the one-page signer, one self-contained file;
//   ledger-signer.js   the panel's on-demand module, which gate0 embeds and serves at /ledger-signer.js.
import { build } from "esbuild";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";

const outputDirectory = process.argv[2] ?? "dist";

async function bundle(entryPoint) {
  const result = await build({
    entryPoints: [entryPoint],
    bundle: true,
    format: "iife",
    platform: "browser",
    target: "es2022",
    minify: true,
    write: false,
    legalComments: "none",
    inject: ["src/buffer-global.js"],
    define: { "process.env.NODE_ENV": "\"production\"", global: "globalThis" },
    logLevel: "warning",
  });
  return result.outputFiles[0].text;
}

mkdirSync(outputDirectory, { recursive: true });

// An inline script ends at the first "</script", so any such text in the page's bundle is escaped.
const pageScript = (await bundle("src/sign.js")).replace(/<\/script/gi, "<\\/script");
const page = readFileSync("page.html", "utf8").replace("/*SCRIPT*/", () => pageScript);
writeFileSync(`${outputDirectory}/ledger-sign.html`, page);
console.log(`ledger-sign.html: ${page.length} bytes`);

const panelModule = await bundle("src/panel.js");
writeFileSync(`${outputDirectory}/ledger-signer.js`, panelModule);
console.log(`ledger-signer.js: ${panelModule.length} bytes`);
