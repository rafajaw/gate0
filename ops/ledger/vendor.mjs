// Vendors the signer's npm packages into vendor/: every tarball the lock file names
// for the browser bundle and its build, fetched from the npm registry and kept only if its SHA-512 equals the lock's
// integrity. It also prints who published each one and from which repository, read from the registry, so a reviewer
// can match every package to its official source. It runs only in podman (vendor.sh); `npm audit signatures` then
// checks the registry's signatures and the provenance attestations.
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";

const REGISTRY = "https://registry.npmjs.org/";
const BUILD_PLATFORM_PACKAGE = "@esbuild/linux-x64";

const lock = JSON.parse(readFileSync("package-lock.json", "utf8"));
const wanted = new Map();
for (const [path, entry] of Object.entries(lock.packages)) {
  if (path === "") continue;
  const name = path.slice(path.lastIndexOf("node_modules/") + "node_modules/".length);
  const isOtherPlatformBinary = name.startsWith("@esbuild/") && name !== BUILD_PLATFORM_PACKAGE;
  if (isOtherPlatformBinary) continue;
  wanted.set(entry.resolved, { name, version: entry.version, integrity: entry.integrity, resolved: entry.resolved, dev: entry.dev === true });
}

rmSync("vendor", { recursive: true, force: true });
mkdirSync("vendor");
const rows = [];
for (const item of wanted.values()) {
  if (item.resolved.startsWith(REGISTRY) === false) throw new Error(`${item.name} resolves outside the npm registry: ${item.resolved}`);
  const [algorithm, expected] = item.integrity.split("-");
  if (algorithm !== "sha512") throw new Error(`${item.name}@${item.version} has a ${algorithm} integrity, not sha512`);

  const tarball = Buffer.from(await (await fetch(item.resolved)).arrayBuffer());
  const actual = createHash("sha512").update(tarball).digest("base64");
  if (actual !== expected) throw new Error(`${item.name}@${item.version}: the tarball hashes to ${actual}, the lock says ${expected}`);
  const fileName = `${item.name.replace("/", "+")}-${item.version}.tgz`;
  writeFileSync(`vendor/${fileName}`, tarball);

  const metadata = await (await fetch(`${REGISTRY}${item.name.replace("/", "%2f")}/${item.version}`)).json();
  if (metadata.dist.integrity !== item.integrity) throw new Error(`${item.name}@${item.version}: the registry's integrity differs from the lock's`);
  const repository = (metadata.repository?.url ?? metadata.repository ?? "none").toString().replace(/^git\+/, "").replace(/\.git$/, "");
  const publisher = metadata._npmUser?.name ?? "unknown";
  const hasProvenance = metadata.dist.attestations?.provenance !== undefined;
  const hasSignature = (metadata.dist.signatures ?? []).length > 0;
  rows.push(`${item.name}@${item.version}\t${(tarball.length / 1024).toFixed(0)} KB\t${item.dev ? "build" : "bundle"}\tpublisher=${publisher}\trepo=${repository}\tsigned=${hasSignature}\tprovenance=${hasProvenance}`);
}
rows.sort();
console.log(rows.join("\n"));
console.log(`${readdirSync("vendor").length} tarballs in vendor/, each matching the lock's sha512 and the registry's integrity`);
