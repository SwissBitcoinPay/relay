// The version of a release (docs/RELEASING.md): package.json and package-lock.json carry the same one
// (GET /v1/info shows it). Main carrying a version that has no tag yet is what makes the release
// (.github/workflows/release.yml).
//
//   node scripts/version.mjs check
//       Whether the two files carry one version; prints it (CI runs it).
//   node scripts/version.mjs bump <x.y.z>
//       Writes <x.y.z> into the two files. Refused unless it is above the current version.
//
// Only the version's own lines change: the files keep their formatting byte for byte.
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
/** x.y.z, no leading zeros (Semantic Versioning, without pre-release nor build). */
const VERSION = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;

/** -1, 0 or 1 as `a` is lower than, equal to or greater than `b`. */
export function compareVersions(a, b) {
  const [x, y] = [a, b].map((v) => v.split(".").map(Number));
  for (let i = 0; i < 3; i++) {
    if (x[i] !== y[i]) return x[i] < y[i] ? -1 : 1;
  }
  return 0;
}

const read = (root, file) => readFileSync(join(root, file), "utf8");

/** The version each file carries. */
export function versions(root = ROOT) {
  const lock = JSON.parse(read(root, "package-lock.json"));
  return {
    "package.json": JSON.parse(read(root, "package.json")).version,
    "package-lock.json": lock.version,
    'package-lock.json packages[""]': lock.packages?.[""]?.version,
  };
}

/** The one version the files carry; throws when they differ or it is not x.y.z. */
export function currentVersion(root = ROOT) {
  const found = versions(root);
  const distinct = [...new Set(Object.values(found))];
  if (distinct.length !== 1) {
    const list = Object.entries(found).map(([file, version]) => `${file}: ${version}`);
    throw new Error(`the files carry different versions (${list.join(", ")})`);
  }
  const [version] = distinct;
  if (typeof version !== "string" || !VERSION.test(version)) throw new Error(`the version is not x.y.z: ${version}`);
  return version;
}

const escape = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** Replaces the one line `pattern` matches in `text`, checking that it matches exactly once. */
function replaceOnce(text, pattern, replacement, what) {
  const count = [...text.matchAll(new RegExp(pattern.source, `${pattern.flags}g`))].length;
  if (count !== 1) throw new Error(`${what}: expected its version line once, found ${count}`);
  return text.replace(pattern, replacement);
}

/** Writes `next` as the version of package.json and package-lock.json, and nothing else of them. */
export function bump(next, { root = ROOT } = {}) {
  if (!VERSION.test(next)) throw new Error(`not a version (x.y.z): ${next}`);
  const current = currentVersion(root);
  if (compareVersions(next, current) <= 0) throw new Error(`${next} is not above the current version, ${current}`);

  const was = escape(current);
  // The top-level "version" (two spaces of indent), and in the lockfile the root package's too.
  const top = new RegExp(`^(  "version": ")${was}(",?)$`, "m");
  const updates = {};
  updates["package.json"] = replaceOnce(read(root, "package.json"), top, `$1${next}$2`, "package.json");
  let lock = replaceOnce(read(root, "package-lock.json"), top, `$1${next}$2`, "package-lock.json");
  lock = replaceOnce(
    lock,
    new RegExp(`(\\n    "": \\{\\n(?:      .*\\n)*?      "version": ")${was}(",?\\n)`),
    `$1${next}$2`,
    'package-lock.json packages[""]',
  );
  updates["package-lock.json"] = lock;

  // Nothing but the versions changed.
  for (const file of ["package.json", "package-lock.json"]) {
    const before = JSON.parse(read(root, file));
    const after = JSON.parse(updates[file]);
    after.version = before.version;
    if (file === "package-lock.json") after.packages[""].version = before.packages[""].version;
    if (!isDeepStrictEqual(before, after)) throw new Error(`${file}: more than its version changed`);
  }
  for (const [file, text] of Object.entries(updates)) writeFileSync(join(root, file), text);
  const result = currentVersion(root);
  if (result !== next) throw new Error(`the files carry ${result}, not ${next}`);
  return { from: current, to: next, files: Object.keys(updates) };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const [command, argument] = process.argv.slice(2);
  try {
    if (command === "check" && !argument) {
      console.log(currentVersion());
    } else if (command === "bump" && argument) {
      const { from, to, files } = bump(argument);
      console.log(`${from} → ${to}: ${files.join(", ")}`);
      console.log(`Next: commit "release: ${to}", open a pull request, merge it (docs/RELEASING.md).`);
    } else {
      console.error("Usage: node scripts/version.mjs check | bump <x.y.z>");
      process.exit(2);
    }
  } catch (error) {
    console.error(`error: ${error instanceof Error ? error.message : String(error)}`);
    process.exit(1);
  }
}
