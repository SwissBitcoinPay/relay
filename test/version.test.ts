// A release's version (docs/RELEASING.md): package.json and package-lock.json carry one. `bump`
// changes nothing else, byte for byte.
import { after, describe, test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
// @ts-expect-error: a plain ES module of the repository's tooling, without types.
import * as versionModule from "../scripts/version.mjs";

const { bump, compareVersions, currentVersion } = versionModule as {
  bump: (next: string, options: { root: string }) => { from: string; to: string; files: string[] };
  compareVersions: (a: string, b: string) => number;
  currentVersion: (root?: string) => string;
};

const FILES = ["package.json", "package-lock.json"];
const roots: string[] = [];
function copy(): string {
  const root = mkdtempSync(join(tmpdir(), "version-"));
  roots.push(root);
  for (const file of FILES) cpSync(file, join(root, file));
  return root;
}
const text = (root: string, file: string) => readFileSync(join(root, file), "utf8");
after(() => {
  for (const root of roots) rmSync(root, { recursive: true, force: true });
});

describe("the release's version", () => {
  test("is the same in package.json and package-lock.json", () => {
    assert.match(currentVersion(), /^\d+\.\d+\.\d+$/);
  });

  test("compares as numbers, not as text", () => {
    assert.equal(compareVersions("0.10.0", "0.9.9"), 1);
    assert.equal(compareVersions("1.0.0", "1.0.0"), 0);
    assert.equal(compareVersions("1.2.3", "1.10.0"), -1);
  });

  test("bump writes the version, and only it", () => {
    const root = copy();
    const before = Object.fromEntries(FILES.map((file) => [file, text(root, file)]));
    const current = currentVersion(root);
    const [major, minor] = current.split(".").map(Number);
    const next = `${major}.${(minor ?? 0) + 1}.0`;

    assert.deepEqual(bump(next, { root }), { from: current, to: next, files: FILES });
    assert.equal(currentVersion(root), next);
    for (const file of FILES) {
      // The same file with the version's lines changed: its formatting is kept.
      const changed = text(root, file).split("\n");
      const original = before[file]!.split("\n");
      assert.equal(changed.length, original.length);
      const differing = changed.filter((line, i) => line !== original[i]);
      assert.equal(differing.length, file === "package-lock.json" ? 2 : 1);
      for (const line of differing) assert.match(line, new RegExp(`^ +"version": "${next}",$`));
    }
  });

  test("bump refuses what is not a version above the current one, changing nothing", () => {
    const current = currentVersion();
    const [major, minor, patch] = current.split(".").map(Number) as [number, number, number];
    const root = copy();
    const snapshot = () => FILES.map((file) => text(root, file));
    const before = snapshot();
    assert.throws(() => bump("1.2", { root }), /not a version/);
    assert.throws(() => bump("01.2.3", { root }), /not a version/);
    assert.throws(() => bump("1.2.3-rc.1", { root }), /not a version/);
    assert.throws(() => bump(current, { root }), /not above the current version/);
    if (major + minor + patch > 0) assert.throws(() => bump("0.0.0", { root }), /not above the current version/);
    assert.deepEqual(snapshot(), before);
  });

  test("bump refuses files that carry different versions", () => {
    const root = copy();
    writeFileSync(join(root, "package.json"), text(root, "package.json").replace(/^ {2}"version": "[^"]+",$/m, '  "version": "9.9.9",'));
    assert.throws(() => currentVersion(root), /different versions/);
    assert.throws(() => bump("10.0.0", { root }), /different versions/);
  });

  test("the command line prints the version", () => {
    const run = (...args: string[]) => execFileSync("node", ["scripts/version.mjs", ...args], { encoding: "utf8", stdio: "pipe" });
    assert.equal(run("check").trim(), currentVersion());
    assert.throws(() => run("notes"), /Usage/);
  });
});
