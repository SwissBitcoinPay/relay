// deploy/deploy.sh on the operator's machine: it deploys a published release only (its tag on
// GitHub's main, its package.json of that version), the very archive of that tag whatever is
// checked out, never older than the version running unless asked, then checks the relay shows it.
// ssh, curl and node are stand-ins that record what they are sent.
import { after, describe, test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { chmodSync, copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const HOST = "relay.example.org";
const TARGET = "debian@192.0.2.10";
const pkg = (version: string) => `{\n  "name": "card-relay",\n  "version": "${version}",\n  "private": true\n}\n`;
const info = (version: string) => `{"protocol":2,"version":"${version}","listen":{"heartbeatSeconds":25}}`;

const dirs: string[] = [];
after(() => {
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
});

/**
 * An operator's machine: a clone whose origin (GitHub) has the releases v1.0.0 and v1.1.0 on main,
 * v9.0.0 on another branch only, and v3.0.0 whose package.json says another version; the checkout
 * has moved on past v1.1.0, with a change not even committed.
 */
function machine() {
  const dir = mkdtempSync(join(tmpdir(), "deploy-"));
  dirs.push(dir);
  const env = {
    ...process.env,
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_AUTHOR_NAME: "test",
    GIT_AUTHOR_EMAIL: "test@example.org",
    GIT_COMMITTER_NAME: "test",
    GIT_COMMITTER_EMAIL: "test@example.org",
  };
  const git = (...args: string[]) => execFileSync("git", args, { cwd: repo, env, encoding: "utf8" });
  const repo = join(dir, "repo");
  mkdirSync(join(repo, "deploy"), { recursive: true });
  mkdirSync(join(repo, "scripts"), { recursive: true });
  copyFileSync("deploy/deploy.sh", join(repo, "deploy/deploy.sh"));
  writeFileSync(join(repo, "deploy/server-setup.sh"), "# the setup\n");
  const release = (version: string, packageVersion = version) => {
    writeFileSync(join(repo, "package.json"), pkg(packageVersion));
    writeFileSync(join(repo, "scripts/smoke.mjs"), `// v${version}'s checks\n`);
    git("add", ".");
    git("commit", "-q", "-m", `release: ${version}`);
    git("tag", `v${version}`);
    return git("rev-parse", "HEAD").trim();
  };
  execFileSync("git", ["init", "-q", "--bare", "-b", "main", join(dir, "origin.git")], { env });
  git("init", "-q", "-b", "main");
  git("remote", "add", "origin", join(dir, "origin.git"));
  const commits: Record<string, string> = {};
  commits["1.0.0"] = release("1.0.0");
  commits["1.1.0"] = release("1.1.0");
  commits["3.0.0"] = release("3.0.0", "1.1.1");
  git("switch", "-q", "-c", "side");
  commits["9.0.0"] = release("9.0.0");
  git("switch", "-q", "main");
  git("push", "-q", "origin", "main", "v1.0.0", "v1.1.0", "v3.0.0", "v9.0.0");
  // Only v1.1.0 is fetched by the script from origin: the clone forgets it.
  git("tag", "-d", "v1.1.0");
  // The checkout has moved on, and holds a change not committed.
  writeFileSync(join(repo, "scripts/smoke.mjs"), "// the checkout's\n");
  git("commit", "-q", "-am", "after the release");
  writeFileSync(join(repo, "deploy/server-setup.sh"), "# a change not committed\n");

  const bin = join(dir, "bin");
  mkdirSync(bin);
  const sent = join(dir, "sent");
  // ssh: the server. It records each call, answers the running release's package.json, keeps what
  // it receives to unpack, and runs the setup as FAKE_SETUP_STATUS says.
  writeFileSync(
    join(bin, "ssh"),
    `#!/bin/sh
printf '%s\\n' "$*" >>"${sent}.calls"
for last; do :; done
case "$last" in
  *"-O exit"*|exit) exit 0 ;;
  *"cat /opt/card-relay/current/package.json"*)
    [ -n "$FAKE_SSH_ERROR" ] && { echo "$FAKE_SSH_ERROR" >&2; exit 255; }
    printf '%s' "$FAKE_RUNNING" ;;
  *"tar -x"*) cat >"${sent}.tar" ;;
  *server-setup.sh*) printf '%s\\n' "$last" >"${sent}.setup"; exit "\${FAKE_SETUP_STATUS:-0}" ;;
esac
`,
  );
  writeFileSync(join(bin, "curl"), `#!/bin/sh\nprintf '%s\\n' "$@" >"${sent}.curl"\nprintf '%s' "$FAKE_INFO"\n`);
  writeFileSync(join(bin, "node"), `#!/bin/sh\n{ cat "$1"; printf '%s\\n' "$@"; } >"${sent}.smoke"\nexit "\${FAKE_SMOKE_STATUS:-0}"\n`);
  for (const name of ["ssh", "curl", "node"]) chmodSync(join(bin, name), 0o755);

  /** Runs deploy/deploy.sh with `args` after the target and the host. */
  const deploy = (args: string[], extra: Record<string, string> = {}) => {
    for (const suffix of [".calls", ".tar", ".setup", ".curl", ".smoke"]) rmSync(`${sent}${suffix}`, { force: true });
    const result = spawnSync("bash", ["deploy/deploy.sh", TARGET, HOST, ...args], {
      cwd: repo,
      encoding: "utf8",
      env: { ...env, FAKE_RUNNING: pkg("1.0.0"), FAKE_INFO: info(args[0] ?? ""), ...extra, PATH: `${bin}:${process.env.PATH}` },
    });
    const read = (suffix: string) => {
      try {
        return readFileSync(`${sent}${suffix}`);
      } catch {
        return null;
      }
    };
    return {
      ...result,
      calls: read(".calls")?.toString("utf8").trimEnd().split("\n") ?? [],
      received: read(".tar"),
      setup: read(".setup")?.toString("utf8").trim() ?? null,
      curl: read(".curl")?.toString("utf8").trimEnd().split("\n") ?? null,
      smoke: read(".smoke")?.toString("utf8").trimEnd().split("\n") ?? null,
    };
  };
  /** The archive of a commit, as the server must receive it. */
  const archive = (commit: string) => execFileSync("git", ["archive", "--format=tar", commit], { cwd: repo, env, maxBuffer: 64 * 1024 * 1024 });
  return { repo, commits, deploy, archive, git };
}

describe("deploy/deploy.sh: a published release only", () => {
  test("deploys the very archive of the release's tag, not what is checked out", () => {
    const m = machine();
    const run = m.deploy(["1.1.0"]);
    assert.equal(run.status, 0, run.stderr);
    assert.ok(run.received!.equals(m.archive(m.commits["1.1.0"]!)));
    assert.equal(execFileSync("git", ["get-tar-commit-id"], { input: run.received!.subarray(0, 1024), encoding: "utf8" }).trim(), m.commits["1.1.0"]);
    const rev = m.commits["1.1.0"]!.slice(0, 12);
    assert.match(run.setup!, new RegExp(`^sudo bash ~/\\.card-relay-upload/deploy/server-setup\\.sh --public-host relay\\.example\\.org --release-name [0-9]{14}-${rev}; `));
    assert.deepEqual(run.curl, ["-fsS", "--max-time", "10", `https://${HOST}/v1/info`]);
    assert.match(run.stdout, new RegExp(`Deployed v1\\.1\\.0 \\(${rev}\\) to https://relay\\.example\\.org\\n$`));
    // What changes since the version running, read from the tags.
    assert.match(run.stdout, /== On the server: v1\.0\.0\n {3}What changes \(git diff v1\.0\.0 v1\.1\.0 to read it all\):\n {3}[0-9a-f]+ release: 1\.1\.0\n/);
  });

  test("passes the setup's options on", () => {
    const run = machine().deploy(["1.1.0", "--skip-dns-check", "--age-recipient", "age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"]);
    assert.equal(run.status, 0, run.stderr);
    assert.match(run.setup!, / --skip-dns-check --age-recipient age1q{58};/);
  });

  test("deploys onto a server with no release yet", () => {
    const run = machine().deploy(["1.1.0"], { FAKE_RUNNING: "" });
    assert.equal(run.status, 0, run.stderr);
    assert.match(run.stdout, /== On the server: no release yet/);
    assert.ok(run.received);
  });

  for (const [why, version, message] of [
    ["is not x.y.z", "2.6", /the version is x\.y\.z/],
    ["is not a release on GitHub", "7.7.7", /could not fetch v7\.7\.7 from origin/],
    ["is a tag off main", "9.0.0", /v9\.0\.0 \([0-9a-f]{40}\) is not on GitHub's main/],
    ["is a tag whose package.json says another version", "3.0.0", /v3\.0\.0's package\.json is not version 3\.0\.0/],
  ] as const) {
    test(`refuses a version that ${why}, before reaching the server`, () => {
      const run = machine().deploy([version]);
      assert.equal(run.status, 1);
      assert.match(run.stderr, message);
      assert.deepEqual(run.calls, []);
    });
  }

  test("asks for the version", () => {
    const run = machine().deploy([]);
    assert.equal(run.status, 2);
    assert.match(run.stdout, /deploy\/deploy\.sh <admin@server> <public-host> <version>/);
    assert.deepEqual(run.calls, []);
  });

  test("refuses an older version than the one running, and sends nothing", () => {
    const run = machine().deploy(["1.1.0"], { FAKE_RUNNING: pkg("1.10.0") });
    assert.equal(run.status, 1);
    assert.match(run.stderr, /v1\.1\.0 is older than v1\.10\.0, which runs on the server: to go back on purpose, add\n--allow-downgrade/);
    assert.equal(run.received, null);
    assert.equal(run.setup, null);
  });

  test("goes back to an older version with --allow-downgrade", () => {
    const run = machine().deploy(["1.1.0", "--allow-downgrade"], { FAKE_RUNNING: pkg("1.10.0") });
    assert.equal(run.status, 0, run.stderr);
    assert.ok(run.received);
  });

  test("deploys the version running again", () => {
    const run = machine().deploy(["1.1.0"], { FAKE_RUNNING: pkg("1.1.0") });
    assert.equal(run.status, 0, run.stderr);
    assert.doesNotMatch(run.stdout, /What changes/);
  });

  test("explains why SSH may fail, and sends nothing", () => {
    const run = machine().deploy(["1.1.0"], { FAKE_SSH_ERROR: `ssh: connect to host 192.0.2.10 port 22: Connection timed out` });
    assert.equal(run.status, 1);
    assert.match(run.stderr, /SSH to debian@192\.0\.2\.10 failed \(its message above; /);
    assert.match(run.stderr, /- connection timed out or refused: the server's address is wrong, or a firewall does not let\n {2}this machine in on SSH \(TCP 22\);/);
    assert.match(run.stderr, /- permission denied \(publickey\): .*\n.*IdentityFile of this host in\n {2}~\/\.ssh\/config/);
    assert.equal(run.received, null);
  });

  test("fails when the setup fails", () => {
    const run = machine().deploy(["1.1.0"], { FAKE_SETUP_STATUS: "1" });
    assert.equal(run.status, 1);
    assert.equal(run.curl, null);
  });

  test("fails when the relay does not show the version deployed", () => {
    const run = machine().deploy(["1.1.0"], { FAKE_INFO: info("1.0.0") });
    assert.equal(run.status, 1);
    assert.match(run.stderr, /https:\/\/relay\.example\.org\/v1\/info does not show version 1\.1\.0/);
  });

  test("--smoke runs the release's own scripts/smoke.mjs, not the checkout's", () => {
    const m = machine();
    const run = m.deploy(["1.1.0", "--smoke"]);
    assert.equal(run.status, 0, run.stderr);
    assert.equal(run.smoke![0], "// v1.1.0's checks");
    assert.match(run.smoke![1]!, /\/smoke\.mjs$/);
    assert.equal(run.smoke![2], `https://${HOST}`);
    const failing = m.deploy(["1.1.0", "--smoke"], { FAKE_SMOKE_STATUS: "1" });
    assert.equal(failing.status, 1);
    assert.match(failing.stderr, /scripts\/smoke\.mjs found the relay failing/);
  });
});
