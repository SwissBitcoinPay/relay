# Releasing and deploying

Two steps, each with one human decision:

1. **Release**: the new version in a pull request; merging it makes the release (the tag
   `v<version>` and its GitHub release). Nothing is deployed.
2. **Deploy**: from your machine, `deploy/deploy.sh <admin>@<server> <the relay's name>
   <version>` puts that release on the relay's server, and nothing else: its tag on GitHub's
   `main`, whatever is checked out on your machine. GitHub never reaches the server.

## Versions

`x.y.z`, [Semantic Versioning](https://semver.org): `z` for fixes, `y` for what is added without
changing what the app and the cards rely on, `x` for a change they must follow (the protocol of
`GET /v1/info`, a route). It is written in `package.json` and `package-lock.json`, and
`GET /v1/info` shows it; `npm run version:check`, run by CI, checks the two agree.

[`CHANGELOG.md`](../CHANGELOG.md) summarises each version's notable changes: add its section in the
release pull request. The GitHub release's notes are generated from the pull requests merged since
the previous release: give each pull request a title that says what it changes for those who run or
use the relay.

## Making a release

From an up-to-date `main`:

```bash
git switch main && git pull
git switch -c release/1.1.0
npm run version:bump -- 1.1.0
git commit -am "release: 1.1.0"
git push -u origin release/1.1.0
```

Then open the pull request and merge it once CI is green. `version:bump` ([`scripts/version.mjs`](../scripts/version.mjs)) writes the version into
the two files, and nothing else of them; it refuses a version that is not above the current one.

On the merge, [`release.yml`](../.github/workflows/release.yml) releases `main` when its version has
no tag yet; any other push to `main` releases nothing. It runs every check, then tags that commit
`v<version>` and publishes the GitHub release with generated notes. Only its last job may write to
the repository, and it runs no code of the repository nor of npm's packages. If it fails, fix it on
`main` with a pull request (the version, still untagged, is then released), or run it again:
Actions › Release › Run workflow.

Recommended, if your plan offers it, in the repository's Settings › General › Releases: **Enable
release immutability**. Once published, a release's tag can no longer be changed.

## Deploying

Releases are deployed from your machine, with the server's admin account, never from GitHub:
GitHub has no key, no secret and no workflow that reaches the server. The server's first setup is
in the [README](../README.md#on-a-fresh-vps-in-one-command): its firewall lets in TCP 80 and 443
(and UDP 443) from everywhere, and SSH from where you deploy.

### Each time

1. **Release** the version (above) and wait for its GitHub release.
2. **Deploy it, from your machine**, from this repository (any branch, any state: the script
   fetches the tag):

   ```bash
   deploy/deploy.sh <admin>@<server> <the relay's name> 1.1.0
   ```

   It fetches `v1.1.0` from GitHub, checks it is on `main` and that its `package.json` is that
   version, then asks the server which version runs: an older one than that is refused (see
   "Going back"), and the commits since are shown. Every step shares one SSH connection. The
   script then sends the tag's archive, and the server
   ([`deploy/server-setup.sh`](../deploy/server-setup.sh), as root):
   1. brings the system up to date (packages, SSH, Docker, the watchdog), as at the installation;
   2. when backups are on (`--age-recipient`), makes one, as the nightly backup does. If it fails,
      the release is not changed;
   3. installs and starts the release; taps fail for a few seconds meanwhile, and the terminal's
      cardholder taps again. A release that does not start is replaced by the previous one.
3. The script then checks from your machine that `GET /v1/info` shows the version just deployed.
   `--smoke` also runs that release's `scripts/smoke.mjs` (it creates and deletes test channels).

Deploying the version that runs again is allowed (to repair a server, or to apply a change of the
setup's options).

**Going back** to an older version is refused unless you ask for it, as a release may move the
database's schema forward and an older relay refuses a newer schema (`src/db.ts`):

1. If the schema changed: restore the backup made before the release (README, "Restore").
2. Then deploy the older version on purpose:
   `deploy/deploy.sh <admin>@<server> <the relay's name> 1.0.0 --allow-downgrade`.

### When it is refused

| The script says                                         | Why, and what to do                                                                                              |
| ------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| `could not fetch v… from origin`                        | The version is not a published release (its tag is not on GitHub), or a local tag of that name differs: `git tag -d v…` and run again. |
| `v… is not on GitHub's main`                            | The tag is not on `main`: only releases of `main` are deployed.                                                  |
| `v…'s package.json is not version …`                    | The tag does not carry that version: not a release made by the Release workflow.                                  |
| `SSH to … failed` (`Connection timed out` or `refused`) | The server's address is wrong, or its firewall does not let your machine in on SSH (TCP 22).                     |
| `Permission denied (publickey)`                         | SSH offered no key the admin account takes: name your key file as an `IdentityFile` of the server in `~/.ssh/config`. |
| `v… is older than v…, which runs on the server`         | A downgrade: see "Going back" above.                                                                             |
| `the backup failed, the release was not changed`        | `journalctl -u card-relay-backup.service` on the server says why (the age key, the copy off the server).         |
| `another deployment is running on this server`          | Wait for it, then run again.                                                                                     |
| `the relay is not healthy after 3 minutes`              | The relay is down: see "Going back" above; `sudo card-relay logs relay` on the server says why.                  |
| `… /v1/info does not show version …`                    | The server deployed, yet the relay answers with another version: `sudo card-relay logs relay` on the server.     |

## Where the workflows run

Every job runs on GitHub's hosted runners (`ubuntu-24.04`). No workflow deploys, nor holds anything
that reaches a server.

CI's checks run on the latest Node 24 and 26 (where people run the relay without Docker) and on
`.nvmrc`'s exact version, the one the relay's image (`Dockerfile`) and the Release workflow run, so
that a release meets no failure its pull request did not. `.nvmrc` and the `Dockerfile`'s `node:`
image name the same version: change them together.

Each job installs Node itself (actions/setup-node), and the checks install ShellCheck 0.11.0
themselves, pinned by its hash (`scripts/shellcheck.sh`). Each job's first step points `TMPDIR` to
the job's own temporary directory (`RUNNER_TEMP`) and checks the tools that job uses (git, gh,
python3 with venv): a missing one fails the job at once, by name.

## How it is protected

- **The way in.** The admin account takes SSH keys only, and no root login. GitHub has no key, no
  secret and no workflow that reaches the server.
- **What is deployed** is a published release only: its tag on GitHub's `main`, which the Release
  workflow makes once every check passed, and its `package.json` of that version, sent from your
  machine as `git archive` of that tag. A change on your machine, committed or not, is never
  deployed.
- **No going back by mistake**: an older version than the one running is refused unless
  `--allow-downgrade`.

`test/deploy.test.ts` runs `deploy/deploy.sh` with stand-ins for ssh, curl and node: the archive of
the tag is what is sent, whatever is checked out; a version that is not a release of `main`, or
older than the one running, is refused before anything is sent.
