# Changelog

## 1.1.2 - 2026-12-31

### Security

- `ws` 8.23.4 in the lockfile, the WebSocket library. It fixes four denial-of-service advisories
  of the library: [GHSA-w7p6-25gg-jppr](https://github.com/advisories/GHSA-w7p6-25gg-jppr),
  [GHSA-rx28-c24h-x234](https://github.com/advisories/GHSA-rx28-c24h-x234),
  [GHSA-25qv-j4h4-x525](https://github.com/advisories/GHSA-25qv-j4h4-x525) and
  [GHSA-8862-65x6-997w](https://github.com/advisories/GHSA-8862-65x6-997w). Updating is
  recommended for every relay.

## 1.1.1 - 2026-12-29

### Security

- `semver` 7.8.6 in the lockfile, a dependency of Fastify, which reads its plugins' version
  ranges with it when the relay starts. Parsing a crafted range could take a very long time
  ([GHSA-rfgr-cjwv-66j6](https://github.com/advisories/GHSA-rfgr-cjwv-66j6)); the relay parses
  no range that a client sends.

## 1.1.0 - 2026-12-19

### Pay links

- A tap's answer can carry a `payLink` (LUD-19): a link with which the terminal sends money back
  to the card, a refund for instance, for an hour. The phone asks for it per channel
  (`PUT /v1/channel` `"pay": true`); `GET /v1/info` announces it (`"payLink": true`). A channel
  that does not ask gets the same answers as before.
- The link is stored nowhere: its token holds the channel, its expiry and the tap's push token,
  sealed with a key of the relay's own. Two links of one card have nothing in common.
- `GET /p/<token>` serves the same `payRequest` (LUD-06) for every link; its callback wakes the
  phone (`{"kind":"pay",…}` packet), which makes an invoice from the card's wallet and sends it back
  through its session within 30 s.
- Limits: `RATE_PAY_PER_MINUTE` per client address (default 100), 6 callbacks per channel an hour;
  the waits are counted with those of `/cb`.

### Database

- Schema 4, migrated in place from schema 3 at the first start, in one transaction: a `pay` flag
  per channel and the pay link key. Relay 1.0 refuses schema 4: going back needs the backup made
  before the update (docs/RELEASING.md, "Going back").

## 1.0.1 - 2026-12-05

### Security

- `ws` 8.23.1, the WebSocket library behind `/wait/<session>` and `/v1/listen`. A client that sent
  pings without reading the answers could make the relay's memory grow without bound
  ([GHSA-37g9-w4hg-h9qr](https://github.com/advisories/GHSA-37g9-w4hg-h9qr)); such a connection is
  now closed once 60 answers wait to be sent.

## 1.0.0 - 2026-11-26

First public release.

### Payments

- Relay between BoltCard-style NTAG 424 DNA cards (LNURL-withdraw, LUD-03) and the cardholder's
  phone wallet. The relay holds no key and no funds: the phone decides and pays.
- Taps are recognised by fingerprints the phone uploads in advance; a tap erases its fingerprint
  and every earlier one of the channel (no replay).
- The terminal is answered at once; its invoice reaches the phone over a WebSocket
  (`/wait/<session>`), and the phone's answer goes back to the terminal within 65 s.
- Optional payee proof (LUD-06 metadata and LUD-21 verify URL), forwarded as is so that the phone
  can check whom it pays.
- A phone may hand a session over to another socket (`{"hold":true}`), for instance from an iOS
  notification service extension to the app.
- The relay writes no text: errors use the LNURL shape with an empty reason; only the
  cardholder's app writes what a terminal shows.

### Waking the phone

- The wake-up packet is sealed (ECIES, P-256) for the phone's key and sent through Expo Push,
  without an Expo access token.
- Push tokens are stored only sealed per fingerprint, under a key that only the matching tap
  reveals.
- Open-app mode: a phone that misses the notification fetches the packet for 60 s
  (`GET /v1/channel/pending`).
- Listening phones (`/v1/listen`): a phone without Google's push keeps its own WebSocket and
  receives each tap at once, with a configurable heartbeat.

### Privacy and abuse limits

- No access log, no client address stored, only anonymous hourly counters in the application log.
- Rate limits per client address and per channel, bounds on sessions, waiting terminals and
  listening phones, most of them configurable; an optional proof of work on channel creation.
- Inactive channels are erased after 3 years.

### Hosting

- Docker Compose with Caddy (automatic TLS); no secret, key or account needed.
- `/.well-known/security.txt` and the security contact's OpenPGP key served by Caddy.
- `deploy/` installs and updates a relay on Debian 12/13 or Ubuntu 24.04/26.04 over SSH:
  automatic security updates, SSH by key only, a health watchdog, and optional nightly backups
  encrypted with age (copied off the server with rclone if wanted), with a restore script.
- `scripts/smoke.mjs` checks a running relay end to end.
