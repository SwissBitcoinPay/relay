# card-relay

A small relay that lets a contactless card pay from **its holder's own phone wallet**. The cards
are NTAG 424 DNA tags programmed BoltCard-style: a tap gives the point-of-sale terminal an
LNURL-withdraw link ([LUD-03](https://github.com/lnurl/luds/blob/luds/03.md)). The relay holds
no key and no funds; the wallet, and the decision to pay, stay on the phone.

Swiss Bitcoin Pay hosts a relay that its app uses by default, open to anyone without sign-up.
This code is the same relay: anyone can run one, and the app can connect to it without asking
Swiss Bitcoin Pay for anything.

## How a payment works

1. **Setup (once per card).** The phone picks a random 32-byte channel secret and a P-256 key
   pair, creates its channel on the relay (`PUT /v1/channel`: public key), and uploads
   fingerprints of the card's next taps, which only the phone can compute from the card's keys,
   each with its Expo push token sealed by a key that only that tap will reveal
   (`POST /v1/channel/hashes`).
2. **Tap.** The terminal reads the card and calls `GET /w?p=…&c=…` on the relay. The relay finds
   the fingerprint of `c`, erases it with every earlier one (no replay), and answers the terminal
   at once with a `withdrawRequest` whose callback is a fresh one-time session.
3. **Wake-up.** Meanwhile the relay seals `{p, c, session, wsToken, relay}` for the phone's public
   key and sends it as an Expo push notification, and on the phone's own connection when it
   listens ([`/v1/listen`](#listening-phone-v1listen): an Android phone without Google's push). A
   phone that misses it can fetch it by opening the app (`GET /v1/channel/pending`, kept 60 s).
4. **Decision.** The phone decrypts the packet (it can check `p` and `c` with the card's keys,
   which only it holds) and opens a WebSocket to `/wait/<session>?t=<wsToken>`.
5. **Invoice.** The terminal sends its Lightning invoice to `/cb/<session>`, optionally with a
   *payee proof* ([below](#what-the-relay-can-and-cannot-do)). The relay forwards both to the
   phone, which pays or declines, and carries the answer back to the terminal
   (`{"status":"OK"}` or a LUD-03 error), within 65 s: a minute for the cardholder to confirm, and
   time for the answer to come back.

**Receiving: the pay link.** When the phone asked for it (`PUT /v1/channel` `pay`), each tap's
answer also carries a `payLink` ([LUD-19](https://github.com/lnurl/luds/blob/luds/19.md)), with
which the terminal can send money back to the card, a refund for instance, up to an hour later.
The relay keeps nothing of it: the link's token, sealed with a key of the relay's own, holds the
channel, its expiry and the tap's push token. A wallet that pays it reads the same `payRequest` for
every link (LUD-06); its amount wakes the phone, which makes an invoice paid to the card's own
wallet, committed to the SHA-256 of that fixed metadata, and sends it back through the relay within
30 s.

## What the relay can and cannot do

By construction, the relay cannot pay on its own, forge a valid tap, read the card data in a tap
(`p` is encrypted with a card key it never has) or learn a card's UID. It never receives a card key
(K0 to K4), a seed or any identity data. The only private key it touches is an **ephemeral** ECDH
key, created and discarded while sealing one wake-up packet for the phone's public key.

What it stores, and nothing else ([`src/db.ts`](src/db.ts)): per channel, the SHA-256 of the
channel secret, the phone's public key, a counter, the day of last activity, a push on/off
flag, whether taps get a [pay link](#pay-link-lud-06) and, for a phone that listens, the SHA-256
of its listening token (random, the phone's own for this relay: it names no device anywhere else; a
phone's channels share it, as they share its public key); the fingerprints of the card's upcoming
taps, each with the phone's push token **sealed** under a key derived from that tap's `c`; and its
own key for pay links (below). The relay can open a token only when the card is really tapped: at
rest, its database links no channel to a device. That holds against reading the file, not against
a costly brute force: `c` has 64 bits and each stored fingerprint checks a guess with
one SHA-256, so finding one `c` of a channel with 2048 fingerprints pending, hence its token, takes
about 2^53 hashes. Payment sessions live in memory only.

What it sees in passing, without storing it: `p` and `c` as the terminal sends them; the push
token, opened for that tap's notification then forgotten; the terminal's
invoice, in clear as LUD-03 carries it (amount, payee, description), and its payee proof if the
terminal adds one (the merchant's declared name and Lightning address); the phone's answer; the
network addresses of the terminal and the phone, and, for as long as a phone listens, its address
the whole time, with which channels it listens for (in memory only). It can tell that two taps belong to the same
channel. It builds the wake-up packet, so it knows its content; Expo, Apple and Google cannot read
it.

**What a cardholder trusts their relay with.** The relay carries the terminal's invoice to the
phone. A dishonest or compromised relay could hand the phone an invoice of its own for a genuine
tap of the card: instead of the merchant's, or later, for a tap it kept from the terminal (until a
newer tap of the card reaches the phone); it could also refuse service or drop messages. It cannot
make the phone pay without a tap of the physical card.

The app is where this is contained, and the relay has no say in it:

- **Payee proof.** A terminal whose invoice comes from a Lightning address (LUD-16) can add the
  address's LUD-06 `metadata` and the invoice's LUD-21 `verify` URL. The phone checks that the
  invoice's description hash is the SHA-256 of `metadata` and that `verify` is an https URL on
  the domain of the metadata's `text/identifier`; then, asking that service directly and not
  through the relay, that `verify` returns this very invoice. An invoice that passes was issued by
  that service for that address: the phone knows whom it pays (the merchant's declared name,
  `text/plain`) and can pay without asking only the payees its owner approved. It then trusts the
  merchant's Lightning address service, which the merchant already trusts with its payments,
  instead of the relay. A relay can withhold the proof, not forge it: an invoice without one is a
  payee the phone cannot identify.
- **Limits.** Show the amount (and payee) before paying, or cap what is paid without
  confirmation; reject a replayed tap (a card counter that does not increase; this alone does not
  catch a tap kept back and used later).

The terminal knows the session of its own sale and can sabotage that one sale, nothing more; it
never learns `wsToken`.

**Pay links.** The relay holds one long-lived secret: the 32-byte key that seals pay links, drawn
at the first start and kept in its database (`secrets`). A link's token holds, sealed with it
(AES-256-GCM, random IV), the channel id, the link's expiry and the push token opened at that tap;
it is stored nowhere, and two links of one card, padded to one length, have nothing in common for
whoever holds them. The relay sees in passing a link's amount and the invoice the phone makes for
it. It cannot make the card pay, nor touch its balance. It can make the phone create invoices, to
its holder's benefit, or drop them. **A dishonest or compromised relay can divert what is sent
through a pay link**: it writes the link into the tap's answer, so it can give the terminal a link
of its own, or hand the payer an invoice of its own (the description hash is public, LUD-06
checks nothing else). Neither the terminal nor the phone can tell: the terminal only knows what the
relay shows it. What is at stake is a payment sent to the card within the link's hour, never the
card's funds; a cardholder who hosts their own relay only trusts themselves. Whoever steals the
database **and** captures a link (from a terminal, a receipt) learns that link's channel and push
token: what the relay itself saw at that tap. Without a captured link, the database reveals nothing
more than without pay links.

## Host your own relay

You need a machine reachable from the internet on ports 80 and 443, with Docker and the Compose
plugin, and a domain name pointing to it (DNS `A`/`AAAA` record). **No secret, key or account is
needed**: Caddy obtains the TLS certificate by itself, and notifications go through Expo's public
push service.

```bash
git clone https://github.com/sattleme/relay card-relay && cd card-relay
cp .env.example .env          # set PUBLIC_HOST=relay.example.com (your domain)
docker compose up -d          # builds the relay; Caddy obtains the certificate for PUBLIC_HOST
curl https://relay.example.com/v1/info          # {"protocol":2,"version":"…"}
node scripts/smoke.mjs https://relay.example.com   # optional: ~30 end-to-end checks (Node 24)
```

- **Pick a host name you will keep.** Cards are programmed with this relay's address
  (`<PUBLIC_HOST>/w`), and a card only pays through the relay it names: changing the name means
  reprogramming the cards. The cardholder's app must use the same relay.
- **Updates**: `git pull && docker compose up -d --build`, plus `docker compose restart caddy` when
  the `Caddyfile` changed (Caddy does not reload it by itself). A terminal still waiting for its
  answer gets `{"status":"ERROR","reason":""}`; the cardholder taps again.
- **Backups**: the only state is `/data/relay.sqlite` in the `relay_data` volume. Losing it means
  every phone has to set its channel up again. A consistent snapshot, e.g. from a script run by
  cron (in a crontab line itself, `%` must be written `\%`):

  ```bash
  cd /path/to/card-relay                                  # docker compose needs the project directory
  docker compose exec -T relay rm -f /data/backup.sqlite  # VACUUM INTO refuses an existing file
  docker compose exec -T relay node -e "new (require('node:sqlite').DatabaseSync)('/data/relay.sqlite').exec(\"VACUUM INTO '/data/backup.sqlite'\")" &&
    docker compose cp relay:/data/backup.sqlite ./relay-$(date +%F).sqlite
  ```

  A backup holds fingerprints and sealed push tokens: store it as you would the server itself. Restoring
  an older one brings back the channels deleted since and the fingerprints of the taps made since,
  which the relay would then accept again: the app's counter check is what refuses them.
- **Settings** (`.env`, all optional besides `PUBLIC_HOST`): `RATE_CHANNEL_PER_MINUTE`,
  `RATE_CREATE_PER_HOUR`, `RATE_TAP_PER_MINUTE`, `RATE_PAY_PER_MINUTE`, `RATE_LISTEN_PER_MINUTE`, `LISTEN_MAX`,
  `LISTEN_MAX_PER_ADDRESS`, `WAITING_MAX_PER_ADDRESS`, `CHANNEL_POW_BITS`, see [Abuse limits](#abuse-limits); `LISTEN_HEARTBEAT_SECONDS`, see
  [Listening phone](#listening-phone-v1listen).
- **Logs**: `docker compose logs relay` shows start, stop, rare errors and one line of anonymous
  counters per hour. There is no access log to rotate.
- **Without Docker**: Node 24.12 or later, `npm ci --omit=dev`, then
  `PUBLIC_HOST=relay.example.com npm start` (port `PORT`, default 8080; database `DB_PATH`, default
  `data/relay.sqlite`) behind any TLS reverse proxy that supports WebSockets. Set `TRUST_PROXY` to
  the proxy's address so that limits apply to clients, not to the proxy. Turn the proxy's access
  log off (nginx and Apache keep one by default): each line would hold the client address and the
  query string (`p`, `c`, `k1`, invoice, `wsToken`). The relay listens on every interface: keep
  `PORT` closed to the outside.

### On a fresh VPS, in one command

`deploy/` installs and updates a relay on a Debian 12/13 or Ubuntu 24.04/26.04 server (tested on
all four) with a published release, from your machine. The server needs nothing but SSH: no access
to GitHub, no secret.

1. **Server**: a small VPS (1 vCPU and 2 GB are plenty, up to about 5 000 listening phones; 4 GB
   for about 20 000, see [Listening phone](#listening-phone-v1listen)), with your SSH key for an
   admin account that has sudo (often `debian` or `ubuntu`). Its firewall lets in TCP 80 and 443
   and UDP 443 (HTTP/3) from everywhere, and SSH (TCP 22) from where you deploy. The setup turns
   SSH passwords off: keep another way in (your provider's console) in case SSH ever fails.
2. **DNS**: an `A` record for the relay's name pointing to the server (an `AAAA` record only if
   the server has that IPv6 address), and preferably a `CAA` record allowing `letsencrypt.org`
   only. The script checks the `A`/`AAAA` records before Caddy asks for a certificate.
3. **Deploy** a release (its tag `v<version>` on GitHub's `main`), from this repository on your
   machine:

   ```bash
   deploy/deploy.sh <admin>@<server> relay.example.com <version>
   ```

   Run the same command with a newer version to update ([docs/RELEASING.md](docs/RELEASING.md)):
   it deploys that release only, never an older one than the one running (unless
   `--allow-downgrade`), whatever is checked out on your machine.
4. **Backups (optional)**: without them, losing the server means every phone sets its channel up
   again on the new one. To turn them on, `age-keygen -o relay-backup.key` on your machine, keep
   that file off the server (it is the only way to read the backups), and add
   `--age-recipient age1…` (its public key) to the deploy command once.

What `deploy/server-setup.sh` sets up on the server, and checks before it touches anything:

- **SSH by key only, no root login**; refused if the admin account has no key (no lock-out).
- **Security updates** every day (`unattended-upgrades`), with a reboot at 04:30 UTC when one
  needs it; the relay comes back with Docker.
- **Docker** from Docker's apt repository, its signing key checked against its fingerprint;
  bounded container logs.
- **The relay and Caddy** (`docker-compose.yml`) from `/opt/card-relay/releases/<time>-<commit>`.
  If a new release does not start, the previous one is put back. The three latest releases are
  kept. A server already serving another `PUBLIC_HOST` is refused: the name is in the cards.
- **Nightly backup**, with `--age-recipient` only (`deploy/backup.sh`, ~03:15 UTC, and before each
  new release): a consistent copy of the database, encrypted for your age key, the 14 latest kept in
  `/var/backups/card-relay`. To also copy them off the server (the VPS may have no snapshots),
  set `BACKUP_REMOTE` in `/etc/card-relay/backup.env` to an [rclone](https://rclone.org)
  destination defined in `/etc/card-relay/rclone.conf` (S3, SFTP, …). To turn backups off again,
  delete `/etc/card-relay/backup.env` and deploy once more.
- **Watchdog** (`deploy/watchdog.sh`): every minute, restarts the relay if its health check fails
  (Docker restarts a container that exits, not one that hangs).
- `sudo card-relay …`: `docker compose` for this project (`ps`, `logs relay`, `logs caddy`).
- Two deployments never overlap; only the admin account deploys.

**Restore** a backup: decrypt it on your machine
(`age -d -i relay-backup.key relay-….sqlite.age > relay.sqlite`), copy it to the server, then
`sudo /opt/card-relay/current/deploy/restore.sh ~/relay.sqlite`. The relay stops for a few seconds;
the database it replaces is kept beside it.

**Watch it from outside**: an uptime monitor on `https://<PUBLIC_HOST>/healthz`, alerting you when
it fails. While the relay is down, cards cannot pay; no funds are ever at risk.

## API (protocol 2)

Everything is JSON. Errors have the LNURL shape `{"status":"ERROR","reason":""}`, with an HTTP
status: 400 malformed request, 401 missing channel secret, 403 wrong WebSocket token, 404 unknown,
409 conflict, 413 body too large, 415 not JSON, 429 rate limited (with `Retry-After`), 503 relay
restarting or busy.

**The relay writes no text**: its own errors have an empty `reason`, and the status
and the moment say what happened; its WebSocket closes carry a code only. The only words a terminal
is ever shown are the cardholder's app's, which the relay forwards as written (`/cb` below): that app
writes them in its holder's language, which the relay cannot know. Its wake-up notification's
title is `sattle.me`: the app writes the notification's text before it shows
([below](#notification-expo-push)).

### Information

- `GET /v1/info` → `{"protocol":2,"version":"<semver>","listen":{"heartbeatSeconds":240},"handOver":true,"payLink":true}`
  (`listen`: this relay serves [`/v1/listen`](#listening-phone-v1listen); `handOver`: see
  [Handing over](#phone); `payLink`: see [Pay link](#pay-link-lud-06))
- `GET /healthz` → `200`

### Channel (the phone)

A channel is created by the phone with a random **32-byte secret**, sent as 64 hex characters in
`Authorization: Bearer <secret>` on every `/v1/channel*` route. The relay stores only the SHA-256
of the secret's 32 bytes, as the channel id. There is no sign-up and no other credential.

| Route | Body | Answer |
|---|---|---|
| `PUT /v1/channel` | `{"pubkey": <P-256 uncompressed point, 65 bytes, base64url>, "listen"?: <32 bytes base64url> \| null, "pay"?: <boolean>}` (a `pushToken` field is refused: `400`) | `201` created, `200` replaced; body `{"pending","nextIdx"}` |
| `POST /v1/channel/hashes` | `{"hashes": [{"h": <16 bytes base64url>, "t"?: <sealed push token>}, …]}`, 1 to 1024 per call | `{"pending","nextIdx"}`; `409` if more than 2048 would be pending |
| `PATCH /v1/channel/hashes` | same body: new sealed tokens for fingerprints **still pending** (the push token changed; an entry without `t` loses its token); never adds one | `{"pending","nextIdx","updated"}` |
| `GET /v1/channel` | | `{"pending","nextIdx"}` |
| `GET /v1/channel/pending` | | `{"packets": [<wake-up packet>, …]}`: packets not yet claimed, less than 60 s old, each returned once |
| `DELETE /v1/channel` | | `{"status":"OK"}`: the channel and its fingerprints are erased (idempotent) |

`PUT` on an existing channel replaces its public key; its fingerprints, sealed tokens and
`nextIdx` are kept. `listen` is the SHA-256 of the phone's listening token
([below](#listening-phone-v1listen)): set it, `null` to stop, or leave it out to keep it as it is.
`pay`: whether each tap gets a [pay link](#pay-link-lud-06), off at creation, kept as it is when
absent (another type: `400`). To start over, `DELETE` first. `nextIdx` is the index the next uploaded
fingerprint receives; a repeated fingerprint is ignored (its token too) but still advances it.
`PATCH` only touches fingerprints that are still pending, so a fingerprint already erased by a tap
can never come back. Base64url is unpadded and canonical.

**Tap fingerprint**: `base64url(SHA-256(c)[0..16))`, where `c` is the **8 raw bytes** of the
card's SUN MAC (not its hex string: readers vary in case).

**Sealed push token** `t` (optional; without it, that tap is not notified):

- `key = HKDF-SHA256(ikm = the 8 raw bytes of c, salt = empty, info = "card-relay v2 push token")`,
  32 bytes, for AES-256-GCM;
- `t = base64url(IV ‖ ciphertext ‖ tag)`, with a **random 12-byte IV for every seal** (the same
  `c` may be sealed again with another token), no AAD, a 16-byte tag; the token is 1 to 300 bytes
  of UTF-8, so `t` is 29 to 328 bytes;
- reference vector (`test/token.test.ts`, also checked with Python's `cryptography`):
  `c = 4E8A9D1C2B3F6A70`, `IV = 000102030405060708090a0b`,
  `token = ExponentPushToken[AAAAAAAAAAAAAAAAAAAAAA]` give
  `key = 0d2826e3eeb47f9ced26b5f2f1dab23acb95b564d1e011241cf558432d25cbbd` and
  `t = AAECAwQFBgcICQoL861nRxTgw6gXCBcmtICKaqBSQXQNa-o2DtJiVLIXP2dCtnZzN767qRPyXzAsDVzMXa9AGc6_iIlN`.

A token that does not open, or opens to something other than an Expo push token, is not used: the
tap goes on, without notification.

### Terminal (LUD-03). These paths are written in the cards and never change.

- `GET /w?p=<32 hex>&c=<16 hex>`
  - Fingerprint of `c` known to exactly one channel: that fingerprint **and every earlier one of
    the channel** are erased (anti-replay), then the answer is
    `{"tag":"withdrawRequest","callback":"https://<PUBLIC_HOST>/cb/<session>","k1":<64 hex>,"minWithdrawable":1000,"maxWithdrawable":100000000000,"defaultDescription":"","payeeProof":true}`
    (millisatoshis: 1 sat to 1 BTC, protocol bounds; the relay decides no amount: the phone applies
    the cardholder's own limits, 1 BTC at most; `defaultDescription` is empty: the terminal
    describes its own invoice). The phone is
    woken up without making the terminal wait. `payeeProof` tells the terminal that the callback
    takes the payee proof below. A channel with `pay` gets one more field, last:
    `"payLink":"lnurlp://<PUBLIC_HOST>/p/<token>"` ([below](#pay-link-lud-06)); the rest is the same,
    byte for byte.
  - Unknown fingerprint: `404`. Known to two channels (collision): `409`, nothing erased, nobody
    woken up; the cardholder taps again.
- `GET /cb/<session>?k1=<k1>&pr=<invoice>[&metadata=<LUD-06 metadata>][&verify=<LUD-21 URL>]`:
  the invoice goes to the phone. `metadata` (1 to 1024 characters, counted
  as UTF-16 code units: an emoji counts 2) is the `metadata` string of
  the payRequest that produced the invoice, exactly as served; `verify` (1 to 512 characters,
  `https://`) is the invoice's LUD-21 verify URL. Both optional, URL-encoded, forwarded as
  received: the relay checks only their bounds (`400` otherwise, before anything
  happens). The terminal gets `{"status":"OK"}` or a LUD-03 error within **65 s** (HTTP 200:
  outcomes of the protocol): the phone declined, with its `reason` exactly as the phone wrote it
  (nothing added; cut at 200 UTF-16 code units, never inside a surrogate pair; empty when the
  phone gave none), or, with an empty `reason`, the phone disconnected, did not answer in time, or
  the relay is restarting. A `k1` other than the one issued: `400`. Session unknown or expired:
  `404`. Already used: `409`. Too many terminals waiting at once (overall, for the channel, or from
  the client address; see [Abuse limits](#abuse-limits)): `503`, the session untouched (the
  terminal may call again).

### Phone

- `GET /wait/<session>?t=<wsToken>`, WebSocket. `wsToken` (16 random bytes, 32 hex) travels only
  inside the sealed wake-up packet: the terminal knows the session, not the token. Without the
  right token the upgrade is refused in plain HTTP (`403`), a second phone gets `409`.
- The relay sends `{"pr","k1","waitMs"}`, plus `metadata` and `verify` when the terminal gave
  them; the phone answers `{"ok":true}` or `{"ok":false,"reason":…}`, its reason written for
  the terminal's screen (200 UTF-16 code units at most). `waitMs` is
  what is left of the terminal's wait when the message leaves, in whole milliseconds: a phone that
  connects late has less. The phone answers within it, a margin taken, or not at all: a payment
  that left after the terminal stopped waiting would be paid while the terminal shows a failure.
- **Handing over** (announced by `"handOver": true` in `/v1/info`): before it answers, the phone
  may send `{"hold":true}`. Its socket then closes without failing the terminal: the session waits
  for the next socket with the same token, which gets the invoice with what is left of the wait,
  and answers. Nobody takes it back: the terminal gets its timeout. The packet is offered again to
  the owner (`GET /v1/channel/pending`) while its 60 s last. An iPhone's notification service
  extension, which iOS stops after about 30 s, hands a payment it cannot finish over to the app its
  holder opens. Without a hold, a socket that closes before answering fails the terminal at once.
- A session lives 60 s after the tap; once the terminal calls `/cb`, it lives as long as the
  terminal waits.
- **Pay session** (woken by a [pay link](#pay-link-lud-06)'s callback): the relay sends
  `{"pay":{"amountMsat":<integer>},"waitMs"}`; the phone answers `{"pr":<invoice, ln…, 2048
  characters at most>}`, forwarded to the payer as is (the relay does not read it), or
  `{"ok":false,"reason":…}`. No handing over (`{"hold":true}` is ignored): a socket that closes
  without an answer fails the payer at once.

### Pay link (LUD-06)

A channel with `pay` gets a link with each tap: `lnurlp://<PUBLIC_HOST>/p/<token>`, a raw LUD-17
URL (LUD-19 `payLink`), valid **1 hour** after the tap. The wallet that pays it calls:

- `GET /p/<token>` → `{"tag":"payRequest","callback":"https://<PUBLIC_HOST>/p/<token>/cb","minSendable":1000,"maxSendable":100000000000,"metadata":"[[\"text/plain\",\"BoltCard\"]]"}`:
  the same for every link, and nobody is woken up. The metadata never changes: the phone commits
  its invoice to its SHA-256, `03e39559286b475e3f07bd979738cb68f0408a524eeb398273b1753cacadbbd9`.
- `GET /p/<token>/cb?amount=<msat>`: `amount` a decimal integer from 1000 to 100000000000 (`400`
  otherwise). The phone is woken up (a [pay session](#phone)) and the payer gets
  `{"pr":<invoice>,"routes":[]}` within **30 s**, or a LUD-06 error (HTTP 200): the phone declined,
  with its `reason` as for `/cb`, or, with an empty `reason`, the phone did not answer in time,
  disconnected, or the relay is restarting. Too many waits (as `/cb`): `503`; more than 6 callbacks
  for the channel in the hour: `429`, nobody woken up.
- Both: `404` when the token does not open, has expired, or its channel no longer exists or no
  longer has `pay`.

The token is `base64url(IV ‖ AES-256-GCM(clear text) ‖ tag)` under the relay's own key, AAD
`card-relay v2 pay link`, with clear text = version (1 byte, `1`) ‖ channel id (32) ‖ expiry
(uint32 BE, Unix seconds) ‖ push token length (uint16 BE, 0 if none) ‖ push token (UTF-8) ‖ zeros
up to 64 bytes of token (300 beyond 64): 175 characters, 490 with a token above 64 bytes. Only the
relay opens it (reference vector in `test/pay.test.ts`).

### Listening phone (`/v1/listen`)

A phone that cannot be woken by a push (Android without Google services), or that prefers not to,
keeps its own connection to the relay and gets each tap of its channels on it at once.

- The phone draws a random **32-byte listening token** for this relay, kept on the phone, and gives
  each of its channels the token's SHA-256 (`PUT /v1/channel` with `"listen"`). The relay never
  stores the token.
- `GET /v1/listen`, WebSocket, with `Authorization: Bearer <token, 64 hex>`. Refused before the
  upgrade, in plain HTTP: `401` without a well-formed token, `404` when no channel
  names its hash (set it again with `PUT`), `503` (with `Retry-After`) when `LISTEN_MAX` phones
  already listen, or `LISTEN_MAX_PER_ADDRESS` from its client address, `429` beyond
  `RATE_LISTEN_PER_MINUTE` per client address. One socket per token: a phone that connects again
  replaces its former socket (closed with `4000`). A socket whose token no channel names any more
  (`listen` changed or removed, channel deleted or purged) is closed with `4004`.
- The relay sends `{"type":"hello","heartbeatSeconds":n}` first, then:
  - at each tap of one of its channels, `{"type":"wake","cr":<wake-up packet>}`: the same packet as
    the push, which still goes too; the app takes each session once;
  - every `LISTEN_HEARTBEAT_SECONDS` (default 240, 30 to 3600), a WebSocket ping and
    `{"type":"heartbeat"}`. A phone that did not answer the previous ping is dropped. The traffic
    keeps the mobile network's NAT from closing the idle connection (some carriers close idle TCP
    after 4 to 5 minutes); the heartbeat tells the phone, which cannot see pings, that its
    connection lives: one missing past twice the period, the phone reconnects. Each heartbeat wakes
    the phone's radio: a longer period costs less battery.
- The phone sends nothing on this socket. On a graceful stop the relay closes every listening
  socket with code `1012`: phones come back later, each after its own random delay.
- **Capacity, measured** on this stack (Node 24.21, Fastify 5.12, @fastify/websocket 11.3, Caddy
  2.11.7 with TLS, relay and Caddy on one core): 9 500 listening phones held Caddy at 1.2 GB
  (about 125 KB each: its TLS connection and its two copy buffers) and the relay at 0.16 to
  0.25 GB; about 1 % of a core each, with a heartbeat every 30 s; all 9 500 reconnected at once in
  16 s, none refused. `LISTEN_MAX` (default 5 000) bounds that memory: 5 000 phones take about
  0.7 GB beyond the relay's usual needs, which a 2 GB server holds; 20 000 about 2.8 GB, for a 4 GB
  server. Each listening phone also holds one file descriptor in the relay and two in Caddy, which
  both raise their own limit to the container's ceiling: `docker-compose.yml` sets it to 65 536,
  whatever Docker's default.

### Wake-up packet

- ECIES to the channel's `pubkey`: ephemeral ECDH P-256, then
  `HKDF-SHA256(salt = epk (65 raw bytes), info = "card-relay v2")` to an AES-256-GCM key, 12-byte
  random IV, no AAD.
- Plaintext: `{"p","c","session","wsToken","relay"}`. `p` and `c` as sent by the terminal, `relay`
  = `PUBLIC_HOST`: the app connects to `wss://<relay>/wait/<session>?t=<wsToken>`.
- A pay link's callback seals, for the channel's key as it is then,
  `{"kind":"pay","channel":<channel id, 64 hex>,"session","wsToken","relay"}`; a tap's packet has
  no `kind`. It travels as a tap's does (open-app mode, listening socket, push to the token the
  link holds).
- Sent as `{"epk","iv","ct"}`, base64url. Reference decryption: `open()` in
  [`test/helpers.ts`](test/helpers.ts).
- **Open-app mode**: the relay keeps each packet in memory, at most 60 s, until the phone
  connects to its session or the owner reads it with `GET /v1/channel/pending`. A phone that
  missed the notification can still serve the payment by opening the app.

### Notification (Expo Push)

On each recognised tap, the relay opens the push token sealed with that fingerprint and sends one
message to `https://exp.host/--/api/v2/push/send`, **without an Expo access token**: the phone's
Expo push token is all it needs.

```json
[{"to":"ExponentPushToken[…]","title":"sattle.me","data":{"cr":{"epk":"…","iv":"…","ct":"…"}},"priority":"high","ttl":30,"sound":"default","mutableContent":true}]
```

- `mutableContent` (aps `mutable-content`): iOS hands the notification to the app's notification
  service extension, which writes its text in its holder's language before it shows. `sattle.me`
  shows only where it could not (an app without the extension, or one that failed).
- The whole message stays far below the 4 KiB limit of Apple and Google: about 540 bytes with a
  typical host name, 1.1 KiB at worst (253-character `PUBLIC_HOST`, 256-character token; checked
  by the tests). Expo, Apple and Google see a token and a sealed blob.
- Network errors, `429` and `5xx` are retried twice (after 1 s and 2 s); the terminal never waits
  for Expo.
- Push tickets are read at once; receipts are fetched 15 minutes later, by batches of up to 1000.
  `DeviceNotRegistered`, in a ticket or a receipt, stops the channel's notifications (unless the
  phone has uploaded sealed tokens since). Taps keep working in open-app mode; the next `POST` or
  `PATCH /v1/channel/hashes` turns notifications back on. A pay link's push stops nothing: the
  token it holds may be older than the phone's. Tickets awaiting their receipt (channel, never the
  token) are kept in memory only, and lost on restart.
- Outcomes are only counted (`push.ok`, `push.DeviceNotRegistered`, `receipt.ok`, …). Expo's error
  messages quote the push token, so they are never logged.

> **For the app's maintainers: keep "enhanced push security" off in the app's EAS project.**
> With it on, Expo refuses every push sent without the project's access token
> (`UNAUTHORIZED`), so no relay hosted by anyone else could ever notify the app. The relay logs
> this case once, with this explanation. Open-app mode still works without notifications.

### Without notifications

The relay calls no Swiss Bitcoin Pay server: its only outbound call is to Expo. If notifications
stop (Expo unreachable, the app's push credentials revoked, enhanced push security turned on),
nothing else does: the terminal is still answered at once, the sealed packet is kept 60 s, and a
cardholder who opens the app pays as usual (open-app mode). Failed pushes are only counted. A
test runs a whole payment with Expo unreachable.

Outside the relay's hands: the app must let its user point it at another relay, and a card only
pays through the relay host written in it; if that relay disappears, the card must be encoded
again for another one.

## Abuse limits

There is no account and no identity, so limits apply to what the relay can see for a moment: a
client address, or a channel. Counters live in memory only, keyed by an HMAC under a key drawn
at startup (no address is kept in clear, even in memory), and reset every window.

| What | Limit | Setting |
|---|---|---|
| Requests to `/v1/channel*`, per client address (IPv6: per /64) | 120 per minute | `RATE_CHANNEL_PER_MINUTE` |
| Channel creations, per client address | 30 per hour | `RATE_CREATE_PER_HOUR` |
| Taps (`GET /w`), per client address (IPv6: per /64); a terminal calls from its shop | 100 per minute; beyond, `429` and **nothing is erased** | `RATE_TAP_PER_MINUTE` |
| Taps per channel | 10 per minute; beyond, `429` and **nothing is erased** | |
| Requests to pay links (`GET /p/<token>` and its callback), per client address (IPv6: per /64) | 100 per minute | `RATE_PAY_PER_MINUTE` |
| Pay link callbacks per channel (each wakes the phone; an iPhone shows a notification) | 6 per hour; beyond, `429` and nobody is woken up | |
| Fingerprints pending per channel | 2048 | |
| Request body | 512 KiB for `POST` and `PATCH /v1/channel/hashes` (1024 entries take about 130 KiB with a usual Expo token, 476 KiB at most); 32 KiB elsewhere | |
| WebSocket message from the phone | 4 KiB (larger: the socket is closed) | |
| Sessions in memory | 50,000 (beyond, `/w` answers `503`) | |
| Listening sockets opened (`/v1/listen`), per client address (IPv6: per /64); a phone reconnects at each network change, and many phones share a mobile network's address | 120 per minute | `RATE_LISTEN_PER_MINUTE` |
| Phones listening at once | 5,000 (beyond, a new one gets `503`); about 140 KB of RAM each, with Caddy | `LISTEN_MAX` |
| Phones listening at once, per client address (IPv6: per /64) | 500 (beyond, a new one gets `503`) | `LISTEN_MAX_PER_ADDRESS` |
| Changes of a channel's `listen` (`PUT /v1/channel`) | 10 per hour; beyond, `429` and nothing changed | |
| Terminals waiting on `/cb` (and payers on a pay link's callback, counted together) at once | 2,000 (beyond, `/cb` answers `503`, the session untouched). Each holds ~9 KB with a real invoice, ~65 KB at worst (measured): about 150 MB of RAM at most | |
| Terminals waiting on `/cb` at once, per channel | 3 (beyond, `503`, the session untouched) | |
| Terminals waiting on `/cb` at once, per client address (IPv6: per /64) | 200 (beyond, `503`, the session untouched) | `WAITING_MAX_PER_ADDRESS` |
| Inactive channels | erased, with their fingerprints, after **3 years** (1,095 days) without tap nor owner update (`PUT`, `POST` or `PATCH hashes`); reads do not count | |

Behind Caddy, the client address comes from `X-Forwarded-For`, which Caddy rewrites with the real
address; the relay trusts it only from the proxy (`TRUST_PROXY`, set to `uniquelocal` in the
Compose file, where the relay's port is not published). Run without a proxy, leave `TRUST_PROXY`
unset. Mobile networks put many phones behind one address: if legitimate users hit the limits,
raise them.

The per-channel tap limit also bounds what one person can make the relay send to Expo: taps need
fingerprints, which need a channel, which the address limits slow down.

### Reserved: proof of work on channel creation (off)

If channel creation is ever abused at scale, an operator can require a proof of work with
`CHANNEL_POW_BITS=<n>` (at most 32). `/v1/info` then adds `"powBits": n`, and a `PUT` that
**creates** a channel must carry `X-Pow-Nonce: <16 bytes, 32 hex>` such that
`SHA-256("card-relay pow v2" ‖ SHA-256(secret) ‖ nonce)` starts with `n` zero bits; otherwise `400`.
The solution is bound to the channel and cannot serve twice; replacing a channel needs none. On
average `n` bits take 2^n hashes (20 bits: about a million). **Off by default**: switch it on only once the app sends the header, or channel creation fails for
everyone. `scripts/smoke.mjs` solves it when asked.

## Privacy

- **No HTTP access log.** The relay runs Fastify with its logger off, and the `Caddyfile` has no
  `log` directive: Caddy writes no request line. While the relay is down, the `Caddyfile`'s
  `handle_errors` answers in the LNURL error shape, which also keeps those requests out of Caddy's
  error log. Checked: no client address appears in Caddy's output, even for failed TLS handshakes.
- **No address stored**, in the database or the log (see the limits above).
- **No tap history.** A tap erases fingerprints; what remains is the day of the channel's last
  activity, needed for the 3-year purge. Payment sessions live in memory, at most about 90 s.
  A pay link is stored nowhere: the payer brings it back.
- **Listening phones**: the relay sees a listening phone's address for as long as it is connected,
  and knows which channels it listens for; in memory only, gone when it disconnects. Never logged.
- **Application log**: start, stop, rare errors (name and code only), and one line of anonymous
  counters per hour (`listen.open`, `listen.delivered`, `listen.dead`, …), e.g. `{"event":"stats","counts":{"tap.ok":17,"session.ok":12,"push.ok":17}}`.
  Never a packet, push token, session, `k1`, invoice, payee proof, secret, `p`, `c`, pay link,
  amount or reason. A test runs full payments and checks that none of them appears in the log, nor
  in the database file (the push token is there only sealed).

## Development

```
src/server.ts    entry point: configuration, listen, graceful stop
src/config.ts    settings from the environment, validated at startup
src/log.ts       application log: one JSON line on stdout
src/app.ts       HTTP routes (Fastify) and the WebSocket
src/sessions.ts  in-memory pairing of a terminal and a phone, unclaimed wake-up packets
src/listeners.ts listening phones (/v1/listen): their sockets, heartbeat, wake-up delivery
src/db.ts        SQLite (node:sqlite): channels, tap fingerprints, the pay link key
src/crypto.ts    decoders, tap fingerprint, ECIES sealing of the wake-up packet, pay link tokens
src/expo.ts      notifications through Expo Push: tickets, receipts, DeviceNotRegistered
src/stats.ts     anonymous counters, logged once an hour
src/limits.ts    in-memory rate limits (client address, channel)
test/            node:test suites, no network
scripts/smoke.mjs  end-to-end check of a running relay
Dockerfile · docker-compose.yml (Caddy + relay) · Caddyfile
```

Node 24 runs the TypeScript sources directly (type stripping, stable since Node 24.12): there is
no build step.

```bash
npm ci
npm run check                                            # typecheck (tsc) + tests (node:test)
PUBLIC_HOST=localhost:8080 npm start                     # a local relay
node scripts/smoke.mjs http://127.0.0.1:8080 --host localhost:8080
node scripts/smoke.mjs https://relay.example.com --slow  # + the 65 s and 60 s timers
node scripts/smoke.mjs https://relay.example.com --expo-token 'ExponentPushToken[…]'   # + one real notification
```

CI runs `npm run check` and `shellcheck deploy/*.sh` on every pull request. Releases and
deployments: [docs/RELEASING.md](docs/RELEASING.md); notable changes: [CHANGELOG.md](CHANGELOG.md).

The tests need no network: Expo is replaced by a local fake that follows its documented API. The
smoke test plays both the phone and the terminal against a running relay, reads the wake-up packet
in open-app mode (no notification needed), and deletes the channels it created.

## Known limits

- One process, one machine: a restart interrupts the payments in flight (the terminal gets a
  clean error) and refuses taps until the relay is back (Caddy answers `502`, without text).
  No funds are at stake; the cardholder taps again. Listening phones are disconnected too (by a
  restart of Caddy as well), and reconnect within minutes: a tap meanwhile reaches them by push, or
  in open-app mode. Measured on this stack: an update of the relay alone refuses taps for about
  0.5 s; one that changes the `Caddyfile` recreates Caddy, about 1.5 s (Caddy waits at most 1 s for
  the open connections, `grace_period`).
- A listening phone whose connection died silently (its NAT mapping dropped) misses taps until it
  notices: twice the heartbeat period and 30 s while its processor runs, sooner at a network
  change; asleep (Android's Doze), at its next watchdog alarm, about every 10 minutes (the app's
  side, `modules/card-socket` of [sattleme/app](https://github.com/sattleme/app)). A tap meanwhile still goes by push where
  the phone has one.
- Notification delivery depends on Expo, Apple and Google, and on the app's push credentials,
  without guarantee of delay. Open-app mode is the fallback, and needs none of them.
- Push receipts not yet fetched are lost on restart; the next tap reports an unregistered token
  again.

## License

[Apache License 2.0](LICENSE), Copyright 2026 Swiss Bitcoin Pay Sàrl ([NOTICE](NOTICE)).

Swiss Bitcoin Pay and sattle.me are trademarks of Swiss Bitcoin Pay Sàrl. The license grants no
right to use them (its section 6): a fork or a modified version must not be presented under these
names or their logos, nor as made or endorsed by Swiss Bitcoin Pay Sàrl.
