# Security

The relay is designed to hold no key and no funds; what it is trusted with, and what it is not,
is described in the README ("What the relay can and cannot do"). A flaw that breaks one of those
promises, or lets someone pay with a card that is not theirs: please report it **privately**, never
in a public issue, pull request or discussion.

## How to report

- On GitHub: **Security** tab of this repository → **Report a vulnerability** (private
  vulnerability reporting).
- Or by email: security@sattle.me, subject starting with `[security] card relay`.

Please include what you found, the version, and, when you can, the steps or the input that show it.
Do not test against real cards, funds or data, nor against `relay.sattle.me`.

We read reports in English. To encrypt an email, use the OpenPGP key of
security@sattle.me: [`.well-known/pgp-key.txt`](.well-known/pgp-key.txt), also served as
`/.well-known/pgp-key.txt`. Its fingerprint:
`578E F7BE 4E02 1431 1E63  C02A AFC1 E621 FAEF 5193`.

The same contact is served as [`/.well-known/security.txt`](.well-known/security.txt) (RFC 9116) by
the relay's Caddy.

## What is in scope

- This relay, hosted or self-hosted, its release and deployment workflows (`deploy/`), and its
  protocol (the README's API). A self-hosted relay's own configuration is its operator's.

## Not in scope

- The services the relay talks to (Expo Push…), and the wallets and terminals that pay with a
  card: they belong to their operators.

## What to expect

We will give you our assessment of your report within 10 days.

Please give us the time to fix and release before you disclose anything: we will agree on a date
with you, and credit you when the fix is published, unless you prefer otherwise. There is no reward
programme.
