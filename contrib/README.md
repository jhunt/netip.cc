contrib/dns_netip.sh — an acme.sh DNS-01 plugin for netip
=========================================================

[`dns_netip.sh`](dns_netip.sh) lets [acme.sh][acmesh] satisfy an
[ACME DNS-01][dns01] challenge against a `netip` server, so you can issue
Let's Encrypt (or any ACME) certificates for names in a netip zone — e.g.
`1.2.3.4.netip.cc` or any `whatever.$IP.$DOMAIN`.

[acmesh]: https://github.com/acmesh-official/acme.sh
[dns01]: https://letsencrypt.org/docs/challenge-types/#dns-01-challenge


How it differs from a normal dnsapi plugin
-------------------------------------------

Most acme.sh dnsapi plugins are thin HTTP clients: they `POST` to a DNS
provider's REST API to create and delete TXT records. **netip has no
management API at all** — the *only* way to talk to it is to resolve a name
(see the "ACME challenges" section of the top-level [README](../README.md)).

So this plugin publishes a `_acme-challenge` TXT record the only way netip
allows: by **resolving a cryptographically signed `A`-record name** against
the running server. Two consequences fall out of that:

1. **Signing cannot be done in shell.** The setup name embeds a libsodium
   `secretbox` seal of the token plus an expiry timestamp. The plugin
   therefore shells out to the `netip` binary's `--token` signer rather than
   trying to reimplement the crypto.
2. **The acme.sh host must hold the zone's shared secret** (`NETIP_KEY`, the
   same key the server was started with via `--key`) and be able to reach the
   authoritative server over UDP/53. This is a different trust model from
   token-based providers — the host running acme.sh can set *any* TXT record
   in the zone.


Requirements
------------

On the host that runs acme.sh:

- The **`netip` binary** (for signing). Build it (`make netip`) or grab a
  release binary, and point `NETIP_BIN` at it if it is not on `$PATH`.
- **`dig`** (from `bind9-dnsutils` / `bind-utils`) or **`drill`** (ldns), to
  send queries to the server.
- Network reach to the authoritative netip server on **UDP/53** (or whatever
  port you run it on).
- The zone's **shared secret key**, exactly as passed to the server's
  `--key`.


Configuration
-------------

Set these in the environment before the first issue; acme.sh persists them to
its account conf and reuses them on renewal.

| Variable       | Required | Default        | Meaning                                                        |
|----------------|----------|----------------|----------------------------------------------------------------|
| `NETIP_KEY`    | yes      | —              | Hex shared secret, from `netip --keygen` (same as server `--key`). |
| `NETIP_SERVER` | yes      | —              | Authoritative server to install against: `host` or `host:port`.|
| `NETIP_BIN`    | no       | `netip` (PATH) | Path to the `netip` binary used for signing.                   |
| `NETIP_FRESH`  | no       | `300`          | Seconds the challenge is valid: the setup-query replay window *and* how long the TXT is served before it ages out. Must exceed acme.sh's propagation wait plus the CA's validation time. |

> **Security note:** `NETIP_KEY` is stored in plaintext in acme.sh's account
> conf, like every other provider credential. Treat that file accordingly —
> here the key is the whole zone's write capability, not a scoped API token.


Installing and using
---------------------

Copy the plugin into your acme.sh `dnsapi/` directory:

    cp contrib/dns_netip.sh ~/.acme.sh/dnsapi/dns_netip.sh

Then configure and issue:

    export NETIP_KEY="$(netip --keygen)"   # the zone's shared secret
    export NETIP_SERVER="198.51.100.10"    # or 198.51.100.10:5353
    # export NETIP_BIN="/usr/local/bin/netip"   # if not on PATH

    acme.sh --issue --dns dns_netip -d 1.2.3.4.netip.cc

(`NETIP_KEY` must be the same key the server was started with:
`netip -d netip.cc -b 198.51.100.10:53 --key "$NETIP_KEY"`.)


What it does, step by step
--------------------------

On `dns_netip_add _acme-challenge.1.2.3.4.netip.cc <token>` the plugin:

1. Strips the `_acme-challenge.` label to recover the **subject**
   (`1.2.3.4.netip.cc`). If the name is *not* `_acme-challenge.<something>`
   it **refuses loudly and aborts** rather than guess a subject and install
   the token at the wrong name.
2. Signs the token for that subject:
   `netip -k "$NETIP_KEY" -f "$NETIP_FRESH" --token "<token>" -d "<subject>"`,
   which prints a setup name shaped like
   `_acme-challenge.<nonce>._.<sealed>._.1.2.3.4.netip.cc`.
3. **Resolves that name as `IN A`** directly against `NETIP_SERVER`, which is
   what installs the challenge on the server.
4. **Reads the TXT back** off the authority to confirm the token is being
   served, failing fast if it is not.

`dns_netip_rm` is a **logged no-op**: netip has no delete operation. Each
challenge carries the expiry from its signed setup query and ages out on its
own `NETIP_FRESH` seconds after signing, so there is nothing to actively
remove and cleanup always "succeeds".


Limitations and gotchas
-----------------------

- **Wildcard + apex SANs are supported.** A single cert covering both
  `example.com` and `*.example.com` makes the CA look up **two** TXT values
  at the *same* `_acme-challenge.example.com`. netip stacks tokens per
  subject, so both installs coexist and both validations succeed. (Tokens
  stack until each ages out; re-signing an identical token just refreshes
  its deadline.)
- **Record lifetime is `NETIP_FRESH`.** A challenge is served only until the
  expiry baked into its setup query — `NETIP_FRESH` seconds after signing —
  so this value must comfortably exceed acme.sh's DNS propagation wait plus
  the CA's validation time, or the TXT will expire before the CA reads it.
- **Clock skew vs. the freshness window.** The seal carries an absolute
  expiry (`now + NETIP_FRESH`) checked against the *server's* clock. If the
  acme.sh host and the server disagree, or there is real latency, raise
  `NETIP_FRESH`.
- **Query the authority directly.** The plugin aims its queries straight at
  `NETIP_SERVER` (`dig @host`), bypassing caches, so the install takes effect
  and the read-back verification is immediate. The CA, however, resolves via
  public DNS, so propagation still depends on the record's TTL (300s).
- **Trust.** Any host with `NETIP_KEY` can set arbitrary TXT records in the
  zone. Keep the key where you keep your other issuance secrets.


Testing
-------

[`t/dnsapi`](../t/dnsapi) exercises this plugin end-to-end against a live
`netip` on a high port — install, refresh-in-place, the no-op removal, the
loud refusal of a non-`_acme-challenge` name, and wrong-key rejection. It is
part of `make test`, or run it on its own:

    make netip
    ./t/dnsapi            # DEBUG=1 ./t/dnsapi to see each step

It needs `./netip` built and `dig` on `$PATH`.
