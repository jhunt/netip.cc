netip.cc
========

    netip 1.2 - a fast, echo-response DNS server
    Copyright (c) James Hunt <james@niftylogic.com>

`netip` is a tiny, single-purpose authoritative DNS server. It has one
headline trick: when you ask it for the `A` record of a name that spells
out an IPv4 address, it hands that address straight back to you. There is
no zone file and no database — **the answer is encoded in the question.**

    $ dig +short 10.20.30.40.netip.cc
    10.20.30.40

    $ dig +short anything.you.like.10.20.30.40.netip.cc
    10.20.30.40

This makes `netip.cc` a convenient public [wildcard DNS][nip] service:
any time you need a hostname that resolves to a specific IP (TLS SANs,
vhost testing, split-horizon tricks, throwaway dev hostnames), just make
one up in the form `whatever.$IP.netip.cc`.

You can use the public resolver at `netip.cc`, or run your own instance
for your own base domain, on your own servers.

[nip]: https://en.wikipedia.org/wiki/Wildcard_DNS_record


How it works
------------

For an `IN A` query, `netip` locates its **base domain** (`netip.cc` by
default) as a suffix of the queried name, then reads the **four numeric
labels immediately in front of it** as a dotted-quad:

    a.b.c.d.e.f.g.h.i.j.k.l.10.20.30.40.netip.cc
                            └──── the IP ────┘└ base ┘

Everything to the left of those four octets is ignored, which is what
lets you mint as many distinct-but-predictable names as you like. A name
that does not encode a valid, routable address (non-numeric labels, an
octet over 255, too few labels, `0.0.0.0`, or `255.255.255.255`) gets an
authoritative `NXDOMAIN`.

On top of that wildcard behaviour, `netip` answers just enough of the DNS
protocol to be a well-behaved authority for its zone:

| Query          | Behaviour                                                         |
|----------------|-------------------------------------------------------------------|
| `IN A`         | the wildcard IP echo (plus the special names below)               |
| `IN AAAA`      | empty `NOERROR` — there is no IPv6 echo                           |
| `IN SOA`       | the zone's SOA (also used as the authority for sub-names)         |
| `IN NS`        | the zone's `NS` records (`ns1`..`nsN`, one per `-n`) + glue       |
| `IN TXT`       | only `_acme-challenge` names (see **ACME** below); else `REFUSED` |
| anything else  | `REFUSED`                                                         |

### Special names

A handful of names in the zone are not echoes:

- **`me.$DOMAIN`** always resolves to the IP address of the client as the
  server sees it — the source address of your DNS query. Handy for
  figuring out your own egress/NAT address:

      $ dig +short me.netip.cc
      203.0.113.17

- **`www.$DOMAIN`** and the **zone apex** (`$DOMAIN` itself) resolve to
  the server's configured `A` answer(s) (see `-a`).

- **`ns1.$DOMAIN` … `ns8.$DOMAIN`** resolve to the configured nameserver
  address(es) (see `-n`).


Usage
-----

    USAGE: ./netip [-b host:port] [-d base.tld] [options]

    General options:

      -h, --help     Show the help screen
      -v, --version  Show version information

    DNS Name Server options:

      -b, --bind     Host IP address and port to bind (UDP)
                     (defaults to 127.0.0.1:53)
      -d, --domain   Top-level (base) domain to resolve for
                     (defaults to netip.cc)
      -a             IP address(es) for answering IN A queries for
                     www.$DOMAIN and the zone apex.  May be given more
                     than once (up to 8); answers are round-robined.
                     Defaults to the bind address.
      -n, --ns       IP address(es) that back the A records for
                     ns1..nsN.$DOMAIN (one per address, up to 8), and the
                     glue for the zone's NS answer.  Defaults to the bind
                     address.
      -s, --serial   Set the SOA zone serial.  If set to '-', the current
                     epoch timestamp is used (the default).

    Key generation:

      -K, --keygen   Generate a random key, hex-encode it, print it to
                     standard output, and exit.

    ACME token signing (see "ACME challenges" below):

      -k, --key      Private key (hex-encoded) for validating ACME
                     challenge-setup requests.
      -t, --token    An ACME challenge token to encode with --key.  When
                     given, netip prints the full signed query name
                     (suffixed with --domain) and exits.
      -f, --fresh    How long (in seconds) the signed query stays valid.
                     This also bounds how long the published TXT is served:
                     the installed challenge ages out at the same deadline.
                     Only meaningful with --token.  (defaults to 30)

`netip` does **not** daemonize; if you want it in the background, arrange
that yourself (a supervisor, `systemd`, a container, or a trailing `&`).

Error and warning messages are printed to standard error; per-query
statistics (including service time in microseconds) go to standard
output.

### Running your own instance

Serve your own base domain on a public interface:

    $ ./netip -d dns.example.com -b 198.51.100.10:53

Delegate `dns.example.com` to that host (an `NS` record at your parent
zone pointing at it), and `1.2.3.4.dns.example.com` will resolve to
`1.2.3.4` for everyone.

Give it explicit apex and nameserver addresses, round-robining two `A`
answers for the apex:

    $ ./netip -d dns.example.com -b 198.51.100.10:53 \
              -a 198.51.100.10 -a 198.51.100.11 \
              -n 198.51.100.10 -n 198.51.100.11


ACME challenges
---------------

`netip` can satisfy an [ACME DNS-01][dns01] challenge (the kind
Let's Encrypt uses to prove you control a domain) — but it has no
management API. The *only* way to talk to it is to resolve a name. So it
lets you **publish a `_acme-challenge` TXT record by resolving a specially
crafted, cryptographically signed `A` record.**

The signature (a libsodium `secretbox`, see `seal.c`) is what stops just
anyone from setting TXT records on your zone, and an embedded expiry
timestamp stops old setup queries from being replayed.

[dns01]: https://letsencrypt.org/docs/challenge-types/#dns-01-challenge

The flow has three steps:

**1. Generate a shared key once**, and start the server with it:

    $ KEY=$(./netip --keygen)
    $ ./netip -d dns.example.com -b 198.51.100.10:53 --key "$KEY"

**2. Sign the challenge token** your ACME client was issued. This does not
touch the server; it just prints a DNS name and exits:

    $ ./netip --key "$KEY" --fresh 120 \
              --token "gfj9Xq...Rg85nM" \
              --domain dns.example.com
    _acme-challenge.<base32 nonce…>._.<base32 sealed…>._.dns.example.com

**3. Resolve that name as an `A` record** against the running server. The
server verifies the signature and freshness, remembers that the token
belongs to `_acme-challenge.dns.example.com`, and still answers with a
(magic) `A` record:

    $ dig +short @198.51.100.10 "$(the name from step 2)"

From then on, the ACME certificate authority's lookup succeeds:

    $ dig +short TXT _acme-challenge.dns.example.com
    "gfj9Xq...Rg85nM"

Challenges **stack**: signing a second, different token for the same
subject publishes *both* TXT values (what a wildcard-plus-apex certificate
needs), and an `IN TXT` query returns every live token for the name. Each
challenge ages out on its own at the expiry baked into its setup query (the
`--fresh` deadline), and re-signing an identical token simply refreshes that
deadline. The cache holds up to 8192 live challenges; once full, the entry
nearest its own expiry is evicted first.

### acme.sh integration

If you drive your certificates with [acme.sh][acmesh], the DNS-01 plugin in
[`contrib/dns_netip.sh`](contrib/dns_netip.sh) wraps this flow (signing,
installing, and verifying the challenge) behind the usual
`acme.sh --issue --dns dns_netip` interface. See
[`contrib/README.md`](contrib/README.md) for setup and caveats.

[acmesh]: https://github.com/acmesh-official/acme.sh


Building from source
---------------------

`netip` is plain C with a single external dependency: **[libsodium][ls]**
(and its development headers). On Debian/Ubuntu that is
`libsodium-dev`; on Alpine, `libsodium-dev`; on macOS, `brew install
libsodium`.

    $ make netip VERSION=1.2
    $ ./netip --version

The `VERSION` is compiled in via `-DVERSION=...`; it defaults to `(dev)`
if you leave it unset.

[ls]: https://libsodium.org


Docker
------

If you would rather run this via Docker (or your container orchestrator of
choice), there is a published image:

    docker run -d --restart=always huntprod/netip.cc:1.2

This runs a `netip` instance for the `netip.cc` domain, bound to the first
non-loopback interface inside the container. You probably want to forward
the traffic back out:

    docker run -d --restart=always \
               -p 53:53/udp \
               huntprod/netip.cc:1.2

The following environment variables can be set via `-e`:

- **BIND_IP** — The IP address to bind (via UDP/53) and listen on for
  incoming DNS queries. If unset, the entrypoint autodetects the first
  global address inside the container.

- **DOMAIN** — The domain to serve; the `netip.cc` of
  `a.b.c.d.netip.cc`. Defaults accordingly.

Any additional arguments are passed straight through to `netip`, so you
can add `--key`, `-a`, `-n`, and friends on the `docker run` command line.

There is also a small static web front-end (the landing page at
`netip.cc`) built from `Dockerfile.web` / `nginx.conf` / `web/`.


Testing, fuzzing, and debugging
-------------------------------

The `Makefile` understands a few extra targets built from the same
`netip.c` source via compile-time flags:

- **`make tester`** builds a `TESTER` variant that behaves like the real
  server but exits after a fixed number of queries (`--max N`). It is used
  by `t/mem`, which runs it under `valgrind` to check for leaks.

- **`make fuzzy`** builds a `FUZZ` variant that reads a single datagram
  from standard input instead of a socket, for use with
  [`afl-fuzz`][afl]. `fuzz/run` wires this up.

- Defining **`NETIP_DEBUG`** at compile time turns on verbose per-packet
  diagnostics (hex dumps and decoded DNS headers) on standard error.

Functional tests live in `t/`:

- **`t/dig`** starts a server on a high port and checks a battery of
  `dig` lookups — the wildcard echo, the `ns*`/`www`/apex specials, SOA
  and NS answers, and a range of names that must *not* resolve.
- **`t/acme`** exercises the signed ACME flow end-to-end: it generates a
  key, starts a server with `--key`, then signs a token, installs it by
  resolving the magic `A` record, reads it back as a TXT record, and
  confirms that forged (wrong-key) and expired setup queries are rejected.
- **`t/mem`** is the valgrind/leak harness described above.

Each harness starts and stops its own server on its own high port, so
they can be run independently; all require `dig` on your `PATH`.

[afl]: https://github.com/google/AFL


Limitations and non-goals
-------------------------

`netip` is a deliberately minimal, special-purpose authoritative server,
not a general-purpose nameserver. It implements the slice of the DNS
protocol its job requires and takes some documented shortcuts. If you
need a fully [RFC 1035][rfc1035]-conformant authority, use one of the many
general nameservers instead. Known deviations:

- **UDP only — no TCP.** [RFC 7766][rfc7766] makes TCP mandatory for
  authoritative servers; `netip` does not listen on TCP. If a reply would
  exceed the 512-octet UDP limit, `netip` now returns a truncated response
  with the `TC` bit set (the correct signal to retry over TCP) rather than
  dropping the query — but since there is no TCP listener, that retry will
  not find one here.
- **No EDNS0** ([RFC 6891][rfc6891]). `OPT` records in the additional
  section are ignored, and responses never include one.
- **Limited record and class coverage.** Only `IN` class is served, and
  only the `A`/`AAAA`/`SOA`/`NS`/`TXT` types described above. An `IN`
  query for any other type (e.g. `MX`, `SRV`, `CAA`, `ANY`) against an
  in-zone name is answered as `NODATA` (`NOERROR`, no answer, with the SOA
  in the authority section); other classes are `REFUSED`.
- **No zone transfer** (`AXFR`/`IXFR`) and no secondaries — the SOA
  `REFRESH`/`RETRY`/`EXPIRE`/`MINIMUM` timers are placeholders (all equal
  to the record TTL) and are not meant for replication.
- **The query's `RD` bit is not echoed** into the response, and an
  unsupported `OPCODE` is answered `REFUSED` rather than `NOTIMP`.

Negative answers (`NXDOMAIN` and `NODATA`) do carry the zone `SOA` in
their authority section, so they are negatively cacheable per
[RFC 2308][rfc2308].

[rfc1035]: https://www.rfc-editor.org/rfc/rfc1035
[rfc2308]: https://www.rfc-editor.org/rfc/rfc2308
[rfc6891]: https://www.rfc-editor.org/rfc/rfc6891
[rfc7766]: https://www.rfc-editor.org/rfc/rfc7766


License
-------

See [LICENSE](LICENSE).
