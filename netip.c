/*
 * netip.cc - a fast, echo-response DNS server
 * Copyright (c) James Hunt <james@niftylogic.com>
 *
 * netip is an authoritative, UDP-only DNS server with exactly one trick:
 * it answers an `IN A` query by reading the IPv4 address that is spelled
 * out, octet-by-octet, in the queried name.  A query for
 *
 *     anything.you.like.10.20.30.40.netip.cc
 *
 * resolves to the A record 10.20.30.40.  The four numeric labels sitting
 * immediately in front of the base domain ("netip.cc", here) ARE the
 * answer -- there is no zone file and no database.  Any labels to the
 * left of those four octets are ignored, which lets callers mint as many
 * distinct-but-predictable names as they need.
 *
 * On top of that wildcard behaviour the server handles just enough of the
 * DNS protocol to be a well-behaved authority for its zone:
 *
 *   - IN SOA  for the zone (and as the authority record for names that
 *             do not resolve);
 *   - IN NS   for the zone apex, with ns1/ns2 glue A records;
 *   - IN A    for ns1..nsN and the apex/www (fixed answers), for
 *             me.<domain> (the client's own source IP), and the magic
 *             wildcard echo for everything else;
 *   - IN AAAA answered as an empty NOERROR (there is no IPv6 echo);
 *   - IN TXT  only for ACME (_acme-challenge) names -- see the ACME
 *             section below -- everything else is REFUSED.
 *
 * The one stateful feature is ACME DNS-01 support: a holder of the shared
 * secret key can publish a _acme-challenge TXT record by *resolving* a
 * signed, self-describing A record.  See the long comment above the ACME
 * section for how that works.
 *
 * The file is laid out in sections, top to bottom:
 *   1. name_t    - DNS names in wire format, and operations on them
 *   2. acme_t    - the signed-challenge cache and its parser
 *   3. msg_t     - DNS message (datagram) assembly primitives
 *   4. reply_*   - record-type-specific response builders
 *   5. main()    - option parsing, the signing/keygen tools, socket loop
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <unistd.h>
#include <signal.h>
#include <sys/time.h>
#include <arpa/inet.h>
#include <getopt.h>
#include <time.h>
#include <assert.h>

#include "base16.h"
#include "base32.h"
#include "seal.h"

#ifndef VERSION
#define VERSION "(dev)"
#endif

#define MICROSECONDS 1000000

/* A DNS-over-UDP message is capped at 512 octets (RFC 1035); the first
   12 of those are the fixed-size header. */
#define DGRAM_MAX_SIZE    512
#define DGRAM_HEADER_SIZE 12

/* Bits within the 16-bit DNS header "flags" word.  F_REPLY is the QR bit
   (this is a response, not a query); F_AA marks us as the authoritative
   answer; F_TC marks the response as truncated (the client should retry
   over TCP); the rest are RCODE values (0 = NOERROR, 3 = NXDOMAIN, 5 =
   REFUSED). */
#define F_REPLY    0x8000
#define F_AA       0x0400
#define F_TC       0x0200
#define F_NOERROR  0x0000
#define F_NXDOMAIN 0x0003
#define F_REFUSED  0x0005

/* The canned REFUSED reply, for queries we won't service (bad packets,
   out-of-zone names, unsupported classes).  NXDOMAIN and NODATA are not
   canned here: they are built by reply_soa() so they can carry the zone
   SOA in their authority section for negative caching (RFC 2308). */
#define REPLY_REFUSED  (F_REPLY | F_REFUSED)

/* QCLASS: we only ever speak IN (the Internet class). */
#define Q_IN      0x01

/* QTYPE values we recognize, as they appear on the wire. */
#define Q_A       0x01
#define Q_AAAA    0x1c
#define Q_NS      0x02
#define Q_SOA     0x06
#define Q_TXT     0x10

/* Pack a (class, type) pair into one 32-bit value so the dispatch switch
   in main() can branch on a single key.  Class goes in the high 16 bits
   and type in the low 16 -- both QCLASS and QTYPE are 16-bit, so a narrower
   shift (e.g. <<8) would let a type >= 256 (such as CAA, type 257) collide
   with another class/type pair. */
#define Q(c,t) (((uint32_t)(c) << 16) | (uint16_t)(t))

/* (class, type) combinations the dispatch switch branches on. */
#define Q_IN_A    Q(Q_IN, Q_A)
#define Q_IN_AAAA Q(Q_IN, Q_AAAA)
#define Q_IN_NS   Q(Q_IN, Q_NS)
#define Q_IN_SOA  Q(Q_IN, Q_SOA)
#define Q_IN_TXT  Q(Q_IN, Q_TXT)

/* Sentinel returned by name_ip() when a name does not encode a valid,
   routable IPv4 address. */
#define BADIP   ((ipv4_t)(0xffffff))

/* DNS label-length octets are unsigned; cast through unsigned char so a
   length of, say, 0x80 is not sign-extended into a huge/negative value. */
#define OFFSET(c) ((unsigned char)(c))

/* errorf() always prints to stderr.  debugf()/hexdump()/pktdump() are
   only compiled in when NETIP_DEBUG is defined; otherwise they expand to
   nothing, so the hot path carries no diagnostic overhead in a release
   build.  hexdump() dumps a buffer in rows of 16, printing printable
   bytes as characters; pktdump() decodes a DNS header for inspection. */
#define errorf(...) fprintf(stderr, __VA_ARGS__)
#ifdef NETIP_DEBUG
#  define debugf(...) fprintf(stderr, __VA_ARGS__)
#  define hexdump(io,b,l) ({\
	size_t ____n; \
	for (____n = 0; ____n < (l); ____n++) { \
		if (____n && ____n % 16 == 0) \
			fprintf((io), "\n"); \
		fprintf((io), (____n > 12 && isprint((b)[____n]) || isalnum((b)[____n]) || ispunct((b)[____n]) ? " %c " : "%02x "), (unsigned char)(b)[____n]); \
	} \
	fprintf((io), "\n"); \
})
#  define pktdump(io,m) ({\
	fprintf((io), ">> %d %08x\n", ntohs((m)->id), (m)->flags); \
	fprintf((io), ">> flags [%s %s %s %s %s]\n", \
		(QR(msg) ? "QR" : "-"), (AA(msg) ? "AA" : "-"), \
		(TC(msg) ? "TC" : "-"), (RD(msg) ? "RD" : "-"), \
		(RA(msg) ? "RA" : "-")); \
	fprintf((io), ">> opcode %d\n", OPCODE(msg)); \
	fprintf((io), ">> rcode  %d\n", RCODE(msg)); \
	fprintf((io), ">> rr: %d QD, %d AN, %d NS, %d AR\n", \
		ntohs((m)->qd_count), ntohs((m)->an_count), \
		ntohs((m)->ns_count), ntohs((m)->ar_count)); \
})
#else
#  define debugf(...)
#  define hexdump(io,b,l)
#  define pktdump(io,m)
#endif

/* SOA serial (settable via --serial) and the TTL stamped on every record
   we emit.  Both are process-global so the reply builders can reach them
   without threading them through every call. */
static uint32_t SERIAL = 0;
static uint32_t TTL    = 300;

/* An IPv4 address, stored in network byte order (as it travels on the
   wire and as A-record RDATA). */
typedef uint32_t ipv4_t;

/*
 * A DNS name held in wire format.  On the wire a name is a run of
 * length-prefixed labels terminated by a zero octet, e.g. "netip.cc" is
 *
 *     \5 n e t i p \2 c c \0
 *
 * `data` holds exactly those bytes and `len` is their count (including
 * the trailing \0).  Storing names this way lets us compare and
 * suffix-match them with plain memcmp(), and splice compression pointers
 * in without reformatting.  The flexible array member means a name_t is
 * always a single heap allocation sized to the name it carries. */
typedef struct {
	ssize_t len;
	char    data[];
} name_t;

static name_t* name_parse(const char *s);
static name_t* name_extract(const char *b, size_t max);
static char*   name_string(name_t *name);
static int     name_is(name_t *name, const char *label, name_t *domain);
static int     name_eq(name_t *a, name_t *b);
static ssize_t name_search(name_t *haystack, name_t *needle);
static ipv4_t  name_ip(name_t *query, name_t *tld);

/*
 * A single DNS datagram, used for both the inbound query and the reply we
 * build in place on top of it.  The leading six uint16_t mirror the DNS
 * header exactly, so we can decode the header by memcpy()ing the first 12
 * octets of `data` over this struct (and re-encode by copying back).
 *
 * `data` is the raw datagram bytes; `len` is how many are currently
 * valid; `dend` points one past the last received byte (a bound used when
 * walking the question section). */
typedef struct {
	/* header */
	uint16_t id;
	uint16_t flags;
	uint16_t qd_count;
	uint16_t an_count;
	uint16_t ns_count;
	uint16_t ar_count;

	ssize_t  len;
	char     data[DGRAM_MAX_SIZE];
	char    *dend;
} msg_t;

#define MAX_TOKEN_BYTES  255
#define MAX_CHALLENGES  8192

/* One cached ACME challenge: a TXT value (token) to serve for `subject`
   (the _acme-challenge.<domain> name that an ACME CA will query) until the
   epoch `notafter` deadline carried in its signed setup query.  Several
   challenges may share a subject -- they stack and are all served until
   each ages out.  A slot with subject==NULL is empty. */
typedef struct {
	char          token[MAX_TOKEN_BYTES]; /* 0-terminated */
	name_t       *subject;
	unsigned long notafter;               /* epoch seconds; expiry */
} challenge_t;

/*
 * ACME state.  `enabled` is set once a --key is supplied; `key` is the
 * shared secret used to verify signed setup requests.  `cache` holds the
 * live (and recently-expired) challenges; `used` is a high-water mark of
 * how many slots have ever been touched, bounding the scans.  Expired
 * slots are reclaimed on insert, so the cache never needs a ring pointer. */
typedef struct {
	int  enabled;
	char key[crypto_secretbox_KEYBYTES];

	size_t        used; /* high-water mark of touched slots */
	challenge_t   cache[MAX_CHALLENGES];
} acme_t;

static void acme_save(acme_t *acme, name_t *query);
static void acme_set(acme_t *acme, const char *token, const char *domain, unsigned long notafter);
static void acme_free(acme_t *acme);

/*********************************************************************/

/*
 * Build a wire-format name_t from a dotted string ("netip.cc").
 *
 * The trick: we lay the string down with a leading '.' prepended
 * (".netip.cc"), then walk it from right to left counting characters
 * since the previous dot.  Each '.' we pass is overwritten with that
 * count, which turns every dot into the length prefix of the label that
 * follows it -- including the leading dot, which becomes the first
 * label's length.  The result is "\5netip\2cc\0". */
static name_t *
name_parse(const char *s)
{
	size_t len;
	char *p, c;

	len = strlen(s);
	name_t *name = calloc(1, sizeof(name_t) + 1 + len + 1);
	if (!name)
		return NULL;

	name->len = 1 + len + 1;
	memcpy(name->data + 1, s, len);
	name->data[0] = '.';

	for (c = 0, p = name->data + len; p >= name->data; p--, c++) {
		if (*p == '.') { *p-- = c; c = 0; }
	}

	return name;
}

/*
 * Pull the QNAME out of a received packet's question section.
 *
 * We first walk the labels (each a length octet followed by that many
 * bytes) to total up the name's wire length `n`, bailing out if the walk
 * ever runs past `max` -- the bytes actually received -- which guards
 * against a truncated or malicious packet.  Then we copy the raw label
 * bytes into a fresh name_t and lower-case any A-Z so that all downstream
 * comparisons can treat names case-insensitively (DNS names are).
 *
 * Note: this deliberately does NOT follow 0xc0 compression pointers.  A
 * question-section QNAME is never compressed, so there is nothing to
 * follow; a pointer byte would simply be treated as a (bogus) length. */
static name_t *
name_extract(const char *b, size_t max)
{
	size_t i, n;
	name_t *name;

	n = i = 0;
	while (i < max && b[i]) {
		n += 1 + OFFSET(b[i]);
		i += 1 + OFFSET(b[i]);
		if (i > max)
			return NULL;
	}

	name = calloc(1, sizeof(name_t) + n + 1);
	if (!name)
		return NULL;

	name->len = n + 1;
	memcpy(name->data, b, n);
	for (i = 0; i < n; i++) {
		if (*(name->data+i) >= 'A' && *(name->data+i) <= 'Z') {
			*(name->data+i) = *(name->data+i) - 'A' + 'a';
		}
	}
	return name;
}

/*
 * The inverse of name_parse(): render a wire-format name_t back to a
 * dotted string ("netip.cc") for logging and the ACME parser.
 *
 * We copy the label bytes starting one past the first length octet, then
 * walk label by label replacing each length prefix with a '.'.  The
 * returned string is heap-allocated and the caller frees it. */
static char *
name_string(name_t *name)
{
	size_t i;
	char *s;

	s = calloc(1, name->len);
	if (!s)
		return NULL;

	memcpy(s, name->data + 1, name->len - 1);
	for (i = OFFSET(name->data[0]); i < name->len && OFFSET(name->data[i+1]); i += OFFSET(name->data[i+1])+1)
		s[i] = '.';
	return s;
}

/* Exact name equality: same length and identical bytes.  (Both names are
   already lower-cased by name_extract()/name_parse().) */
static int
name_eq(name_t *a, name_t *b)
{
	return a->len == b->len
	    && memcmp(a, b, a->len) == 0;
}

/*
 * True iff `name` is exactly "<label>.<domain>" -- a single prefix label
 * in front of the base domain.  Used to recognize the reserved names
 * (ns1.<domain>, www.<domain>, me.<domain>, ...).
 *
 * domain must be a suffix of name; the first label must match `label`
 * both in length and content; and `off - 1` (the number of bytes of
 * prefix before the domain) must equal that first label's length, which
 * is only true when there is exactly one prefix label. */
static int
name_is(name_t *name, const char *label, name_t *domain)
{
	ssize_t off;

	off = name_search(name, domain);
	if (off < 0                                  /* name doesn't end in domain */
	 || OFFSET(name->data[0]) != strlen(label)   /* 1st label is too long      */
	 || OFFSET(name->data[0]) != off - 1         /* more than one prefix label */
	 || memcmp(name->data + 1, label, OFFSET(name->data[0])) != 0)
		return 0;

	return 1;
}

/*
 * Like name_is(), but only requires that the FIRST label equals `label`
 * and that `domain` is a suffix -- any number of labels may sit in
 * between.  This is what matches "_acme-challenge.<anything>.<domain>",
 * where the middle carries the encoded, signed challenge payload. */
static int
name_begins(name_t *name, const char *label, name_t *domain)
{
	ssize_t off;

	off = name_search(name, domain);
	if (off < 0                                  /* name doesn't end in domain */
	 || OFFSET(name->data[0]) != strlen(label)   /* 1st label is too long      */
	 || memcmp(name->data + 1, label, OFFSET(name->data[0])) != 0)
		return 0;

	return 1;
}

/*
 * Find `needle` as a label-aligned suffix of `haystack`, returning the
 * byte offset where it begins (0 means the two names are equal) or -1 if
 * it is not a suffix.
 *
 * We can't just scan for the bytes anywhere: the match has to fall on a
 * label boundary, so we step forward one whole label at a time and
 * memcmp() the remainder against `needle`.  This is how every "is this
 * name in our zone?" check is implemented. */
static ssize_t
name_search(name_t *haystack, name_t *needle)
{
	size_t i;
	ssize_t n;

	i = 0;
	n = haystack->len;
	while (n >= needle->len) {
		if (memcmp(haystack->data + i, needle->data, needle->len) == 0)
			return i;
		n -= OFFSET(haystack->data[i]) + 1;
		i += OFFSET(haystack->data[i]) + 1;
	}
	return -1;
}

/*
 * The magic: extract the IPv4 address encoded as the four labels
 * immediately preceding the base domain `tld`.
 *
 * First we locate `tld` within the query (`end` is where it begins).
 * Then we scan the labels left-to-right with two cursors: `i` races ahead
 * over every label up to `end`, while `a` only starts moving once we have
 * seen more than four labels.  The effect is that `a` trails `i` by
 * exactly four labels, so when the scan stops `a` points at the first of
 * the last four labels before the domain -- the start of the dotted-quad.
 *
 * We then read four numeric labels into a 32-bit value, rejecting
 * anything that isn't all digits or any octet > 255.  0xffffffff
 * (255.255.255.255) and 0.0.0.0 (caught by the !ip check at the call
 * site) are treated as invalid.  The result is returned in network byte
 * order, ready to drop straight into A-record RDATA.
 *
 * If the name has fewer than four labels before the domain, `a` ends up
 * pointing at a non-numeric label (or the domain itself) and we fall out
 * to BADIP -- which is why "x.10.0.0.netip.cc" does not resolve. */
static ipv4_t
name_ip(name_t *query, name_t *tld)
{
	size_t i, a, n;
	ssize_t end;
	ipv4_t ip;
	int octet;

	end = name_search(query, tld);
	if (end < 0)
		return BADIP;

	a = i = n = 0;
	while (i < end) {
		i += OFFSET(query->data[i]) + 1;
		if (n++ >= 4) {
			a += OFFSET(query->data[a]) + 1;
		}
	}

	ip = 0;
	for (n = 0; n < 4 && OFFSET(query->data[a]); n++, a += OFFSET(query->data[a]) + 1) {
		octet = 0;
		for (i = 0; i < OFFSET(query->data[a]); i++) {
			if (!isdigit(query->data[a + 1 + i]))
				return BADIP;
			octet = octet * 10 + query->data[a + 1 + i] - '0';
		}
		if (octet > 255)
			return BADIP;
		ip = ip << 8 | octet;
	}
	if (ip == 0xffffffff)
		return BADIP;

	return htonl(ip);
}

/*********************************************************************
 * ACME DNS-01 support
 *
 * ACME (Let's Encrypt et al.) proves you control a domain by asking you
 * to publish a TXT record at _acme-challenge.<domain> containing a token
 * it specifies.  netip has no management API -- the only way to talk to
 * it is to resolve a name.  So we let the operator *install* that TXT
 * record by resolving a specially-crafted A record that carries the
 * token, signed with a shared secret so nobody else can set it.
 *
 * The `netip --token ... --key ...` tool (see main()) emits a name shaped
 * like:
 *
 *   _acme-challenge.<base32 nonce...>._.<base32 sealed...>._.<domain>
 *
 * where <sealed> is an encrypted+authenticated blob (see seal.c) holding
 * a 40-bit expiry and the token, and <nonce> is the secretbox nonce.
 * Both are base32-encoded (DNS-safe, case-insensitive) and chopped into
 * <=63-char labels, with a lone "_" label used as a delimiter between the
 * three fields.
 *
 * When such a name is resolved as IN A, acme_save() below decodes and
 * verifies it, recovers the token and the real subject
 * (_acme-challenge.<domain>), and stashes token->subject in the cache.
 * The query still gets a normal magic A reply.  Later, when the ACME CA
 * asks for IN TXT _acme-challenge.<domain>, reply_acme() serves the
 * cached token.
 *********************************************************************/

/*
 * Reassemble one base32 field from a name that was split across DNS
 * labels.  Starting just past the first '.', copy characters up to the
 * delimiter `dlm`, dropping the '.'s that separated the labels, and
 * return the concatenated string (caller frees).  *end is set to the
 * delimiter so the caller can resume scanning after it. */
static char *
extract_delimited(char *s, char dlm, char **end)
{
	char *a, *b, *fragment;
	size_t n;

	assert(dlm != 0);

	a = strchr(s, '.'); if (!a) return NULL; a++;
	b = strchr(a, dlm); if (!b) return NULL; *(b-1) = '\0';
	if (end) *end = b;

	for (n = 0, b = a; *b; b++) {
		if (*b == '.') continue;
		n++;
	}
	fragment = malloc(n+1);
	if (!fragment) return NULL;
	for (n = 0, b = a; *b; b++) {
		if (*b == '.') continue;
		*(fragment + n) = *b;
		n++;
	}
	*(fragment + n) = '\0';
	return fragment;
}

static void
acme_save(acme_t *acme, name_t *query)
{
	/* parse a name like `_acme-challenge.$NON.CE._.$SEA.LED.x.y.z`
	   to get back $NONCE and $SEALED; returning 0 if we succeeded.
	 */

	char *token  = NULL,
	     *nonce  = NULL,
	     *sealed = NULL;
	char *s, *a, *b;
	unsigned long notafter = 0;

	a = s = name_string(query);
	debugf("acme in [%s]\n", s);

	/* extract the encoded nonce */
	nonce = extract_delimited(a, '_', &a);
	if (!nonce) goto done;
	debugf("acme nonce is [%s]\n", nonce);

	/* extract the sealed text */
	sealed = extract_delimited(a, '_', &a);
	if (!sealed) goto done;
	debugf("acme sealed payload is [%s]\n", sealed);

	/* unseal and authenticate, recovering the embedded expiry so the
	   served challenge honours the same deadline the setup query carried */
	token = unseal(nonce, sealed, strlen(sealed), acme->key, &notafter);
	if (!token) {
		debugf("invalid acme signature\n");
		goto done;
	}

	/* move past the final '_' label to get
	   to the acme domain subject */
	a++; a = strchr(a, '.'); if (!a) goto done; a++;

	/* paste "over" the token bits in the query,
	   turning '_acme-challenge.to.ke.n._.tld'
	      into '_acme-challenge.tld' */
	b = strchr(s, '.'); if (!b) goto done; b++;
	memmove(b, a, strlen(a) + 1);
	fprintf(stderr, "acme %s for %s\n", token, s);
	acme_set(acme, token, s, notafter);

done:
	free(s);
	free(token);
	free(nonce);
	free(sealed);
	return;
}

/* Write a token/subject/expiry triple into a specific cache slot,
   replacing any previous occupant. */
static inline void
acme_set_at(challenge_t *ch, const char *token, const char *domain, unsigned long notafter)
{
	free(ch->subject);
	ch->subject = name_parse(domain);
	strncpy(ch->token, token, MAX_TOKEN_BYTES);
	ch->notafter = notafter;
	debugf("acme set %p %s -> %s (until %lu)\n", (void*)ch, domain, ch->token, notafter);
}

/*
 * Record `token` as a TXT value to serve for `domain`, expiring at the
 * epoch `notafter`.  Tokens *stack*: a second challenge for the same
 * subject with a different token is stored alongside the first (so, e.g.,
 * a base domain and its wildcard can be validated at the same time), and
 * every live token is served until it ages out.  Re-signing an identical
 * (subject, token) just refreshes its deadline in place.  We reclaim an
 * empty or already-expired slot before growing the cache, and only once it
 * is genuinely full do we evict the entry nearest its own deadline. */
static void
acme_set(acme_t *acme, const char *token, const char *domain, unsigned long notafter)
{
	size_t i, slot = 0;
	int found = 0;
	name_t *q;
	time_t now = time(NULL);

	if (now < 0) now = 0;
	q = name_parse(domain);

	/* refresh an identical (subject, token) challenge in place */
	for (i = 0; i < acme->used; i++) {
		challenge_t *ch = &acme->cache[i];
		if (ch->subject && name_eq(q, ch->subject)
		 && strncmp(ch->token, token, MAX_TOKEN_BYTES) == 0) {
			ch->notafter = notafter;
			goto done;
		}
	}

	/* otherwise reclaim the first empty or expired slot in range... */
	for (i = 0; i < acme->used; i++) {
		challenge_t *ch = &acme->cache[i];
		if (!ch->subject || ch->notafter <= (unsigned long)now) {
			slot = i;
			found = 1;
			break;
		}
	}

	/* ...else grow the cache, or (if full) evict the soonest-to-expire */
	if (!found) {
		if (acme->used < MAX_CHALLENGES) {
			slot = acme->used++;
		} else {
			for (i = 1; i < acme->used; i++)
				if (acme->cache[i].notafter < acme->cache[slot].notafter)
					slot = i;
		}
	}

	acme_set_at(&acme->cache[slot], token, domain, notafter);

done:
	free(q);
}

/* Release the cached subject names at shutdown. */
static void
acme_free(acme_t *acme)
{
	size_t i;
	for (i = 0; i < acme->used; i++) {
		free(acme->cache[i].subject);
	}
}

/*********************************************************************
 * DNS message assembly
 *
 * These primitives append bytes to a msg_t as we build a reply.  msgins()
 * is the current write cursor and msgleft() the room remaining;
 * everything is clamped to DGRAM_MAX_SIZE so a reply can never overflow
 * the 512-octet buffer.  Multi-byte values must already be in network
 * byte order (callers wrap them in htons()/htonl()).
 *********************************************************************/

/* Write cursor: one past the last valid byte in the datagram. */
static inline char *
msgins(msg_t *b) { return b->data + b->len; }

/* Bytes of headroom left before we hit the 512-octet UDP limit. */
static inline size_t
msgleft(msg_t *b) { return DGRAM_MAX_SIZE - b->len; }

static inline size_t
min(size_t a, size_t b) { return a > b ? b : a; }

/* Append n bytes (truncated to whatever room is left) and advance len. */
static inline void
msgcpy(msg_t *dst, const void *src, size_t n)
{
	n = min(msgleft(dst), n);
	memcpy(msgins(dst), src, n);
	dst->len += n;
}

/* Append a single 8/16/32-bit value. */
static inline void msg8 (msg_t *dst, uint8_t  v) { msgcpy(dst, &v, sizeof(v)); }
static inline void msg16(msg_t *dst, uint16_t v) { msgcpy(dst, &v, sizeof(v)); }
static inline void msg32(msg_t *dst, uint32_t v) { msgcpy(dst, &v, sizeof(v)); }

/* Append a <character-string>: a length octet followed by the bytes.
   This is the RDATA shape of a TXT record. */
static inline void msgtxt(msg_t *dst, const char *v) {
	uint8_t l = strlen(v) % 256;
	msg8(dst, l);
	msgcpy(dst,  v, l);
}

/* Append a compression pointer (0xc000 | offset) that points back into
   this message at `off` bytes past the header.  Lets record NAMEs and
   RDATA reference the question's name instead of repeating it. */
static inline void
msgref(msg_t *m, size_t off) { msg16(m, htons(0xc000 | (DGRAM_HEADER_SIZE + off))); }

/* Append one literal label: a length octet followed by its bytes. */
static inline void
msglabel(msg_t *m, const char *name)
{
	size_t n;
	char *dst;

	dst = msgins(m);
	n = strlen(name);
	*dst++ = n;
	memcpy(dst, name, n);
	m->len += 1 + n;
}

/* Accessors that pull individual fields out of a (host-order) DNS header
   flags word: QR (query/response), OPCODE, AA (authoritative), TC
   (truncated), RD (recursion desired), RA (recursion available), and the
   4-bit RCODE. */
#define QR(h)      (((h).flags)&0x8000)
#define OPCODE(h) ((((h).flags)&0x7000) >> 12)
#define AA(h)      (((h).flags)&0x0400)
#define TC(h)      (((h).flags)&0x0200)
#define RD(h)      (((h).flags)&0x0100)
#define RA(h)      (((h).flags)&0x0080)
#define RCODE(h)   (((h).flags)&0x000f)

/*
 * Turn the message into a bare, answer-less reply with flags `f` -- used
 * for the canned REFUSED / NXDOMAIN responses.  All section counts are
 * zeroed and the datagram is truncated back to just the 12-byte header,
 * which is then flushed into the data buffer. */
static inline void
reply(msg_t *m, uint16_t f)
{
	m->flags = htons(f);
	m->qd_count = m->an_count = 0;
	m->ns_count = m->ar_count = 0;
	m->len = DGRAM_HEADER_SIZE;
	memcpy(m->data, m, DGRAM_HEADER_SIZE);
}

/* Human-readable QCLASS name for log lines (we only know IN). */
static const char *
qclass_name(uint16_t c)
{
	static const char *known[] = { NULL,
		"IN",
	};
	static int n = 1;

	if (c < 1 || c > n) {
		return "(unknown)";
	}
	return known[c];
}

/* Human-readable QTYPE name for log lines, indexed by the type number. */
static const char *
qtype_name(uint16_t t)
{
	static const char *known[] = { NULL,
		"A",
		"NS",
		"MD",
		"MF",
		"CNAME",
		"SOA",
		"MB",
		"MG",
		"MR",
		"NULL",
		"WKS",
		"PTR",
		"HINFO",
		"MINFO",
		"MX",
		"TXT",
	};
	static int n = 16;

	if (t < 1 || t > n) {
		return "(unknown)";
	}
	return known[t];
}

/* Parse a bare decimal count of seconds (for --fresh), returning 0 on any
   non-digit so the caller can reject it. */
static unsigned long
seconds_parse(const char *s)
{
	unsigned long n = 0;

	for (; *s; s++) {
		switch (*s) {
		default: return 0;
		case '0': case '1': case '2': case '3': case '4':
		case '5': case '6': case '7': case '8': case '9':
			n = (n * 10) + (*s - '0');
			break;
		}
	}

	return n;
}

/* Parse a dotted-quad into a network-order ipv4_t, defaulting an empty
   string to 127.0.0.1; returns 0 on malformed input. */
static ipv4_t
ip_parse(const char *ip)
{
	struct sockaddr_in ipv4;

	if (!ip || !*ip) {
		ip = "127.0.0.1";
	}
	if (!inet_pton(AF_INET, ip, &ipv4.sin_addr.s_addr)) {
		return 0;
	}
	return ipv4.sin_addr.s_addr;
}

/*
 * Parse the SOA serial from --serial.  The special value "-" means "use
 * the current epoch timestamp", which is the default and gives a serial
 * that increases on every restart.  Otherwise it must be a non-negative
 * decimal integer; anything else yields 0 (which main() treats as fatal). */
static uint32_t
serial_parse(const char *s)
{
	long q;
	char *end = NULL;

	if (*s == '-' && !*(s+1)) {
		time_t t = time(NULL);
		return t < 0 ? 0 : t;
	}

	q = strtol(s, &end, 10);
	return (end && *end) || q < 0 ? 0 : q;
}

/* Create the UDP socket, set SO_REUSEADDR, and bind it to ip:port.
   Returns the file descriptor, or -1 on failure. */
static int
listen_on(ipv4_t ip, int port)
{
	int rc, fd, val;
	struct sockaddr_in ipv4;

	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0) {
		errorf("failed to create a socket: %s (error %d)\n",
			strerror(errno), errno);
		return -1;
	}

	val = 1;
	rc = setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &val, sizeof(val));
	if (rc != 0) {
		errorf("unable to set SO_REUSEADDR on listening socket: %s (error %d)\n",
			strerror(errno), errno);
		/* no point in failing; just keep going */
	}

	ipv4.sin_family      = AF_INET;
	ipv4.sin_port        = htons(port);
	ipv4.sin_addr.s_addr = ip;

	rc = bind(fd, (struct sockaddr*)&ipv4, sizeof(ipv4));
	if (rc != 0) {
		errorf("unable to bind listening socket: %s (error %d)\n",
			strerror(errno), errno);
		close(fd);
		return -1;
	}

	return fd;
}

/* Split a "host" or "host:port" bind string into *ip and *port (port
   defaults to 53), validating both.  Returns 0 on success, -1 otherwise. */
static int
bind_parse(const char *addr, ipv4_t *ip, int *port)
{
	char *p, *end, *host;
	long _port;

	errno = EINVAL;
	*port = 53;

	host = strdup(addr);
	p = strchr(host, ':');
	if (p) {
		*p++ = '\0';
		if (!p) {
			/* invalid 'host:' format (no port, colon present) */
			free(host);
			return -1;
		}

		_port = strtol(p, &end, 10);
		if ((end && *end) || _port < 1 || _port > 65535) {
			free(host);
			return -1;
		}
		*port = _port;
	}

	*ip = ip_parse(host);
	free(host);
	return *ip && *ip != 0xffffffff ? 0 : -1;
}

/*
 * Begin a positive reply that echoes the question back.  We set the QR
 * (reply) bit plus flags `f` and QDCOUNT=1, then advance len past the
 * question section -- walking the QNAME labels to the terminating zero
 * octet and skipping the trailing 5 bytes (00 QTYPE QCLASS).  Answer
 * records are then appended after this point by the reply_* builders. */
static void
msg_prep_reply(msg_t *m, uint16_t f)
{
	m->flags = htons(F_REPLY | f);
	m->qd_count = htons(1);
	m->an_count = m->ns_count = m->ar_count = 0;
	for (m->len = DGRAM_HEADER_SIZE; OFFSET(m->data[m->len]) != 0; m->len++)
		;
	m->len += 5; /* 00 [qclass] [qtype] */
}

/* Flush the in-struct header fields (id, flags, counts) back into the
   datagram's first 12 bytes before it is sent. */
static inline void
msg_commit(msg_t *m)
{
	memcpy(m->data, m, DGRAM_HEADER_SIZE);
}

/* Wire length of a single-label name: a length octet plus its bytes. */
#define namelen(s) (1 + strlen(s))

/*********************************************************************
 * Reply builders -- one per record type we serve.  Each one starts the
 * reply with msg_prep_reply(), sets the section counts, commits the
 * header, and then appends the record's RDATA, bailing with -1 if it
 * would exceed the 512-octet datagram.
 *********************************************************************/

/*
 * Build a truncated (TC=1) reply: just the header and the echoed
 * question, with no records.  Used when a full answer would not fit in
 * the 512-octet UDP limit; TC signals the client to retry over TCP.
 * (netip does not serve TCP, but signalling TC is still correct and far
 * better than silently dropping the query.) */
static void
reply_truncated(msg_t *m)
{
	msg_prep_reply(m, F_AA | F_TC);
	msg_commit(m);
}

/*
 * Emit the zone SOA record, serving three roles depending on the caller:
 *
 *   authority=0, rcode=F_NOERROR  -> a direct IN SOA answer (answer section)
 *   authority=1, rcode=F_NOERROR  -> a NODATA reply (SOA in authority)
 *   authority=1, rcode=F_NXDOMAIN -> an NXDOMAIN reply (SOA in authority)
 *
 * Putting the SOA in the authority section of negative answers is what
 * lets resolvers negatively cache them (RFC 2308).  MNAME/RNAME
 * (ns1/hostmaster) and the zone apex are written as compression pointers
 * back to the queried name.  If the query is not within our zone we are
 * not authoritative, so we REFUSE instead. */
static int
reply_soa(msg_t *m, name_t *query, name_t *tld, int authority, uint16_t rcode)
{
	ssize_t off;
	uint16_t rdlength;
	uint32_t serial = htonl(SERIAL);
	uint32_t ttl    = htonl(TTL);

	off = name_search(query, tld);
	if (off < 0) {
		debugf("did not find base domain as suffix of query; refusing\n");
		reply(m, REPLY_REFUSED);
		return 0;
	}

	msg_prep_reply(m, F_AA | rcode);
	if (authority) {
		m->ns_count = htons(1);
	} else {
		m->an_count = htons(1);
	}
	msg_commit(m);

	rdlength = namelen("ns1")        + 2     /* MNAME   */
	         + namelen("hostmaster") + 2     /* RNAME   */
	         + sizeof(serial)                /* SERIAL  */
	         + sizeof(ttl)                   /* REFRESH */
	         + sizeof(ttl)                   /* RETRY   */
	         + sizeof(ttl)                   /* EXPIRE  */
	         + sizeof(ttl);                  /* MINIMUM */

	if (rdlength + m->len > DGRAM_MAX_SIZE)
		return -1;
	rdlength = htons(rdlength);

	msgref(m, off);         /* NAME       */
	msg16(m, htons(Q_SOA)); /* TYPE       */
	msg16(m, htons(Q_IN));  /* CLASS      */

	msg32(m, ttl);          /* TTL        */
	msg16(m, rdlength);     /* RDLENGTH   */
	                        /* RDATA      */
	msglabel(m, "ns1");        /* MNAME   */
	msgref(m, off);
	msglabel(m, "hostmaster"); /*  RNAME  */
	msgref(m, off);
	msg32(m, serial);          /* SERIAL  */
	msg32(m, ttl);             /* REFRESH */
	msg32(m, ttl);             /* RETRY   */
	msg32(m, ttl);             /* EXPIRE  */
	msg32(m, ttl);             /* MINIMUM */
	return 0;
}

/*
 * Emit the zone's NS records.  This only makes sense at the apex, so a
 * query for a sub-name (off != 0) is answered with an SOA authority
 * record instead.  At the apex we advertise exactly `n` nameservers
 * (ns1..nsN, one per configured --ns address) in the answer section, each
 * with its own glue A record in the additional section: nsK resolves to
 * ns[K-1].  `n` is bounded by MAX_FIXED_ANSWER (8), so the label always
 * fits "nsN" with a single-digit N.
 *
 * Every record's owner NAME, and each NS record's NSDNAME, is written as
 * a compression pointer back to the apex at `off`, keeping the datagram
 * small; we bail with -1 if a record would still overflow it. */
static int
reply_ns(msg_t *m, name_t *query, name_t *tld, ipv4_t *ns, int n)
{
	ssize_t off;
	uint16_t rdlength;
	uint32_t ttl = htonl(TTL);
	int i;
	char label[4] = "ns0"; /* label[2] is overwritten with '1'..'8' */

	off = name_search(query, tld);
	if (off < 0) {
		debugf("did not find base domain as suffix of query; refusing\n");
		reply(m, REPLY_REFUSED);
		return 0;
	}

	if (off != 0)
		return reply_soa(m, query, tld, 1, F_NOERROR);

	msg_prep_reply(m, F_AA);
	m->an_count = htons(n);
	m->ar_count = htons(n);
	msg_commit(m);

	/*************************** NAMESERVER RECORDS */
	/* NSDNAME is the literal label "nsK" (namelen) plus a 2-byte pointer
	   back to the apex; the fixed fields are TYPE+CLASS+TTL+RDLENGTH and
	   the NAME is itself a 2-byte pointer. */
	rdlength = namelen("ns1") + 2;
	for (i = 0; i < n; i++) {
		if (2 + 2 + 2 + 4 + 2 + rdlength + m->len > DGRAM_MAX_SIZE)
			return -1;
		label[2] = '1' + i;

		/* IN NS nsK */
		msgref(m, off);             /* NAME      */
		msg16(m, htons(Q_NS));      /* TYPE      */
		msg16(m, htons(Q_IN));      /* CLASS     */
		msg32(m, ttl);              /* TTL       */
		msg16(m, htons(rdlength));  /* RDLENGTH  */
		                            /* RDATA     */
		msglabel(m, label);            /* NSDNAME */
		msgref(m, off);
	}

	/****************************** ADDRESS (glue) RECORDS */
	for (i = 0; i < n; i++) {
		/* NAME here is the literal label "nsK" + a 2-byte pointer, then
		   the fixed fields and a 4-byte address as RDATA. */
		if ((namelen("ns1") + 2) + 2 + 2 + 4 + 2 + sizeof(ipv4_t) + m->len > DGRAM_MAX_SIZE)
			return -1;
		label[2] = '1' + i;

		/* IN A nsK */
		msglabel(m, label);             /* NAME     */
		msgref(m, off);
		msg16(m, htons(Q_A));           /* TYPE     */
		msg16(m, htons(Q_IN));          /* CLASS    */
		msg32(m, ttl);                  /* TTL      */
		msg16(m, htons(sizeof(ipv4_t)));/* RDLENGTH */
		msg32(m, ns[i]);                /* ADDRESS  */
	}

	return 0;
}

/*
 * Answer an IN AAAA query.  netip only speaks IPv4, so an in-zone name
 * has no AAAA data: we return NODATA (NOERROR, no answers) with the zone
 * SOA in the authority section so the empty result is negatively
 * cacheable, rather than a bare empty answer.  Out-of-zone names are
 * REFUSED by reply_soa(). */
static int
reply_aaaa(msg_t *m, name_t *query, name_t *tld)
{
	return reply_soa(m, query, tld, 1, F_NOERROR);
}

/*
 * Answer an IN A query with a single address.  The record's NAME is a
 * compression pointer to offset 0 (the question's own name), and the
 * 4-byte `ip` (already network order) is the RDATA. */
static int
reply_a(msg_t *m, ipv4_t ip)
{
	uint16_t rdlength;
	uint32_t ttl = htonl(TTL);

	msg_prep_reply(m, F_AA);
	m->qd_count = htons(1);
	m->an_count = htons(1);
	msg_commit(m);

	rdlength = sizeof(ip); /* ADDRESS */

	if (rdlength + m->len > DGRAM_MAX_SIZE)
		return -1;
	rdlength = htons(rdlength);

	/* IN A <query> */
	msgref(m, 0);           /* NAME       */
	msg16(m, htons(Q_A));   /* TYPE       */
	msg16(m, htons(Q_IN));  /* CLASS      */

	msg32(m, ttl);          /* TTL        */
	msg16(m, rdlength);     /* RDLENGTH   */
	                        /* RDATA      */
	msg32(m, ip);              /* ADDRESS */

	return 0;
}

/*
 * Answer an IN TXT _acme-challenge query from the challenge cache.  Every
 * live (unexpired) token stored for the queried subject is served, each as
 * its own TXT record stacked in the answer section, so several
 * concurrently-signed challenges (e.g. a base domain and its wildcard)
 * coexist until each ages out at its own deadline.  The RRset TTL is capped
 * at the soonest of those deadlines so caching resolvers never hold the set
 * past the point the server would.  No live token yields an authoritative,
 * negatively-cacheable NXDOMAIN (SOA in the authority section).  If the
 * stacked records would overflow the 512-octet datagram we serve what fits
 * and set TC so the client knows to retry over TCP. */
static int
reply_acme(msg_t *m, acme_t *acme, name_t *query, name_t *tld)
{
	size_t i;
	time_t now = time(NULL);
	unsigned long soonest = 0;
	uint32_t ttl;
	uint16_t rdlength, count = 0;

	if (now < 0) now = 0;

	/* First pass: find the earliest deadline among live matches (and thus
	   whether there is anything to serve at all). */
	for (i = 0; i < acme->used; i++) {
		challenge_t *ch = &acme->cache[i];
		if (!ch->subject || ch->notafter <= (unsigned long)now) continue;
		if (!name_eq(query, ch->subject)) continue;
		if (soonest == 0 || ch->notafter < soonest) soonest = ch->notafter;
	}

	if (soonest == 0)
		return reply_soa(m, query, tld, 1, F_NXDOMAIN);

	/* Cap the RRset TTL at the soonest token's remaining lifetime, but
	   never above the zone default nor below 1 second. */
	{
		unsigned long rem = soonest - (unsigned long)now;
		if (rem > TTL) rem = TTL;
		if (rem < 1)   rem = 1;
		ttl = htonl(rem);
	}

	msg_prep_reply(m, F_AA);
	m->qd_count = htons(1);
	msg_commit(m);

	/* Second pass: emit one TXT record per live match, stopping (with TC)
	   if another record would not fit in the datagram. */
	for (i = 0; i < acme->used; i++) {
		challenge_t *ch = &acme->cache[i];
		if (!ch->subject || ch->notafter <= (unsigned long)now) continue;
		if (!name_eq(query, ch->subject)) continue;

		rdlength = strlen(ch->token) + 1; /* len octet + text */
		/* per-record overhead: NAME ptr(2)+TYPE(2)+CLASS(2)+TTL(4)+RDLENGTH(2) */
		if (m->len + 12 + rdlength > DGRAM_MAX_SIZE) {
			m->flags |= htons(F_TC);
			break;
		}

		msgref(m, 0);               /* NAME      */
		msg16(m, htons(Q_TXT));     /* TYPE      */
		msg16(m, htons(Q_IN));      /* CLASS     */
		msg32(m, ttl);              /* TTL       */
		msg16(m, htons(rdlength));  /* RDLENGTH  */
		msgtxt(m, ch->token);       /* RDATA     */
		count++;
	}

	m->an_count = htons(count);
	msg_commit(m);
	return 0;
}

/*
 * The wildcard echo: decode the IPv4 address embedded in the name and
 * answer with it as an A record.  An in-zone name that doesn't encode a
 * valid address gets an authoritative NXDOMAIN (with SOA); reply_soa()
 * downgrades to REFUSED for a name outside our zone. */
static int
reply_magic_a(msg_t *m, name_t *query, name_t *tld)
{
	ipv4_t ip;

	ip = name_ip(query, tld);
	if (!ip || ip == BADIP) {
		debugf("failed to extract IPv4 address from query; replying NXDOMAIN\n");
		return reply_soa(m, query, tld, 1, F_NXDOMAIN);
	}

	return reply_a(m, ip);
}

/* SIGINT/SIGTERM set this flag; the main loop notices it (its blocking
   recvfrom() is interrupted because the handlers are installed without
   SA_RESTART) and breaks out to shut down cleanly. */
static int DO_SHUTDOWN = 0;
void trigger_shutdown(int sig)
{
	DO_SHUTDOWN = 1;
}

/* Install trigger_shutdown() for SIGTERM and SIGINT, deliberately WITHOUT
   SA_RESTART so a signal interrupts the blocking recvfrom() rather than
   silently resuming it. */
static int
install_signal_handlers()
{
	struct sigaction sa, old;
	int rc;

	memset(&sa, 0, sizeof(sa)); /* specifically, clear SA_RESTART */
	sa.sa_handler = trigger_shutdown;

	rc = sigaction(SIGTERM, &sa, &old);
	if (rc != 0) return -1;

	rc = sigaction(SIGINT, &sa, &old);
	if (rc != 0) return -1;

	return 0;
}


/*
 * Three build flavours share this one source file:
 *   - the normal server;
 *   - FUZZ (make fuzzy): reads a single datagram from stdin for afl-fuzz,
 *     so "skip this query" means return from main() rather than loop; and
 *   - TESTER (make tester): a real server that exits after --max queries,
 *     for valgrind leak-checking.
 * NEXT abstracts "give up on the current query": continue the loop in a
 * server build, return in the one-shot FUZZ build. */
#ifdef FUZZ
#  define NEXT return 1
#else
#  define NEXT continue
#endif

/* Upper bound on fixed -a / -n answers that can be round-robined. */
#define MAX_FIXED_ANSWER 8

int main(int argc, char **argv)
{
	int rc;

	int fd;
	struct sockaddr_in peer;
	socklen_t len;
	char peer_ip[INET6_ADDRSTRLEN];

	ssize_t n;
	msg_t msg;

	char *domain = NULL,
	     *bind   = NULL,
	     *keyhex = NULL,
	     *token  = NULL;
	unsigned long fresh;
	char *optarg_n;

	name_t *tld   = NULL; /* top-level domain */
	name_t *query = NULL;

	char *name = NULL;
	uint16_t qtype, qclass, v;
	ipv4_t ip, hostip,
	       a_replies[MAX_FIXED_ANSWER],
	       ns_replies[MAX_FIXED_ANSWER];
	int port, a_idx = 0, ns_idx = 0,
	    a_reply = 0;
#ifdef TESTER
	int test_max = 0;
#endif

	/* The challenge cache is a ~2MB fixed table; keep it out of main()'s
	   stack frame (a 2MB+ frame risks overflow on small thread stacks and
	   trips valgrind's stack-bounds heuristics) by giving it static storage.
	   There is only ever one server instance, so a single table is fine. */
	static acme_t acme;

	struct timeval start, end;

	struct option long_opts[] = {
		{ "help",           no_argument, 0, 'h' },
		{ "version",        no_argument, 0, 'v' },
		{ "bind",     required_argument, 0, 'b' },
		{ "ns",       required_argument, 0, 'n' },
		{ "domain",   required_argument, 0, 'd' },
		{ "serial",   required_argument, 0, 's' },
		{ "key",      required_argument, 0, 'k' },
		{ "token",    required_argument, 0, 't' },
		{ "fresh",    required_argument, 0, 'f' },
		{ "keygen",         no_argument, 0, 'K' },
#ifdef TESTER
		{ "max",      required_argument, 0, 257 },
#endif
		{ 0, 0, 0, 0 },
	};

	/* initialize memory */
	memset(&acme, 0, sizeof(acme));

	/* Establish defaults, then let getopt override them below.  The
	   default SERIAL is the current epoch (via the "-" special case), the
	   zone is netip.cc, and we bind the loopback DNS port. */
	SERIAL = serial_parse("-");
	domain = strdup("netip.cc");
	bind   = strdup("127.0.0.1:53");
	port   = 53;
	fresh  = 30;
	for (;;) {
		int c = getopt_long(argc, argv, "hvb:a:n:r:d:s:k:t:f:K", long_opts, NULL);
		if (c == -1) break;

		switch (c) {
		case '?':
		case 'h':
			printf("netip " VERSION " - a fast, echo-response DNS server\n"
			       "Copyright (c) James Hunt <james@niftylogic.com>\n"
#ifdef TESTER
			       "\n"
			       "WARNING - this build of netip was made for testing purposes,\n"
			       "          so it may not be as performant as you would like,\n"
			       "          and it just might feature interesting short-circuit\n"
			       "          functionality not suitable for production use.\n"
#endif
#ifdef FUZZ
			       "\n"
			       "WARNING - this build of netip was made for afl-fuzz testing,\n"
			       "          so it may not be as performant as you would like.\n"
#endif
			       "\n"
			       "USAGE: %s [-b host:port] [-d base.tld]\n"
			       "\n"
			       "OPTIONS:\n"
			       "\n"
			       "  -h, --help     Show the help screen\n"
			       "  -v, --version  Show version information\n"
			       "\n"
			       "Key Generation Options:\n\n"
			       "  -K, --keygen   Generate a random key, hex-encode it,\n"
			       "                 print it to standard output, then exit.\n"
			       "\n"
			       "Token Signing Options:\n\n"
			       "  -t, --token    An ACME challenge token to encode, with the\n"
			       "                 given key.  If this option is specified, netip\n"
			       "                 prints the full A record prefix, suffixed with\n"
			       "                 the --domain value, and then exits.\n"
			       "  -f, --fresh    How long (in seconds) should the query be valid?\n"
			       "                 Also bounds how long the published TXT is served;\n"
			       "                 the challenge ages out at the same deadline.\n"
			       "                 Only makes sense with --token set.\n"
			       "                 (defaults to 30)\n"
			       "\n"
			       "DNS Name Server Options:\n\n"
			       "  -b, --bind     Host IP address and port to bind (UDP)\n"
			       "                 (defaults to 127.0.0.1:53)\n"
			       "  -a             IP address(es) for answering IN A queries\n"
			       "  -n, --ns       IP address(es) for answering IN NS queries\n"
			       "  -d, --domain   Toplevel domain to resolve for\n"
			       "                 (defaults to netip.cc)\n"
			       "  -s, --serial   Set the SOA zone serial.  If set to '-',\n"
			       "                 the current epoch timestamp is used (default)\n"
			       "  -k, --key      Private key (hex-encoded) for validating\n"
			       "                 ACME challenge setup requests.\n"
#ifdef TESTER
			       "  --max N        Maximum number of queries to field before\n"
			       "                 exiting (for TESTING PURPOSES only)\n"
#endif
			       "\n"
			       "netip does not daemonize; if you want to run it in the\n"
			       "background, you will need to arrange something yourself.\n"
			       "\n"
			       "Error and warning messages will be printed to standard\n"
			       "error; statistics will go to standard output.\n"
			       "\n", argv[0]);
			return 0;

		case 'v':
			printf("netip " VERSION " - a fast, echo-response DNS server\n"
			       "Copyright (c) James Hunt <james@niftylogic.com>\n");
			return 0;

		case 'b':
			free(bind);
			bind = strdup(optarg);
			break;

		case 'a':
			ip = ip_parse(optarg);
			if (!ip) {
				errorf("invalid -a (IN A) answer '%s'\n", optarg);
				return 1;
			}
			if (a_idx >= MAX_FIXED_ANSWER) {
				errorf("too many -a (IN A) answers specified (max: %d)\n", MAX_FIXED_ANSWER);
				return 1;
			}
			a_replies[a_idx++] = ip;
			break;

		case 'n':
			ip = ip_parse(optarg);
			if (!ip) {
				errorf("invalid -n (IN NS) answer '%s'\n", optarg);
				return 1;
			}
			if (ns_idx >= MAX_FIXED_ANSWER) {
				errorf("too many -n (IN NS) answers specified (max: %d)\n", MAX_FIXED_ANSWER);
				return 1;
			}
			ns_replies[ns_idx++] = ip;
			break;

		case 'd':
			free(domain);
			domain = strdup(optarg);
			break;

		case 's':
			SERIAL = serial_parse(optarg);
			break;

		case 'k':
			free(keyhex);
			keyhex = strdup(optarg);
			break;

		case 't':
			free(token);
			token = strdup(optarg);
			break;

		case 'f':
			fresh = seconds_parse(optarg);
			if (fresh == 0) {
				errorf("invalid --fresh value '%s'; not a positive integer\n", optarg);
				return 1;
			}
			break;

		case 'K':
			/* keygen tool: print a fresh random hex key and exit.  Use
			   its output as the --key for both the server and the
			   --token signer. */
			fprintf(stdout, "%s\n", seal_keygen());
			return 0;

#ifdef TESTER
		case 257: /* --max */
			test_max = atoi(optarg);
			break;
#endif
		}
	}

	/* If a --key was given, validate that it is exactly the right number
	   of hex digits, normalize it to lower-case, decode it into the raw
	   secretbox key, and mark ACME handling enabled. */
	if (keyhex) {
		size_t i, n;
		n = strlen(keyhex);
		if (n < b16elen(crypto_secretbox_KEYBYTES)) {
			fprintf(stderr, "invalid --key: too short (must be exactly %li octets; got %li)\n", b16elen(crypto_secretbox_KEYBYTES), n);
			return 1;
		}
		if (n > b16elen(crypto_secretbox_KEYBYTES)) {
			fprintf(stderr, "invalid --key: too long (must be exactly %li octets; got %li)\n", b16elen(crypto_secretbox_KEYBYTES), n);
			return 1;
		}
		for (i = 0; i < n; i++) {
			switch (keyhex[i]) {
			case '0': case '1': case '2': case '3': case '4':
			case '5': case '6': case '7': case '8': case '9':
			case 'a': case 'b': case 'c': case 'd': case 'e': case 'f':
				continue;
			case 'A': case 'B': case 'C': case 'D': case 'E': case 'F':
				keyhex[i] = keyhex[i] - 'A' + 'a';
				break;
			default:
				fprintf(stderr, "invalid --key: must only contain hexadecimal digits (0-9, a-f)\n");
				return 1;
			}
		}
		/* decode the key */
		b16d(acme.key, keyhex, n);
		acme.enabled = 1;
	}

	/*
	 * Token-signing tool (--token): seal the token with a freshness
	 * deadline of now + --fresh seconds, then print the full setup name
	 *
	 *   _acme-challenge.<nonce labels>._.<sealed labels>._.<domain>
	 *
	 * splitting both base32 blobs into <=63-char DNS labels.  Resolving
	 * this name as IN A is what installs the challenge on a running
	 * server; this mode just prints it and exits.
	 */
	if (token) {
		if (!keyhex) {
			fprintf(stderr, "you must specify a --key if you want to use --token.\n");
			return 1;
		}

		char *nonce, *sealed;
		size_t i;
		rc = seal(&nonce, &sealed, time(NULL) + fresh, token, strlen(token), acme.key);
		if (rc < 0) {
			errorf("failed to generate signed ACME setup query.\n");
			return 2;
		}
		fprintf(stdout, "_acme-challenge.");
		for (i = 0; i < ENCODED_NONCE_LEN; i += 63) {
			if (ENCODED_NONCE_LEN - i > 63) fprintf(stdout, "%.*s.", 63,                           nonce+i);
			else                            fprintf(stdout, "%.*s",  (int)(ENCODED_NONCE_LEN - i), nonce+i);
		}
		fprintf(stdout, "._.");
		for (i = 0; i < rc; i += 63) {
			if (rc - i > 63) fprintf(stdout, "%.*s.", 63,            sealed+i);
			else             fprintf(stdout, "%.*s",  (int)(rc - i), sealed+i);
		}
		fprintf(stdout, "._.%s\n", domain);
		return 0;
	}

	/* From here on we are starting the actual server.  Resolve the bind
	   address and pre-parse the base domain into wire format once, so the
	   per-query suffix matching is a cheap memcmp(). */
	rc = bind_parse(bind, &hostip, &port);
	if (rc != 0) {
		errorf("invalid --bind address '%s'\n", optarg);
		return 1;
	}

	tld = name_parse(domain);
	printf("netip.cc v" VERSION " starting up on [udp] %s, serving '%s'...\n", bind, domain);

	/* If no explicit -a / -n answers were given, fall back to the bind
	   address for both the apex/www A answer and the NS A answers. */
	if (!a_idx) {
		a_replies[a_idx++] = hostip;
	}
	printf("loading %d answer(s) for IN A www.%s queries\n", a_idx, domain);

	if (!ns_idx) {
		ns_replies[ns_idx++] = hostip;
	}
	printf("loading %d answer(s) for IN NS %s queries\n", ns_idx, domain);

	if (!SERIAL) {
		errorf("unable to automatically determine SOA serial: %s (error %d)\n",
			strerror(errno), errno);
		return 1;
	}
	rc = install_signal_handlers();
	if (rc != 0) {
		errorf("failed to install signal handlers: %s (error %d)\n",
			strerror(errno), errno);
		return 1;
	}

#ifdef FUZZ
	fd = fileno(stdin);
#else
	fd = listen_on(hostip, port);
	if (fd < 0) {
		return 1;
	}
#endif

	/* clean up unused memory */
	free(domain);
	free(bind);
	free(keyhex);

	/*
	 * The server loop: receive one datagram, parse it, dispatch on the
	 * (class, type) of the single question, build the reply in place, and
	 * send it back.  A TESTER build stops after --max iterations; a
	 * normal build runs until a signal sets DO_SHUTDOWN.
	 */
#ifdef TESTER
	while (test_max-- > 0) {
#else
	for (;;) {
#endif
		qtype  = 0;
		qclass = 0;

#ifndef FUZZ
		len = sizeof(peer);
		debugf("waiting to receive up to %d bytes on fd %d\n", DGRAM_MAX_SIZE, fd);
		msg.len = recvfrom(fd, msg.data, DGRAM_MAX_SIZE,
			MSG_WAITALL, (struct sockaddr*)&peer, &len);
		if (msg.len < 0) {
			if (DO_SHUTDOWN) break;
			errorf("failed to recvfrom() client: %s (error %d)\n",
				strerror(errno), errno);
			NEXT;
		}

		rc = gettimeofday(&start, NULL);
		if (rc != 0) {
			errorf("unexpected error encountered during gettimeofday(start): %s (error %d)\n",
				strerror(errno), errno);
			memset(&start, 0, sizeof(start));
		}

		if (inet_ntop(AF_INET, &peer.sin_addr.s_addr, peer_ip, INET6_ADDRSTRLEN)) {
			debugf("received query from %s:%d\n", peer_ip, ntohs(peer.sin_port));
		} else {
			errorf("received query from unknown client (%s, error %d)\n",
				strerror(errno), errno);
		}
#else
		msg.len = read(fd, msg.data, DGRAM_MAX_SIZE);
		if (msg.len < 0) {
			if (DO_SHUTDOWN) break;
			errorf("failed to read from fd %d: %s (error %d)\n",
				fd, strerror(errno), errno);
			NEXT;
		}
#endif

		hexdump(stderr, msg.data, msg.len);

		/* A datagram shorter than the fixed header can't be a query. */
		if (msg.len < DGRAM_HEADER_SIZE) {
			debugf("short packet of %li octets received; ignoring\n", msg.len);
			NEXT;
		}
		/* Decode the header: remember the end of the received bytes, copy
		   the first 12 octets over our struct's header fields, and bring
		   the flags word into host byte order. */
		msg.dend = &msg.data[0] + msg.len;
		memcpy(&msg, msg.data, DGRAM_HEADER_SIZE);
		msg.flags = ntohs(msg.flags);

		pktdump(stderr, &msg);

		/* Reject anything that isn't a plain standard query: a response
		   (QR), an authoritative/truncated/recursion-available flag we'd
		   never see on a query, or a non-zero OPCODE. */
		if (QR(msg) || AA(msg) || TC(msg) || RA(msg) || OPCODE(msg)) {
			debugf("malformed query packet; refusing\n");
			reply(&msg, REPLY_REFUSED);
			goto reply;
		}
		/* We only handle exactly one question per packet. */
		if (ntohs(msg.qd_count) != 1) {
			debugf("malformed query packet (QD_COUNT != 1); refusing\n");
			reply(&msg, REPLY_REFUSED);
			goto reply;
		}

		/* Pull the QNAME out of the question section (bounded by the
		   received length), then make sure the QTYPE/QCLASS that follow
		   it are actually present before reading them. */
		query = name_extract(msg.data + DGRAM_HEADER_SIZE, msg.len - DGRAM_HEADER_SIZE);
		if (!query) {
			debugf("unable to extract QNAME; refusing\n");
			reply(&msg, REPLY_REFUSED);
			goto reply;
		}
		if (DGRAM_HEADER_SIZE + query->len + 4 > msg.len) {
			debugf("query is too short; refusing\n");
			reply(&msg, REPLY_REFUSED);
			goto reply;
		}
		memcpy(&qtype,  msg.data + DGRAM_HEADER_SIZE + query->len,     sizeof(qtype));  qtype  = ntohs(qtype);
		memcpy(&qclass, msg.data + DGRAM_HEADER_SIZE + query->len + 2, sizeof(qclass)); qclass = ntohs(qclass);

		fprintf(stderr, "qtype = %04x %04x\n", qtype, qclass);
		name = name_string(query);
		fprintf(stderr, "recv %s %s %s from peer %s:%d\n", qclass_name(qclass), qtype_name(qtype), name, peer_ip, ntohs(peer.sin_port));
		/* Dispatch on the combined (class, type).  Anything not handled
		   here falls through to the REFUSED default at the bottom. */
		switch (Q(qclass, qtype)) {
		case Q_IN_SOA:
			debugf("replying to IN SOA query\n");
			rc = reply_soa(&msg, query, tld, 0, F_NOERROR);
			if (rc != 0) reply_truncated(&msg);
			goto reply;

		case Q_IN_NS:
			debugf("replying to IN NS query\n");
			rc = reply_ns(&msg, query, tld, ns_replies, ns_idx);
			if (rc != 0) reply_truncated(&msg);
			goto reply;

		case Q_IN_A:
			/*
			 * The IN A path, in priority order:
			 *   ns1..nsN.<domain>  -> the corresponding fixed NS address
			 *   me.<domain>        -> the client's own source IP
			 *   _acme-challenge... -> install the signed challenge, then
			 *                         still answer with a magic A record
			 *   www.<domain>/apex  -> the fixed (round-robined) A answer
			 *   everything else    -> the wildcard IP echo
			 */
			debugf("replying to IN A query\n");
			if (ns_idx >= 1 && name_is(query, "ns1", tld)) {
				rc = reply_a(&msg, ns_replies[0]);

			} else if (ns_idx >= 2 && name_is(query, "ns2", tld)) {
				rc = reply_a(&msg, ns_replies[1]);

			} else if (ns_idx >= 3 && name_is(query, "ns3", tld)) {
				rc = reply_a(&msg, ns_replies[2]);

			} else if (ns_idx >= 4 && name_is(query, "ns4", tld)) {
				rc = reply_a(&msg, ns_replies[3]);

			} else if (ns_idx >= 5 && name_is(query, "ns5", tld)) {
				rc = reply_a(&msg, ns_replies[4]);

			} else if (ns_idx >= 6 && name_is(query, "ns6", tld)) {
				rc = reply_a(&msg, ns_replies[5]);

			} else if (ns_idx >= 7 && name_is(query, "ns7", tld)) {
				rc = reply_a(&msg, ns_replies[6]);

			} else if (ns_idx >= 8 && name_is(query, "ns8", tld)) {
				rc = reply_a(&msg, ns_replies[7]);

			} else if (name_is(query, "me", tld)) {
				rc = reply_a(&msg, peer.sin_addr.s_addr);

			} else if (acme.enabled && name_begins(query, "_acme-challenge", tld)) {
				acme_save(&acme, query);
				/* still reply magically */
				rc = reply_magic_a(&msg, query, tld);

			} else if (name_is(query, "www", tld)
			        || name_eq(query,        tld)) {
				rc = reply_a(&msg, a_replies[a_reply]);
				a_reply = (a_reply + 1) % a_idx;

			} else {
				rc = reply_magic_a(&msg, query, tld);
			}
			if (rc != 0) reply_truncated(&msg);
			goto reply;

		case Q_IN_AAAA:
			debugf("replying to IN AAAA query\n");
			rc = reply_aaaa(&msg, query, tld);
			if (rc != 0) reply_truncated(&msg);
			goto reply;

		case Q_IN_TXT:
			/* The only TXT we serve is the ACME challenge token stored by
			   a prior signed IN A setup query; any other TXT falls through
			   to the NODATA/REFUSED default below. */
			if (acme.enabled && name_begins(query, "_acme-challenge", tld)) {
				rc = reply_acme(&msg, &acme, query, tld);
				if (rc != 0) reply_truncated(&msg);
				goto reply;
			}
			/* otherwise fall-through, treating TXT as unhandled */
		default:
			/* For a query class we don't serve, REFUSE outright.  For an
			   IN query of a type we don't carry, give a proper NODATA
			   (NOERROR + SOA authority) when the name is in our zone --
			   reply_soa() REFUSES automatically if it is not. */
			if (qclass == Q_IN) {
				debugf("unhandled IN type %s (%06x); replying NODATA\n",
					qtype_name(qtype), Q(qclass, qtype));
				rc = reply_soa(&msg, query, tld, 1, F_NOERROR);
				if (rc != 0) reply_truncated(&msg);
				goto reply;
			}
			debugf("unhandled query class/type %s %s (%06x); refusing\n",
				qclass_name(qclass), qtype_name(qtype), Q(qclass, qtype));
			reply(&msg, REPLY_REFUSED);
			goto reply;
		}

	/* Common send path: every case above jumps here with a fully built
	   reply in msg.data[0 .. msg.len].  (FUZZ builds skip the actual
	   network I/O and timing entirely.) */
reply:
		hexdump(stderr, msg.data, msg.len);
#ifndef FUZZ
		debugf("replying in %li bytes on fd %d\n", msg.len, fd);
		n = sendto(fd, msg.data, msg.len, 0, (struct sockaddr*)&peer, len);
		if (n < 0) {
			if (DO_SHUTDOWN) break;
			debugf("failed sending response: %s (error %d)\n",
				strerror(errno), errno);
			NEXT;
		}
		if (n != msg.len) {
			debugf("short write (only %li/%li bytes written)!\n", n, msg.len);
			NEXT;
		}

		rc = gettimeofday(&end, NULL);
		if (rc != 0) {
			errorf("unexpected error encountered during gettimeofday(start): %s (error %d)\n",
				strerror(errno), errno);

		} else if (start.tv_sec != 0) {
			unsigned long ts;

			/* Report how long this query took to service, in
			   microseconds, borrowing from tv_sec when the usec
			   subtraction would go negative. */
			if (end.tv_usec < start.tv_usec) {
				end.tv_usec += MICROSECONDS;
				end.tv_sec--;
			}

			ts = (end.tv_sec  - start.tv_sec) * MICROSECONDS
			   + (end.tv_usec - start.tv_usec);

			msg.flags = ntohs(msg.flags);
			printf("query %s %s %s rcode %02x %s %luus\n",
					qclass_name(qclass), qtype_name(qtype), name,
					RCODE(msg), (RCODE(msg) ? "invalid" : "valid"), ts);
		}
#endif
		/* Release this query's scratch allocations before looping. */
		free(name);  name  = NULL;
		free(query); query = NULL;

		NEXT;
	}

	/* Reached only on clean shutdown (signal) or TESTER exhausting --max:
	   release the zone name, socket, and challenge cache. */
	free(tld);
	close(fd);
	acme_free(&acme);
	return 0;
}
