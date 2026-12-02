/*
 * seal.c - authenticated, time-limited "sealed" payloads
 *
 * This is a thin wrapper over libsodium's crypto_secretbox (XSalsa20 +
 * Poly1305) used by the ACME feature.  A sealed blob is:
 *
 *     [ 40-bit "not after" deadline | caller's payload ]
 *
 * encrypted and authenticated under a shared secret key.  Because the
 * ciphertext must survive a round trip through a DNS name, both the nonce
 * and the sealed bytes are handed back base32-encoded (see base32.c).
 *
 * unseal() reverses the process: it decrypts and verifies the MAC (so a
 * tampered or wrong-key blob is rejected), then checks that the deadline
 * has not passed before returning the original payload.  Together these
 * are what stop an attacker from publishing arbitrary ACME TXT records or
 * replaying an old one.
 */

#include <string.h>
#include <sodium.h>
#include <errno.h>
#include <time.h>
#include <assert.h>

#include "seal.h"
#include "base16.h"

/* Initialize libsodium; must be called once before seal()/unseal(). */
int seal_init()
{
	return sodium_init();
}

/* Generate a random secretbox key and return it hex-encoded (caller
   frees).  This backs the `netip --keygen` tool. */
char *
seal_keygen()
{
	char key[crypto_secretbox_KEYBYTES];
	char *encoded;

	randombytes_buf(key, crypto_secretbox_KEYBYTES);
	encoded = malloc(b16elen(crypto_secretbox_KEYBYTES) + 1);
	if (!encoded) return NULL;

	b16e(encoded, key, crypto_secretbox_KEYBYTES);
	encoded[b16elen(crypto_secretbox_KEYBYTES)] = '\0';
	return encoded;
}

/*
 * Seal `text` (of `len` bytes) under `key`, stamped to expire at the
 * absolute epoch time `until`.  On success *nonce and *sealed are set to
 * freshly-allocated, base32-encoded strings (caller frees both) and the
 * return value is the length of *sealed; on failure -1 is returned and
 * nothing is left allocated. */
ssize_t
seal(char **nonce, char **sealed, unsigned long until, const char *text, size_t len, const char *key)
{
	char *buf     = NULL,
	     *_sealed = NULL;
	char _nonce[crypto_secretbox_NONCEBYTES];

	/* check yo-self */
	assert(nonce  != NULL);
	assert(sealed != NULL);
	assert(text   != NULL);
	assert(key    != NULL);

	assert(until < 0xffffffffff); /* we only want 40 bits */
	assert(len < 4096); /* len has no business being astronomical */

	/* initialize to sane defaults;
	   this makes free(3) calls simpler.
	 */
	*nonce = *sealed = NULL;

	/* generate a random nonce (unencoded) */
	randombytes_buf(_nonce, crypto_secretbox_NONCEBYTES);
#ifdef TESTER
	/* TESTING ONLY: pin the nonce to a constant (every byte = 42) so that
	   seal() produces reproducible output for the test harness.  This is
	   compiled in solely for -DTESTER builds and MUST NEVER ship in a
	   release: reusing one nonce under one key defeats secretbox's
	   security guarantees.  A normal build keeps the random nonce above. */
	memset(_nonce, 42, crypto_secretbox_NONCEBYTES);
#endif

	/* encode the nonce under base-32 */
	*nonce = malloc(ENCODED_NONCE_LEN);
	if (!*nonce) goto fail;
	b32e(*nonce, _nonce, sizeof(_nonce));

	/* allocate the payload input buffer:
	     5 bytes (40-bits) for the "freshness" indicator;
	     $len bytes for the provided message contents; and
	     enough bytes for the message auth (MAC)
	 */
	buf = malloc(len+5+crypto_secretbox_MACBYTES);
	if (!buf) goto fail;

	/* encode the freshness indicator into the first 5 bytes */
	buf[0] = ((0xff00000000 & until) >> 32);
	buf[1] = ((0x00ff000000 & until) >> 24);
	buf[2] = ((0x0000ff0000 & until) >> 16);
	buf[3] = ((0x000000ff00 & until) >>  8);
	buf[4] = ((0x00000000ff & until)      );

	/* copy the message text onto the end */
	memcpy(buf+5, text, len);

	/* allocate the encrypted output buffer (unencoded) */
	_sealed = malloc(len+5+crypto_secretbox_MACBYTES);
	if (!_sealed) goto fail;

	/* allocate the encrypted output buffer (encoded) */
	*sealed = malloc(b32elen(len+5+crypto_secretbox_MACBYTES));
	if (!*sealed) goto fail;

	/* encrypt! */
	crypto_secretbox_easy(_sealed, buf, len+5, _nonce, key);

	/* encode! */
	b32e(*sealed, _sealed, len+5+crypto_secretbox_MACBYTES);

	free(buf);
	free(_sealed);
	return b32elen(len+5+crypto_secretbox_MACBYTES);

fail:
	free(buf);
	free(_sealed);
	free(*nonce);
	free(*sealed);
	return -1;
}

/* Upper bound on a decoded sealed blob; also caps the on-stack buffer. */
#define MAX_SEALED_BYTES 512

/*
 * Reverse seal(): base32-decode `nonce` and `sealed` (whose encoded
 * length is `len`), decrypt and verify under `key`, check the embedded
 * deadline against the current time, and return a freshly-allocated copy
 * of the original payload (caller frees).  Returns NULL on any failure --
 * bad length, failed MAC, wrong key, or an expired deadline -- so callers
 * can treat NULL as "reject this request". */
char *
unseal(const char *nonce, char *sealed, size_t len, const char *key, unsigned long *notafter_out)
{
	char *text = NULL;
	char buf[MAX_SEALED_BYTES];
	char _nonce[crypto_secretbox_NONCEBYTES];
	unsigned long notafter;
	time_t now;

	assert(nonce  != NULL);
	assert(sealed != NULL);
	assert(key    != NULL);

	/* some length sanity checking */
	if (b32dlen(len) < 6 || b32dlen(len) > MAX_SEALED_BYTES) goto fail;

	/* The nonce must be exactly ENCODED_NONCE_LEN base32 characters:
	   b32d() below reads that many unconditionally, so a short (e.g.
	   attacker-truncated) nonce would otherwise be read out of bounds. */
	if (strlen(nonce) != ENCODED_NONCE_LEN) goto fail;

	/* decode the nonce */
	b32d(_nonce, nonce, ENCODED_NONCE_LEN);

	/* decode the input */
	b32d(buf, sealed, len);
	len = b32dlen(len);

	/* decrypt the input */
	if (crypto_secretbox_open_easy(buf, buf, len, _nonce, key) != 0) {
		goto fail;
	}

	/* strip off the mac bytes */
	len -= crypto_secretbox_MACBYTES;

	/* check freshness */
	notafter = (((unsigned long)buf[0] << 32) & 0xff00000000)
	         | (((unsigned long)buf[1] << 24) & 0x00ff000000)
	         | (((unsigned long)buf[2] << 16) & 0x0000ff0000)
	         | (((unsigned long)buf[3] <<  8) & 0x000000ff00)
	         | (((unsigned long)buf[4]      ) & 0x00000000ff);
	now = time(NULL);
	if (now < 0) goto fail;
	if (now > notafter) {
		errno = EINVAL;
		goto fail;
	}
	if (notafter_out) *notafter_out = notafter;

	/* extract the original payload */
	text = malloc(len-5+1);
	if (!text) goto fail;
	memset(text, 0, len-5+1);
	memcpy(text, buf+5, len-5);
	return text;

fail:
	free(text);
	return NULL;
}
