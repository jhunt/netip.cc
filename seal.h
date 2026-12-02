/*
 * seal.h - public interface to the authenticated-payload layer (seal.c).
 * See seal.c for the sealed-blob format and the security rationale.
 */
#ifndef __NETIP_SEAL_H
#define __NETIP_SEAL_H

#include <stddef.h>
#include <sodium.h>

#include "base32.h"
/* Length of a secretbox nonce once base32-encoded for carriage in a name. */
#define ENCODED_NONCE_LEN b32elen(crypto_secretbox_NONCEBYTES)

int seal_init();                 /* one-time libsodium init */
char * seal_keygen();            /* random key, hex-encoded (caller frees) */
/* seal: encrypt+authenticate `text`, expiring at epoch `until`; returns
   the encoded length and sets *nonce/*sealed (caller frees), or -1. */
ssize_t seal(char **nonce, char **sealed, unsigned long until, const char *text, size_t len, const char *key);
/* unseal: verify+decrypt; returns the payload (caller frees) or NULL.  If
   `notafter` is non-NULL it receives the payload's embedded expiry (epoch
   seconds) on success, so callers can honour the same deadline. */
char * unseal(const char *nonce, char *sealed, size_t len, const char *key, unsigned long *notafter);

#endif
