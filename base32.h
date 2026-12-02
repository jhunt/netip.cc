/*
 * base32.h - base32 codec used to pack binary (ACME nonce + sealed blob)
 * into DNS labels.  base32 is chosen because its alphabet is a safe,
 * case-insensitive subset of legal DNS label characters.  The default
 * alphabet (see base32.c) is the "hex" ordering below.  See base32.c for
 * the bit-packing details.
 */
#ifndef BASE32_H
#define BASE32_H

#define BASE32_ALPHA     "abcdefghijklmnopqrstuvwxyz234567"
#define BASE32_HEX_ALPHA "0123456789abcdefghijklmnopqrstuv"

/* Encoded length of `dlen` raw bytes: 8 base32 chars per 5 bytes, rounded
   up (every 5-bit group needs a character). */
static inline size_t
b32elen(size_t dlen) {
	return (8*dlen) / 5 + (8*dlen % 5 == 0 ? 0 : 1);
}

/* Decoded length of `elen` base32 chars: 5 raw bytes per 8 chars. */
static inline size_t
b32dlen(size_t elen) {
	return (5*elen) / 8;
}

void b32a(const char *alpha);                        /* set a custom alphabet */
int b32d(char *dst, const char *src, size_t len);    /* decode base32 -> bytes */
int b32e(char *dst, const char *src, size_t len);    /* encode bytes -> base32 */

#endif
