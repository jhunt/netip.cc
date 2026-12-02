/*
 * base16.h - hex (base16) codec used for the shared secret key on the
 * command line.  See base16.c for the implementation.
 */
#ifndef BASE16_H
#define BASE16_H

/* Encoded length of `dlen` raw bytes: two hex digits per byte. */
static inline size_t
b16elen(size_t dlen) {
	return dlen * 2;
}

/* Decoded length of `elen` hex digits: half as many raw bytes. */
static inline size_t
b16dlen(size_t elen) {
	return elen / 2;
}

void b16a(const char *alpha);                        /* set a custom alphabet */
int b16d(char *dst, const char *src, size_t len);    /* decode hex -> bytes */
int b16e(char *dst, const char *src, size_t len);    /* encode bytes -> hex */

#endif
