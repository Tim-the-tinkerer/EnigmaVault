/* EnigmaVault LZMA bridge — wraps Igor Pavlov's public-domain LzmaLib.
   Wire format: 5-byte LZMA properties || compressed stream (no EOS marker). */

#ifndef ENIGMA_LZMA_BRIDGE_H
#define ENIGMA_LZMA_BRIDGE_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ENIGMA_LZMA_PROPS_SIZE 5

/* Pinned encoder settings (LzmaLib level 5, single-threaded). */
#define ENIGMA_LZMA_LEVEL 3
#define ENIGMA_LZMA_DICT_SIZE (1u << 20)   /* 1 MiB — balances ratio vs encode speed */
#define ENIGMA_LZMA_LC 3
#define ENIGMA_LZMA_LP 0
#define ENIGMA_LZMA_PB 2
#define ENIGMA_LZMA_FB 32

/* Plaintext size window where LZMA is considered during pack (below min: skip; above max: zlib only). */
#define ENIGMA_LZMA_MIN_CANDIDATE_BYTES 4096
#define ENIGMA_LZMA_MAX_CANDIDATE_BYTES (512u * 1024u)

/* Compresses src into a newly malloc'd buffer (*out, *outLen). Caller must free(*out).
   Returns 0 on success, non-zero on failure. Empty input yields *out = NULL, *outLen = 0. */
int enigma_lzma_compress(const unsigned char *src, size_t src_len,
                         unsigned char **out, size_t *out_len);

/* Decompresses wire (props + stream) into caller-provided dest (dest_len bytes).
   Returns 0 on success. */
int enigma_lzma_decompress(unsigned char *dest, size_t dest_len,
                           const unsigned char *src, size_t src_len);

#ifdef __cplusplus
}
#endif

#endif /* ENIGMA_LZMA_BRIDGE_H */