/* EnigmaVault LZMA bridge — Igor Pavlov LZMA SDK (public domain). */

#include "enigma_lzma_bridge.h"

#include <stdlib.h>
#include <string.h>

#include "LzmaLib.h"

int enigma_lzma_compress(const unsigned char *src, size_t src_len,
                         unsigned char **out, size_t *out_len)
{
    if (!out || !out_len) {
        return SZ_ERROR_PARAM;
    }
    *out = NULL;
    *out_len = 0;
    if (src_len == 0) {
        return SZ_OK;
    }
    if (!src) {
        return SZ_ERROR_PARAM;
    }

    size_t props_size = ENIGMA_LZMA_PROPS_SIZE;
    unsigned char props[ENIGMA_LZMA_PROPS_SIZE];

    size_t body_cap = src_len + (src_len / 3) + 128;
    unsigned char *body = (unsigned char *)malloc(body_cap);
    if (!body) {
        return SZ_ERROR_MEM;
    }

    size_t body_len = body_cap;
    int res = LzmaCompress(
        body, &body_len, src, src_len,
        props, &props_size,
        ENIGMA_LZMA_LEVEL,
        ENIGMA_LZMA_DICT_SIZE,
        ENIGMA_LZMA_LC,
        ENIGMA_LZMA_LP,
        ENIGMA_LZMA_PB,
        ENIGMA_LZMA_FB,
        1
    );
    if (res != SZ_OK) {
        free(body);
        return res;
    }

    unsigned char *wire = (unsigned char *)malloc(ENIGMA_LZMA_PROPS_SIZE + body_len);
    if (!wire) {
        free(body);
        return SZ_ERROR_MEM;
    }
    memcpy(wire, props, ENIGMA_LZMA_PROPS_SIZE);
    memcpy(wire + ENIGMA_LZMA_PROPS_SIZE, body, body_len);
    free(body);

    *out = wire;
    *out_len = ENIGMA_LZMA_PROPS_SIZE + body_len;
    return SZ_OK;
}

int enigma_lzma_decompress(unsigned char *dest, size_t dest_len,
                           const unsigned char *src, size_t src_len)
{
    if (!dest || !src) {
        return SZ_ERROR_PARAM;
    }
    if (dest_len == 0) {
        return src_len == ENIGMA_LZMA_PROPS_SIZE ? SZ_OK : SZ_ERROR_DATA;
    }
    if (src_len <= ENIGMA_LZMA_PROPS_SIZE) {
        return SZ_ERROR_DATA;
    }

    size_t in_len = src_len - ENIGMA_LZMA_PROPS_SIZE;
    size_t out_len = dest_len;
    return LzmaUncompress(
        dest, &out_len,
        src + ENIGMA_LZMA_PROPS_SIZE, &in_len,
        src, ENIGMA_LZMA_PROPS_SIZE
    );
}