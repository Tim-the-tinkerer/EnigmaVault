# Vendored LZMA (Igor Pavlov LZMA SDK 23.01)

The `c/` directory contains a minimal subset of the [LZMA SDK](https://www.7-zip.org/sdk.html) (public domain) plus `enigma_lzma_bridge.c`, which exposes a fixed-parameter compress/decompress API for EnigmaVault.

**On-wire LZMA payload** (when `payloadCodec` is `"lzma"`):

```
[5-byte LZMA properties][compressed stream]
```

Uncompressed size is stored separately in `payloadOriginalBytes` (same as zlib).

Do not replace these sources with system liblzma; both platforms must use this pinned build.