/*  code/redact.c -- reduce a hit to something that may leave.
 *
 *  This module is the reason the tool is a binary on the endpoint
 *  rather than a Yara rule feeding a collection server. A rule that
 *  matches and ships the matching bytes back turns the collection
 *  server into a store of cardholder data, which is not a detail --
 *  it puts the monitoring infrastructure inside the cardholder data
 *  environment and inside the audit.
 *
 *  So validation and reduction happen here, on the host that already
 *  had the data. What leaves is first six digits, last four, length,
 *  brand, confidence, a locator, and a keyed digest. Enough to act
 *  on. Not enough to transact with.
 *
 *  THE DIGEST IS KEYED, AND THE KEY IS EPHEMERAL.
 *
 *  An unkeyed hash of a card number is not a redaction. A PAN has at
 *  most 10^15 forms, Luhn removes nine tenths of those, and a known
 *  BIN and length cut it to something near 10^8 -- minutes of
 *  brute force. An unkeyed digest of a PAN is a PAN with extra
 *  steps, and treating it as safe is the mistake this comment exists
 *  to prevent.
 *
 *  The key is generated per run and never written anywhere. Two
 *  findings within one scan can be compared, which is what
 *  correlation across sources needs. Once the run ends the digests
 *  are inert even to whoever holds the output.
 */

#include "../include/gsk.h"

#include <stdio.h>
#include <string.h>

/* ------------------------------------------------------------------ */
/*  SipHash-2-4                                                        */
/* ------------------------------------------------------------------ */

/*  A keyed pseudorandom function, not a hash, which is exactly the
 *  primitive wanted here: short input, 128-bit key, 64-bit output,
 *  about sixty lines and no dependency. SHA-256 would work too and
 *  would cost a third of a kilobyte of code to gain nothing this
 *  use needs.
 *
 *  Sixty-four bits of output collide at around four billion distinct
 *  numbers by the birthday bound, which no single scan approaches.
 */

#define ROTL64(x, b) ((uint64_t)(((x) << (b)) | ((x) >> (64 - (b)))))

#define SIPROUND                                                        \
    do {                                                                \
        v0 += v1; v1 = ROTL64(v1, 13); v1 ^= v0; v0 = ROTL64(v0, 32);   \
        v2 += v3; v3 = ROTL64(v3, 16); v3 ^= v2;                        \
        v0 += v3; v3 = ROTL64(v3, 21); v3 ^= v0;                        \
        v2 += v1; v1 = ROTL64(v1, 17); v1 ^= v2; v2 = ROTL64(v2, 32);   \
    } while (0)

static uint64_t le64(const uint8_t *p)
{
    return  (uint64_t)p[0]        | ((uint64_t)p[1] << 8)  |
           ((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

static uint64_t siphash24(const uint8_t *in, size_t len, const uint8_t *k)
{
    uint64_t k0 = le64(k);
    uint64_t k1 = le64(k + 8);
    uint64_t v0 = 0x736F6D6570736575ULL ^ k0;
    uint64_t v1 = 0x646F72616E646F6DULL ^ k1;
    uint64_t v2 = 0x6C7967656E657261ULL ^ k0;
    uint64_t v3 = 0x7465646279746573ULL ^ k1;
    uint64_t b  = ((uint64_t)len) << 56;
    const uint8_t *end = in + (len - (len % 8));
    size_t   left = len & 7u;
    uint64_t m;

    for (; in != end; in += 8) {
        m = le64(in);
        v3 ^= m;
        SIPROUND; SIPROUND;
        v0 ^= m;
    }

    switch (left) {
    case 7: b |= ((uint64_t)in[6]) << 48;  /* fall through */
    case 6: b |= ((uint64_t)in[5]) << 40;  /* fall through */
    case 5: b |= ((uint64_t)in[4]) << 32;  /* fall through */
    case 4: b |= ((uint64_t)in[3]) << 24;  /* fall through */
    case 3: b |= ((uint64_t)in[2]) << 16;  /* fall through */
    case 2: b |= ((uint64_t)in[1]) << 8;   /* fall through */
    case 1: b |= ((uint64_t)in[0]);        break;
    case 0:
    default: break;
    }

    v3 ^= b;
    SIPROUND; SIPROUND;
    v0 ^= b;

    v2 ^= 0xFFu;
    SIPROUND; SIPROUND; SIPROUND; SIPROUND;

    return v0 ^ v1 ^ v2 ^ v3;
}

/*  Verification against the reference vectors published with
 *  SipHash. A primitive nobody has checked against its own test
 *  vectors is a primitive nobody has checked: a transposed rotation
 *  constant still produces plausible-looking output, and every
 *  digest would be wrong in a way no other test would notice.   */
int gsk_redact_selftest(void)
{
    static const uint8_t k[16] = {
        0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
    };
    static const uint8_t in[8] = { 0,1,2,3,4,5,6,7 };

    if (siphash24(in, 0, k) != 0x726FDB47DD0E0E31ULL) return 0;
    if (siphash24(in, 1, k) != 0x74F839C593DC67FDULL) return 0;
    if (siphash24(in, 7, k) != 0xAB0200F58B01D137ULL) return 0;
    if (siphash24(in, 8, k) != 0x93F5F5799A932462ULL) return 0;
    return 1;
}

/* ------------------------------------------------------------------ */
/*  the per-run key                                                    */
/* ------------------------------------------------------------------ */

static uint8_t g_key[16];
static int     g_key_ready;

#if defined(_WIN32)

/*  rand_s is backed by the same generator as the cryptographic
 *  APIs and needs no extra library, which keeps the link line of a
 *  tool meant to be dropped onto someone else's host as short as
 *  possible.                                                       */
#ifndef _CRT_RAND_S
#  define _CRT_RAND_S
#endif
#include <stdlib.h>

static int fill_random(uint8_t *p, size_t n)
{
    size_t i;

    for (i = 0; i < n; i += 4) {
        unsigned v = 0;
        size_t   c = (n - i < 4u) ? (n - i) : 4u;

        if (rand_s(&v) != 0) return 0;
        memcpy(p + i, &v, c);
    }
    return 1;
}

#else

#include <stdlib.h>

static int fill_random(uint8_t *p, size_t n)
{
    FILE  *f = fopen("/dev/urandom", "rb");
    size_t got;

    if (f == NULL) return 0;
    got = fread(p, 1, n, f);
    fclose(f);
    return got == n;
}

#endif

gsk_status gsk_redact_init(void)
{
    if (!fill_random(g_key, sizeof g_key)) {
        /*  A predictable key would make the digests reversible while
         *  still looking like digests, which is worse than having
         *  none. Fail instead.                                    */
        g_key_ready = 0;
        return GSK_E_ACCESS;
    }
    g_key_ready = 1;
    return GSK_OK;
}

void gsk_redact_wipe(void)
{
    volatile uint8_t *p = g_key;
    size_t            i;

    for (i = 0; i < sizeof g_key; i++) p[i] = 0;
    g_key_ready = 0;
}

/* ------------------------------------------------------------------ */

static void hex64(uint64_t v, char *out17)
{
    static const char hx[] = "0123456789abcdef";
    int i;

    for (i = 15; i >= 0; i--) {
        out17[i] = hx[v & 0x0Fu];
        v >>= 4;
    }
    out17[16] = '\0';
}

gsk_status gsk_redact(const gsk_hit *hit, unsigned flags, gsk_finding *out)
{
    gsk_bin_result   bin;
    gsk_score_result sc;
    uint8_t          i;

    if (hit == NULL || out == NULL) return GSK_E_INVALID_ARG;
    if (hit->n < GSK_MIN_PAN_DIGITS || hit->n > GSK_MAX_PAN_DIGITS)
        return GSK_E_INVALID_ARG;
    if (!g_key_ready) return GSK_E_ACCESS;

    memset(out, 0, sizeof *out);

    out->n      = hit->n;
    out->offset = hit->offset;
    out->span   = hit->span;
    out->enc    = hit->enc;
    out->tag      = hit->tag;
    out->region   = hit->region;
    out->writable = hit->writable;

    if (gsk_bin_lookup(hit->d, hit->n, &bin) == GSK_OK) {
        out->brand          = bin.brand;
        out->brand_verified = bin.verified;
    }
    if (gsk_score(hit, &sc) == GSK_OK) {
        out->score    = sc.score;
        out->evidence = sc.evidence;
    }

    if ((flags & GSK_REDACT_STRICT) == 0) {
        for (i = 0; i < 6u; i++) out->first6[i] = (char)('0' + hit->d[i]);
        out->first6[6] = '\0';
    }

    for (i = 0; i < 4u; i++)
        out->last4[i] = (char)('0' + hit->d[hit->n - 4u + i]);
    out->last4[4] = '\0';

    /*  The digest covers the digits only, not the length or the
     *  locator: the same card found in two places must produce the
     *  same value, which is the whole purpose.                    */
    hex64(siphash24(hit->d, hit->n, g_key), out->digest);

    return GSK_OK;
}
