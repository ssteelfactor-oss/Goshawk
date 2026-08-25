/*  code/tlv.c -- anchored search inside BER-TLV structures.
 *
 *  The arithmetic that makes this module necessary:
 *
 *    A random byte is valid packed BCD with probability (10/16)^2,
 *    so eight random bytes are valid with probability about 1e-4.
 *    One Luhn pass in ten leaves 1e-5 per offset. Over 112 KB that
 *    is thousands of hits, and measurement agrees -- around 30,000
 *    once every window length is tried.
 *
 *    Requiring a known tag byte and a plausible length first costs a
 *    further 1/256 and 3/256. The same 112 KB then yields an
 *    expected count below one in a million.
 *
 *  Five orders of magnitude, from a check that reads two extra bytes.
 *  That is what a length field is worth, and why the answer to BCD
 *  noise was never a cleverer filter.
 *
 *  The strictness the blind scanner had to give up is restored here.
 *  dec_bcd stops at a bad nibble rather than voiding the field,
 *  because the reference scanner cannot know where a field ends. An
 *  anchor does know: the length says so. So this module checks that
 *  the decode consumed exactly what the length promised, and rejects
 *  the frame when it did not.
 */

#include "../include/gsk.h"

/*  Tags that carry a PAN in packed BCD.
 *
 *  min_len and max_len bound the value in bytes. They are part of
 *  the filter, not documentation: a tag byte with an implausible
 *  length is the commonest way random data imitates a frame.
 *
 *  exact tells whether the PAN fills the whole value. Tag 5A is
 *  nothing but the PAN, so the decode must consume every byte. Track
 *  2 continues past the PAN with a 0xD separator and an expiry, so a
 *  decode that consumed everything means the separator was missing
 *  and the frame is not Track 2 at all.
 */
typedef struct {
    uint16_t    tag;
    const char *name;
    uint32_t    min_len;
    uint32_t    max_len;
    int         exact;
} gsk_tlv_def;

static const gsk_tlv_def k_tags[] = {
    /* EMV Book 3, Application Primary Account Number */
    { 0x005Au, "5A application-pan",   7u, 10u, 1 },

    /* Track 2 Equivalent Data: PAN, 0xD, expiry, service code, ... */
    { 0x0057u, "57 track2-equivalent", 9u, 19u, 0 },

    /* Track 2 Data, contactless kernels */
    { 0x9F6Bu, "9F6B track2-data",     9u, 19u, 0 }
};

#define K_TAGS (sizeof k_tags / sizeof k_tags[0])

const char *gsk_tlv_tag_name(uint16_t tag)
{
    size_t i;

    for (i = 0; i < K_TAGS; i++)
        if (k_tags[i].tag == tag) return k_tags[i].name;
    return NULL;
}

/*  BER-TLV tag. One byte unless the low five bits are all set, in
 *  which case a second byte follows. Three-byte tags exist but none
 *  of the tags handled here uses one, so a continuation bit in the
 *  second byte is treated as "not a frame" rather than parsed.   */
static int parse_tag(const uint8_t *p, size_t avail,
                     uint16_t *tag, size_t *used)
{
    if (avail < 1u) return 0;

    if ((p[0] & 0x1Fu) != 0x1Fu) {
        *tag  = p[0];
        *used = 1u;
        return 1;
    }
    if (avail < 2u)        return 0;
    if (p[1] & 0x80u)      return 0;   /* three-byte tag */

    *tag  = (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
    *used = 2u;
    return 1;
}

/*  BER-TLV length. Short form below 0x80; long form gives the byte
 *  count in the low bits. Only one and two byte long forms are
 *  accepted -- a PAN field four gigabytes long is not a PAN field. */
static int parse_len(const uint8_t *p, size_t avail,
                     uint32_t *len, size_t *used)
{
    if (avail < 1u) return 0;

    if (p[0] < 0x80u) {
        *len  = p[0];
        *used = 1u;
        return 1;
    }
    if (p[0] == 0x81u) {
        if (avail < 2u) return 0;
        *len  = p[1];
        *used = 2u;
        return 1;
    }
    if (p[0] == 0x82u) {
        if (avail < 3u) return 0;
        *len  = (uint32_t)(((uint32_t)p[1] << 8) | p[2]);
        *used = 3u;
        return 1;
    }
    return 0;
}

static const gsk_tlv_def *find_tag(uint16_t tag)
{
    size_t i;

    for (i = 0; i < K_TAGS; i++)
        if (k_tags[i].tag == tag) return &k_tags[i];
    return NULL;
}

gsk_status gsk_tlv_scan(const uint8_t *buf, size_t len,
                        gsk_hit_fn cb, void *ctx)
{
    size_t off;

    if (buf == NULL || cb == NULL)
        return GSK_E_INVALID_ARG;
    if (len == 0)
        return GSK_OK;

    for (off = 0; off + 3u <= len; off++) {
        const gsk_tlv_def *def;
        gsk_candidate      cand;
        gsk_digits         dg;
        gsk_hit            hit;
        uint16_t           tag;
        uint32_t           vlen;
        size_t             tused, lused, vpos;
        uint8_t            i;

        if (!parse_tag(buf + off, len - off, &tag, &tused))  continue;

        def = find_tag(tag);
        if (def == NULL) continue;

        if (!parse_len(buf + off + tused, len - off - tused, &vlen, &lused))
            continue;

        if (vlen < def->min_len || vlen > def->max_len) continue;

        vpos = off + tused + lused;
        if (vpos + vlen > len) continue;          /* frame runs off the end */

        cand.offset = (uint64_t)vpos;
        cand.span   = vlen;
        cand.enc    = GSK_ENC_BCD;

        if (gsk_decode(buf, len, &cand, &dg) != GSK_OK) continue;

        /*  The length field is the whole point of anchoring, so it is
         *  checked rather than trusted. For tag 5A the PAN is the
         *  entire value; anything left over means the frame was
         *  imaginary. For Track 2 something must remain, because a
         *  0xD separator and an expiry always follow the PAN.    */
        if (def->exact) {
            if (dg.consumed != vlen) continue;
        } else {
            if (dg.consumed >= vlen) continue;
        }

        if (!gsk_luhn_check(dg.d, dg.n)) continue;

        hit.offset     = (uint64_t)vpos;
        hit.span       = dg.consumed;
        hit.enc        = GSK_ENC_BCD;
        hit.n          = dg.n;
        hit.separators = 0;
        hit.pad_f      = dg.pad_f;
        hit.tag        = tag;
        hit.region     = GSK_REGION_UNKNOWN;
        hit.writable   = 0;

        for (i = 0; i < dg.n; i++)          hit.d[i] = dg.d[i];
        for (; i < GSK_MAX_PAN_DIGITS; i++) hit.d[i] = 0;

        cb(&hit, ctx);
    }

    return GSK_OK;
}
