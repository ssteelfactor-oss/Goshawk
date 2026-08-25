/*  code/decode.c -- candidate to gsk_digits.
 *
 *  Reads untrusted bytes: another process's memory, the pagefile,
 *  files pulled off the network. Every access is bounded by an
 *  explicit check against the buffer length. There are no asserts --
 *  they vanish in a release build, and the bounds checks must not.
 *
 *  The decoder does NOT validate: it knows nothing of Luhn, PAN
 *  length or BIN ranges. Its only job is to turn bytes into digits
 *  and report honestly how many bytes that took.
 */

#include "../include/gsk.h"

#define IS_ASCII_DIGIT(b)  ((uint8_t)((b) - 0x30u) <= 9u)
#define IS_EBCDIC_DIGIT(b) ((uint8_t)((b) - 0xF0u) <= 9u)
#define IS_SEP(b)          ((b) == 0x20u || (b) == 0x2Du)  /* ' '  '-' */

#define NIB_HI(b)          ((uint8_t)((b) >> 4))
#define NIB_LO(b)          ((uint8_t)((b) & 0x0Fu))

const char *gsk_strerror(gsk_status s)
{
    switch (s) {
    case GSK_OK:              return "ok";
    case GSK_E_INVALID_ARG:   return "invalid argument";
    case GSK_E_ACCESS:        return "access refused";
    case GSK_E_UNSUPPORTED:   return "not supported here";
    case GSK_E_NOT_CANDIDATE: return "not a candidate";
    case GSK_E_MALFORMED:     return "malformed for encoding";
    default:                  return "unknown";
    }
}

const char *gsk_encoding_name(gsk_encoding e)
{
    switch (e) {
    case GSK_ENC_ASCII:     return "ascii";
    case GSK_ENC_SEPARATED: return "separated";
    case GSK_ENC_UTF16LE:   return "utf16le";
    case GSK_ENC_UTF16BE:   return "utf16be";
    case GSK_ENC_BCD:       return "bcd";
    case GSK_ENC_EBCDIC:    return "ebcdic";
    default:                return "unknown";
    }
}

const char *gsk_region_name(uint8_t r)
{
    switch ((gsk_region)r) {
    case GSK_REGION_PRIVATE: return "private";
    case GSK_REGION_IMAGE:   return "image";
    case GSK_REGION_MAPPED:  return "mapped";
    case GSK_REGION_UNKNOWN:
    default:                 return "-";
    }
}

void gsk_digits_clear(gsk_digits *dg)
{
    uint8_t i = 0;

    if (dg == 0 ) return;

    for (i = 0; i < GSK_MAX_PAN_DIGITS; i++) { dg->d[i] = 0; dg->dend[i] = 0; }
    dg->n          = 0;
    dg->consumed   = 0;
    dg->separators = 0;
    dg->pad_f      = 0;
    dg->truncated  = 0;
}

/* ------------------------------------------------------------------ */
/*  single-byte encodings                                              */
/* ------------------------------------------------------------------ */

static gsk_status dec_single(const uint8_t *p, size_t avail,
                             int ebcdic, gsk_digits *o)
{
    size_t  i = 0;
    uint8_t base = ebcdic ? 0xF0u : 0x30u;

    for (i = 0; i < avail; i++) {
        uint8_t v = (uint8_t)(p[i] - base);

        if (v > 9u) break;
        if (o->n >= GSK_MAX_PAN_DIGITS) { o->truncated = 1; break; }
        o->d[o->n]      = v;
        o->dend[o->n++] = (uint32_t)(i + 1);
    }
    o->consumed = (uint32_t)i;
    return GSK_OK;
}

/* ------------------------------------------------------------------ */
/*  UTF-16                                                             */
/* ------------------------------------------------------------------ */

static gsk_status dec_u16(const uint8_t *p, size_t avail,
                          int big_endian, gsk_digits *o)
{
    size_t i = 0;

    while (i + 1 < avail) {
        uint8_t dig = big_endian ? p[i + 1] : p[i];
        uint8_t zer = big_endian ? p[i]     : p[i + 1];

        if (zer != 0x00u || !IS_ASCII_DIGIT(dig)) break;
        if (o->n >= GSK_MAX_PAN_DIGITS) { o->truncated = 1; break; }
        o->d[o->n]      = (uint8_t)(dig - 0x30u);
        o->dend[o->n++] = (uint32_t)(i + 2);
        i += 2;
    }
    o->consumed = (uint32_t)i;
    return GSK_OK;
}

/* ------------------------------------------------------------------ */
/*  ASCII with separators                                              */
/* ------------------------------------------------------------------ */

static gsk_status dec_separated(const uint8_t *p, size_t avail,
                                gsk_digits *o)
{
    size_t i, last_digit_end = 0;
    size_t pending = 0;   /* separators not yet followed by a digit */
    size_t seps    = 0;

    for (i = 0; i < avail; i++) {
        if (IS_ASCII_DIGIT(p[i])) {
            if (o->n >= GSK_MAX_PAN_DIGITS) { o->truncated = 1; break; }
            o->d[o->n]      = (uint8_t)(p[i] - 0x30u);
            o->dend[o->n++] = (uint32_t)(i + 1);
            seps           += pending;
            pending        = 0;
            last_digit_end = i + 1;
        } else if (IS_SEP(p[i])) {
            if (o->n == 0) break;       /* never start on a separator */
            pending++;
        } else {
            break;
        }
    }

    /*  Trailing separators are excluded from consumed: a hit locator
     *  must point at data, not at the whitespace behind it. They are
     *  excluded from separators for the same reason -- otherwise the
     *  two fields would describe different regions of the buffer, and
     *  a counter later fed to scoring as evidence of formatting would
     *  be inflated by bytes that are not part of the hit.          */
    o->consumed   = (uint32_t)last_digit_end;
    o->separators = (seps > 0xFFu) ? 0xFFu : (uint8_t)seps;
    return GSK_OK;
}

/* ------------------------------------------------------------------ */
/*  packed BCD (EMV)                                                   */
/* ------------------------------------------------------------------ */

/*  Two digits per byte, high nibble first, an 0xF pad marking an odd
 *  digit count.
 *
 *  A nibble above 9 ends the run; it does not invalidate what came
 *  before. This is the same rule ASCII follows when it meets a
 *  non-digit, and the symmetry is not cosmetic.
 *
 *  The earlier version discarded the whole region instead, on the
 *  reasoning that a bad nibble proves the region was never a BCD
 *  number. That reasoning holds only when span is exactly one field,
 *  as it would be if a TLV length had supplied it. The reference
 *  scanner has no field lengths and passes span to the end of the
 *  buffer, so whatever bytes follow a genuine PAN are read too --
 *  and a single stray nibble in them erased the PAN. It was found
 *  that way: a real card packed into a DLL was followed by 0xFF and
 *  became invisible.
 *
 *  A missed PAN is the one failure this tool cannot afford. False
 *  positives are visible and can be filtered downstream; a false
 *  negative is silent and turns a negative assertion into a lie. */
static gsk_status dec_bcd(const uint8_t *p, size_t avail, gsk_digits *o)
{
    size_t i = 0;

    for (i = 0; i < avail; i++) {
        uint8_t hi = NIB_HI(p[i]);
        uint8_t lo = NIB_LO(p[i]);

        /*  A pad in the high nibble is not a pad -- padding occupies
         *  the low half of the final byte. Either way the run ends
         *  before this byte is consumed.                         */
        if (hi > 9u) break;
        if (o->n >= GSK_MAX_PAN_DIGITS) { o->truncated = 1; break; }
        o->d[o->n]      = hi;
        o->dend[o->n++] = (uint32_t)(i + 1);

        if (lo == 0x0Fu) {
            /*  Odd digit count: the pad closes the number, and the
             *  byte holding it counts as consumed.              */
            o->pad_f = 1;
            i++;
            break;
        }
        if (lo > 9u) { i++; break; }

        if (o->n >= GSK_MAX_PAN_DIGITS) { o->truncated = 1; i++; break; }
        o->d[o->n]      = lo;
        o->dend[o->n++] = (uint32_t)(i + 1);
    }
    o->consumed = (uint32_t)i;
    return GSK_OK;
}

/* ------------------------------------------------------------------ */

gsk_status gsk_decode(const uint8_t *buf, size_t len,
                      const gsk_candidate *cand, gsk_digits *out)
{
    const uint8_t *p = 0;
    size_t         avail = 0;
    gsk_status     st = GSK_OK;

    if (buf == NULL || cand == NULL || out == NULL)
        return GSK_E_INVALID_ARG;

    gsk_digits_clear(out);

    /*  Candidate bounds arrive from the prefilter, but are checked as
     *  though they arrived from outside: the module must stay correct
     *  under any input, including a corrupted one.                 */
    if (cand->offset >= (uint64_t)len)
        return GSK_E_INVALID_ARG;

    avail = len - (size_t)cand->offset;
    if ((uint64_t)cand->span < (uint64_t)avail)
        avail = (size_t)cand->span;
    if (avail == 0)
        return GSK_E_INVALID_ARG;

    p = buf + (size_t)cand->offset;

    switch (cand->enc) {
    case GSK_ENC_ASCII:     st = dec_single(p, avail, 0, out);  break;
    case GSK_ENC_EBCDIC:    st = dec_single(p, avail, 1, out);  break;
    case GSK_ENC_UTF16LE:   st = dec_u16(p, avail, 0, out);     break;
    case GSK_ENC_UTF16BE:   st = dec_u16(p, avail, 1, out);     break;
    case GSK_ENC_SEPARATED: st = dec_separated(p, avail, out);  break;
    case GSK_ENC_BCD:       st = dec_bcd(p, avail, out);        break;
    default:                return GSK_E_INVALID_ARG;
    }

    if (st != GSK_OK)
        return st;

    /*  A run that is too short is a normal refusal, not an error.
     *  truncated is not cleared here: the stage above decides
     *  whether to try windows inside a longer run.              */
    if (out->n < GSK_MIN_PAN_DIGITS)
        return GSK_E_NOT_CANDIDATE;

    return GSK_OK;
}
