/*  code/bin.c -- issuer prefix and length classification.
 *
 *  What this module is NOT: a BIN database. Those map six-digit
 *  prefixes to named issuing banks, and every copy in circulation is
 *  either commercial, leaked, or crowd-sourced and half wrong. None
 *  of the three can be carried in a tool that has to be defensible
 *  in front of an assessor.
 *
 *  What it is: the prefix and length rules the payment schemes
 *  publish themselves. That is a much smaller claim -- not "this
 *  card was issued by bank X" but "these digits can be a PAN at all"
 *  -- and it is exactly the claim needed here. Fifty-odd lines,
 *  public provenance, changes once every few years.
 *
 *  Length is checked jointly with the prefix, never separately. The
 *  pair rejects far more than either condition alone: 13 digits is a
 *  legal PAN length and 5 is a legal leading digit, but a 13-digit
 *  number starting with 5 matches no scheme that exists.
 *
 *  Longest matching prefix wins. Ranges overlap by design -- 6011 is
 *  Discover while 6xxx at large is Maestro -- and the more specific
 *  range is the more informative one.
 */

#include "../include/gsk.h"

#define L(n) (1u << (n))

#define LEN_16          L(16)
#define LEN_15          L(15)
#define LEN_14          L(14)
#define LEN_13_16_19    (L(13) | L(16) | L(19))
#define LEN_16_19       (L(16) | L(19))
#define LEN_14_TO_19    (L(14) | L(15) | L(16) | L(17) | L(18) | L(19))
#define LEN_16_TO_19    (L(16) | L(17) | L(18) | L(19))
#define LEN_12_TO_19    (L(12) | L(13) | L(14) | L(15) | L(16) | L(17) | \
                         L(18) | L(19))

/*  spec: how much this range constrains a random digit string,
 *  in tenths of a decimal digit.
 *
 *      spec = 10 * ( log10(10^ndig / width) + log10(7 / n_lengths) )
 *
 *  where n_lengths counts the allowed lengths inside 13..19, the
 *  window sizes the scanner actually tries. Visa scores 14 because a
 *  single leading digit constrains little even though its lengths
 *  are strict; Uzcard scores 48 because four fixed digits and one
 *  fixed length together are rare by chance.
 *
 *  The values are precomputed rather than derived at runtime: no
 *  libm dependency, and every number stays visible for review next
 *  to the range it describes.
 *
 *  Caveat worth stating: the formula assumes all seven window
 *  lengths are equally likely, which they are not -- short digit
 *  runs only ever produce short windows. Measured on 200 KB of
 *  random digits the real ordering came out visa 5832, maestro 5624,
 *  diners 4277, mastercard 1966, unionpay 1538, discover 644,
 *  jcb 540, amex 348, mir 13, uzcard 3, humo 1. So spec ranks
 *  correctly but compresses the spread at the strong end.      */
typedef struct {
    uint32_t  lo;        /* inclusive, ndig digits wide          */
    uint32_t  hi;        /* inclusive                            */
    uint8_t   ndig;      /* how many leading digits lo/hi cover  */
    uint32_t  lens;      /* bit i set => a length of i is legal  */
    gsk_brand brand;
    uint8_t   verified;  /* 1 = published by the scheme itself   */
    uint8_t   spec;      /* tenths of a decimal digit, see above */
} gsk_bin_range;

/*  Ranges published by the international schemes. These are stable,
 *  citable, and the same in every specification that quotes them. */
static const gsk_bin_range k_bins[] = {
    /* Visa */
    {    4,     4, 1, LEN_13_16_19, GSK_BRAND_VISA,       1, 14 },

    /* Mastercard: the classic 51-55 plus the 2-series opened in 2017 */
    {   51,    55, 2, LEN_16,       GSK_BRAND_MASTERCARD, 1, 21 },
    { 2221,  2720, 4, LEN_16,       GSK_BRAND_MASTERCARD, 1, 21 },

    /* American Express */
    {   34,    34, 2, LEN_15,       GSK_BRAND_AMEX,       1, 28 },
    {   37,    37, 2, LEN_15,       GSK_BRAND_AMEX,       1, 28 },

    /* Discover */
    { 6011,  6011, 4, LEN_16_19,    GSK_BRAND_DISCOVER,   1, 45 },
    {  644,   649, 3, LEN_16_19,    GSK_BRAND_DISCOVER,   1, 28 },
    {   65,    65, 2, LEN_16_19,    GSK_BRAND_DISCOVER,   1, 25 },
    {622126,622925,6, LEN_16_19,    GSK_BRAND_DISCOVER,   1, 36 },

    /* Diners Club International */
    {  300,   305, 3, LEN_14_TO_19, GSK_BRAND_DINERS,     1, 23 },
    { 3095,  3095, 4, LEN_14,       GSK_BRAND_DINERS,     1, 48 },
    {   36,    36, 2, LEN_14_TO_19, GSK_BRAND_DINERS,     1, 21 },
    {   38,    39, 2, LEN_14_TO_19, GSK_BRAND_DINERS,     1, 18 },

    /* JCB */
    { 3528,  3589, 4, LEN_16_TO_19, GSK_BRAND_JCB,        1, 25 },

    /* Maestro: the widest length range of any scheme, which is why
     * it is the weakest filter in this table.                     */
    {   50,    50, 2, LEN_12_TO_19, GSK_BRAND_MAESTRO,    1, 20 },
    {   56,    58, 2, LEN_12_TO_19, GSK_BRAND_MAESTRO,    1, 15 },

    /* UnionPay */
    {   62,    62, 2, LEN_16_TO_19, GSK_BRAND_UNIONPAY,   1, 22 },
    {   81,    81, 2, LEN_16_TO_19, GSK_BRAND_UNIONPAY,   1, 22 },

    /* Mir */
    { 2200,  2204, 4, LEN_16,       GSK_BRAND_MIR,        1, 41 },

    /*  Regional systems below. Their ranges are widely documented
     *  but not published by an international scheme, so they are
     *  marked unverified and reported as such. They also sit under
     *  major industry identifiers 8 and 9, which ISO/IEC 7812
     *  reserves for national assignment -- whether their numbers
     *  carry a Luhn check digit at all should be confirmed against
     *  a real card before relying on this row.                    */
    { 8600,  8600, 4, LEN_16,       GSK_BRAND_UZCARD,     0, 48 },
    /*  Uzcard also issues in 5614, which sits inside the Maestro
     *  56-58 block. The longest-prefix rule resolves it: four digits
     *  beat two. Confirmed against a live card; whether the whole of
     *  5614 is Uzcard or only some hundreds is still open.       */
    { 5614,  5614, 4, LEN_16,       GSK_BRAND_UZCARD,     0, 48 },
    { 9860,  9860, 4, LEN_16,       GSK_BRAND_HUMO,       0, 48 }
};

#define K_BINS (sizeof k_bins / sizeof k_bins[0])

const char *gsk_brand_name(gsk_brand b)
{
    switch (b) {
    case GSK_BRAND_VISA:       return "visa";
    case GSK_BRAND_MASTERCARD: return "mastercard";
    case GSK_BRAND_AMEX:       return "amex";
    case GSK_BRAND_DISCOVER:   return "discover";
    case GSK_BRAND_DINERS:     return "diners";
    case GSK_BRAND_JCB:        return "jcb";
    case GSK_BRAND_MAESTRO:    return "maestro";
    case GSK_BRAND_UNIONPAY:   return "unionpay";
    case GSK_BRAND_MIR:        return "mir";
    case GSK_BRAND_UZCARD:     return "uzcard";
    case GSK_BRAND_HUMO:       return "humo";
    case GSK_BRAND_UNKNOWN:
    default:                   return "-";
    }
}

/*  Leading ndig digits as a number. Nineteen digits never fit in
 *  uint32_t, but a prefix of six does, and six is the widest range
 *  in the table.                                                  */
static uint32_t prefix_of(const uint8_t *d, uint8_t ndig)
{
    uint32_t v = 0;
    uint8_t  i;

    for (i = 0; i < ndig; i++)
        v = v * 10u + d[i];
    return v;
}

gsk_status gsk_bin_lookup(const uint8_t *d, uint8_t n, gsk_bin_result *out)
{
    size_t  i = 0;
    uint8_t best = 0;      /* width of the longest prefix matched so far */

    if (d == NULL || out == NULL)
        return GSK_E_INVALID_ARG;

    out->brand      = GSK_BRAND_UNKNOWN;
    out->prefix_hit = 0;
    out->length_ok  = 0;
    out->verified   = 0;
    out->spec       = 0;

    if (n == 0 || n > GSK_MAX_PAN_DIGITS)
        return GSK_E_INVALID_ARG;

    for (i = 0; i < n; i++)
        if (d[i] > 9u) return GSK_E_INVALID_ARG;

    for (i = 0; i < K_BINS; i++) {
        const gsk_bin_range *r = &k_bins[i];
        uint32_t             v;

        if (r->ndig > n)   continue;
        if (r->ndig < best) continue;   /* already have a longer match */

        v = prefix_of(d, r->ndig);
        if (v < r->lo || v > r->hi) continue;

        /*  A longer prefix supersedes a shorter one outright: 6011
         *  is Discover even though 6 also falls under Maestro.    */
        best            = r->ndig;
        out->prefix_hit = 1;
        out->length_ok  = (uint8_t)((r->lens & L(n)) ? 1 : 0);
        out->verified   = r->verified;
        out->spec       = r->spec;
        out->brand      = out->length_ok ? r->brand : GSK_BRAND_UNKNOWN;
    }

    return GSK_OK;
}
