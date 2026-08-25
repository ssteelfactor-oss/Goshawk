/*  code/score.c -- how much a single hit is worth believing.
 *
 *  The number is a sum of named contributions, never a formula
 *  nobody can take apart. Every point that lands in the score also
 *  sets a flag in gsk_score_result::evidence, so a finding can be
 *  argued about in front of an assessor instead of merely asserted.
 *  A confidence figure that cannot be decomposed is worse than no
 *  figure at all: it invites trust it has not earned.
 *
 *  Weights come from measurement, not intuition. On 200 KB of random
 *  digits the scanner produced 139890 Luhn-passing windows, of which
 *  20786 also matched a BIN range -- so Luhn alone removes 90% and
 *  BIN removes 85% of what is left. That ratio is why Luhn is worth
 *  a handful of points and the BIN range is worth most of the score.
 *
 *  What is NOT here: any comparison between hits. Choosing among
 *  overlapping windows needs the whole set, and a set operation has
 *  no business inside a per-item function. That step consumes this
 *  score, which is why this module comes first.
 */

#include "../include/gsk.h"

/*  Passing Luhn is the entry ticket, not evidence: every hit the
 *  scanner emits has already passed it. One digit in ten does. */
#define W_LUHN         5

/*  A prefix that lands in an assigned range with a length that range
 *  actually uses. Weighted by how narrow the range is, because that
 *  is exactly how surprising the match is: Visa's single leading
 *  digit and Uzcard's four fixed ones are not the same claim.   */
#define W_BIN_SCALE(spec)  ((int)(spec))     /* spec is 14..48      */

/*  Prefix assigned but length wrong. Weak, and deliberately so: it
 *  is what a truncated PAN looks like, and also what a random run
 *  that happens to start with 4 looks like.                     */
#define W_BIN_BADLEN   4

/*  The range came from the scheme itself rather than from public
 *  compilation. Small: it speaks to provenance of the rule, not to
 *  the strength of the match.                                    */
#define W_PUBLISHED    4

/*  Sixteen digits is what most PANs in circulation actually are. */
#define W_LEN_COMMON   6

/*  Separators in a card layout -- 4-4-4-4 or the Amex 4-6-5. Text
 *  formatted for a human to read is not a coincidence of adjacent
 *  digits, which makes this the strongest single non-BIN signal. */
#define W_GROUPED     20

/*  An F pad in BCD means something wrote a number of odd length
 *  into a packed field on purpose.                              */
#define W_BCD_PAD      8

/*  Framed by a BER-TLV tag whose length field matched the decode.
 *  The largest single weight in the table, and the measurement
 *  behind it is not subtle: blind BCD sweeping of a 112 KB binary
 *  produces about 30,000 Luhn-passing windows, while the same bytes
 *  under an anchor produce an expected count below one in a million.
 *  A structure that declares "the next eight bytes are a PAN", where
 *  those eight bytes then decode to a Luhn-valid PAN, is not
 *  something random data does.                                   */
#define W_TLV         35

/*  Degenerate digit variety. Sixteen random digits contain about
 *  eight distinct values; four or fewer is vanishingly unlikely by
 *  chance, so it indicates a filler pattern, a test number, or a
 *  synthetic run rather than a real PAN.                        */
#define W_FEW_DIGITS (-25)
#define FEW_DIGITS_MAX 4

const char *gsk_evidence_name(gsk_evidence e)
{
    switch (e) {
    case GSK_EV_LUHN:       return "luhn";
    case GSK_EV_BIN:        return "bin";
    case GSK_EV_BIN_BADLEN: return "bin-badlen";
    case GSK_EV_PUBLISHED:  return "published";
    case GSK_EV_LEN_COMMON: return "len16";
    case GSK_EV_GROUPED:    return "grouped";
    case GSK_EV_BCD_PAD:    return "bcd-pad";
    case GSK_EV_FEW_DIGITS: return "few-digits";
    case GSK_EV_TLV:        return "tlv";
    default:                return "unknown";
    }
}

static uint8_t distinct_digits(const uint8_t *d, uint8_t n)
{
    uint16_t seen = 0;
    uint8_t  i, c = 0;

    for (i = 0; i < n; i++) {
        if (d[i] > 9u) continue;
        if (seen & (uint16_t)(1u << d[i])) continue;
        seen = (uint16_t)(seen | (1u << d[i]));
        c++;
    }
    return c;
}

/*  Does the separator count match a layout a human would type?
 *  16 digits in four groups take three separators; the Amex 4-6-5
 *  layout takes two. Any other count is incidental whitespace that
 *  merely happened to fall between digits.                       */
static int grouped_layout(const gsk_hit *hit)
{
    if (hit->enc != GSK_ENC_SEPARATED) return 0;

    if (hit->n == 16 && hit->separators == 3) return 1;
    if (hit->n == 15 && hit->separators == 2) return 1;
    if (hit->n == 19 && hit->separators == 4) return 1;
    return 0;
}

gsk_status gsk_score(const gsk_hit *hit, gsk_score_result *out)
{
    gsk_bin_result bin = { 0 };
    gsk_status     st = GSK_OK;
    int            s = 0;

    if (hit == 0 || out == 0)
        return GSK_E_INVALID_ARG;

    out->score    = 0;
    out->evidence = 0;
    out->bin_spec = 0;
    out->distinct = 0;

    if (hit->n < GSK_MIN_PAN_DIGITS || hit->n > GSK_MAX_PAN_DIGITS)
        return GSK_E_INVALID_ARG;

    st = gsk_bin_lookup(hit->d, hit->n, &bin);
    if (st != GSK_OK) return st;

    out->bin_spec = bin.spec;
    out->distinct = distinct_digits(hit->d, hit->n);

    /*  Every emitted hit has passed Luhn by construction, so this
     *  flag is always set. It is recorded anyway: a reader of the
     *  evidence list should not have to know that.              */
    out->evidence |= GSK_EV_LUHN;
    s += W_LUHN;

    if (bin.brand != GSK_BRAND_UNKNOWN) {
        out->evidence |= GSK_EV_BIN;
        s += W_BIN_SCALE(bin.spec);

        if (bin.verified) {
            out->evidence |= GSK_EV_PUBLISHED;
            s += W_PUBLISHED;
        }
    } else if (bin.prefix_hit) {
        out->evidence |= GSK_EV_BIN_BADLEN;
        s += W_BIN_BADLEN;
    }

    if (hit->n == 16) {
        out->evidence |= GSK_EV_LEN_COMMON;
        s += W_LEN_COMMON;
    }

    if (grouped_layout(hit)) {
        out->evidence |= GSK_EV_GROUPED;
        s += W_GROUPED;
    }

    if (hit->pad_f) {
        out->evidence |= GSK_EV_BCD_PAD;
        s += W_BCD_PAD;
    }

    if (hit->tag != 0) {
        out->evidence |= GSK_EV_TLV;
        s += W_TLV;
    }

    if (out->distinct <= FEW_DIGITS_MAX) {
        out->evidence |= GSK_EV_FEW_DIGITS;
        s += W_FEW_DIGITS;
    }

    if (s < 0)   s = 0;
    if (s > 100) s = 100;

    out->score = (int16_t)s;
    return GSK_OK;
}
