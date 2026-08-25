/*  code/scan_naive.c -- the reference scanner.
 *
 *  Answers the question decode.c cannot: "where in this buffer are
 *  there card numbers", as opposed to "what digits start at exactly
 *  this byte".
 *
 *  The method is the dumbest one that can be complete: every byte
 *  offset, every requested encoding, every window of 13..19 digits
 *  that passes Luhn. Overlapping windows are all emitted. Nothing is
 *  suppressed, ranked or deduplicated.
 *
 *  Slowness is not an oversight. This module exists to be the oracle
 *  against which prefilter.c is later measured -- a prefilter is only
 *  worth having if it finds everything this finds, and that claim is
 *  unverifiable if the reference has already discarded candidates of
 *  its own accord. For the same reason there is no BIN check here:
 *  false positives are the expected output, not a defect.
 */

#include "../include/gsk.h"

/*  Iteration order is fixed rather than derived from the mask, so a
 *  run is reproducible regardless of how the caller composed it. */
static const gsk_encoding k_order[] = {
    GSK_ENC_ASCII,
    GSK_ENC_SEPARATED,
    GSK_ENC_UTF16LE,
    GSK_ENC_UTF16BE,
    GSK_ENC_BCD,
    GSK_ENC_EBCDIC
};

#define K_ORDER_N (sizeof k_order / sizeof k_order[0])

/*  Separators inside a prefix window.
 *
 *  gsk_digits::separators counts the whole decoded run, but a window
 *  of L digits may be shorter than that run. Under SEPARATED every
 *  consumed byte is either a digit or a separator, so the count for
 *  the window follows exactly from its byte extent. No other encoding
 *  has separators at all.
 *
 *  This is derivation, not re-parsing: the decoder still owns the
 *  rules, this only reads its output.                              */
static uint8_t seps_in_window(const gsk_digits *dg, gsk_encoding enc,
                              uint8_t take)
{
    uint32_t span = 0;

    if (enc != GSK_ENC_SEPARATED || take == 0) return 0;

    span = dg->dend[take - 1u];
    if (span <= take) return 0;

    span -= take;
    return (span > 0xFFu) ? 0xFFu : (uint8_t)span;
}

gsk_status gsk_scan_naive(const uint8_t *buf, size_t len,
                          unsigned enc_mask, gsk_hit_fn cb, void *ctx)
{
    size_t e, off;

    if (buf == NULL || cb == NULL)
        return GSK_E_INVALID_ARG;
    if ((enc_mask & GSK_ENC_ALL) == 0u)
        return GSK_E_INVALID_ARG;
    if (len == 0)
        return GSK_OK;

    for (e = 0; e < K_ORDER_N; e++) {
        gsk_encoding enc = k_order[e];

        if ((enc_mask & (unsigned)enc) == 0u) continue;

        for (off = 0; off < len; off++) {
            gsk_candidate cand = { 0 };
            gsk_digits    dg = { 0 };
            gsk_status    st = GSK_OK;
            size_t        rest = len - off;
            uint8_t       take = 0;

            cand.offset = (uint64_t)off;
            cand.span   = (rest > 0xFFFFFFFFu) ? 0xFFFFFFFFu
                                               : (uint32_t)rest;
            cand.enc    = enc;

            st = gsk_decode(buf, len, &cand, &dg);

            /*  NOT_CANDIDATE and MALFORMED are the ordinary answer at
             *  the overwhelming majority of offsets. Only a genuine
             *  argument error is worth aborting the scan for.     */
            if (st == GSK_E_INVALID_ARG) return st;
            if (st != GSK_OK) continue;

            for (take = GSK_MIN_PAN_DIGITS; take <= dg.n; take++) {
                gsk_hit hit;
                uint8_t i;

                if (!gsk_luhn_check(dg.d, take)) continue;

                hit.offset     = (uint64_t)off;
                hit.span       = dg.dend[take - 1u];
                hit.enc        = enc;
                hit.n          = take;
                hit.separators = seps_in_window(&dg, enc, take);

                /*  Nothing framed this hit; it was found by sweeping.
                 *  score.c weighs that difference heavily.        */
                hit.tag        = 0;

                /*  A buffer scan has no idea where the bytes came
                 *  from. Saying so is the honest answer.        */
                hit.region     = GSK_REGION_UNKNOWN;
                hit.writable   = 0;

                /*  The F pad sits in the low nibble of the final
                 *  byte, so it is only part of a window that runs to
                 *  the end of the decoded run.                    */
                hit.pad_f = (uint8_t)((dg.pad_f && take == dg.n) ? 1 : 0);

                for (i = 0; i < take; i++)          hit.d[i] = dg.d[i];
                for (; i < GSK_MAX_PAN_DIGITS; i++) hit.d[i] = 0;

                cb(&hit, ctx);
            }
        }
    }

    return GSK_OK;
}
