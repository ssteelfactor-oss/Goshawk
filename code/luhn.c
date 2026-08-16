/*  code/luhn.c -- ISO/IEC 7812-1, Annex A.
 *
 *  Input is an array of values 0..9, not ASCII. Encoding conversion
 *  belongs to decode.c; there are no encodings and no separators
 *  here.
 *
 *  Running time does not depend on digit values: no early exits and
 *  no data-dependent branches. This is not a cryptographic
 *  requirement but a useful property when scanning someone else's
 *  memory -- the tool's timing profile does not track the contents
 *  of the target.
 *
 *  Luhn catches a single wrong digit and most adjacent
 *  transpositions. As a filter it still admits roughly 10% of random
 *  numbers of the right length. IMEI uses Luhn too. Luhn alone is
 *  not detection -- it is only the first rung of the ladder.
 */

#include "../include/gsk.h"

/*  Doubling with fold-back: 0..9 -> 0,2,4,6,8,1,3,5,7,9.
 *  A table instead of (2x > 9 ? 2x - 9 : 2x) -- no branch.  */
static const uint8_t gsk_dbl[10] = { 0, 2, 4, 6, 8, 1, 3, 5, 7, 9 };

/*  Sum over n digits where the last one (index n-1) is the check
 *  digit. Every second digit is doubled, counting right to left
 *  starting at the check digit.                                    */
static uint32_t luhn_sum(const uint8_t *d, uint8_t n)
{
    uint32_t sum = 0;
    uint8_t  i = 0;

    for (i = 0; i < n; i++) {
        uint8_t v = d[n - 1u - i];          /* right to left          */
        sum += (i & 1u) ? gsk_dbl[v] : v;   /* i=0 is the check digit */
    }
    return sum;
}

int gsk_luhn_check(const uint8_t *d, uint8_t n)
{
    uint8_t i = 0;

    if (d == NULL || n < 2u || n > GSK_MAX_PAN_DIGITS)
        return 0;

    for (i = 0; i < n; i++)
        if (d[i] > 9u) return 0;

    return (luhn_sum(d, n) % 10u) == 0u;
}

/*  Check digit for n digits that do not yet include one. The parity
 *  is shifted by one relative to verification. Used only by the
 *  corpus generator.                                                */
uint8_t gsk_luhn_checkdigit(const uint8_t *d, uint8_t n)
{
    uint32_t sum = 0;
    uint8_t  i = 0;

    if (d == NULL || n == 0u || n >= GSK_MAX_PAN_DIGITS)
        return 0xFFu;

    for (i = 0; i < n; i++) {
        uint8_t v = d[n - 1u - i];
        if (v > 9u) return 0xFFu;
        sum += (i & 1u) ? v : gsk_dbl[v];   /* shifted parity         */
    }
    return (uint8_t)((10u - (sum % 10u)) % 10u);
}
