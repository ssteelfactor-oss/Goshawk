/*  code/main.c -- skeleton, built-in self-test and manual probe.
 *
 *  Tests live inside the binary rather than in an external
 *  framework: the project has zero dependencies, and that must hold
 *  for its tests as well. Every new module adds its own section and
 *  its own flag.
 *
 *  The probe (--luhn, --decode-hex, --decode-file) is scaffolding: a
 *  way to point the finished modules at specific bytes while no
 *  scanner exists yet. It carries no logic of its own.
 *
 *  Usage:
 *      goshawk --self-test [luhn|decode|bin|score|scan|tlv|mem|arb|redact|all]
 *      goshawk --luhn 4111111111111111
 *      goshawk --decode-hex 41111111111111 [--enc bcd] [--offset N]
 *      goshawk --decode-file dump.bin [--enc ascii] [--offset N] [--span N]
 *      goshawk --scan-file dump.bin [--enc ascii]
 *      goshawk --corpus test\basic.recipe
 *      goshawk --version
 */

/*  Must precede <stdio.h>: without it MSVC raises C4996 on fopen,
 *  and /WX turns that warning into a build failure.               */
#if defined(_MSC_VER)
#  define _CRT_SECURE_NO_WARNINGS 1
#endif

#include "../include/gsk.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------ */
/*  exit codes                                                         */
/* ------------------------------------------------------------------ */

/*  Values follow the BSD sysexits.h convention. That header is not
 *  portable to Windows, so the three codes actually used are spelled
 *  out here rather than pulled in -- but the numbers are kept
 *  identical, because a script wrapping this tool has to be able to
 *  tell "you typed it wrong" apart from "the file is bad" apart from
 *  "I am broken", and inventing a private numbering for that would
 *  serve nobody.
 *
 *  The distinction earns its keep in CI: a usage error means the
 *  invocation is wrong and every later run will fail the same way,
 *  while a data error means this one input is bad. Collapsing both
 *  into 1 loses that, and 1 is reserved for the honest case -- the
 *  tool ran correctly and the answer was "failed".                */
#define EX_OK        0    /* ran, and the result was a pass          */
#define EX_FAILED    1    /* ran correctly; checks did not pass      */
#define EX_USAGE    64    /* bad arguments -- the caller's mistake   */
#define EX_DATAERR  65    /* input could not be read or parsed       */
#define EX_SOFTWARE 70    /* internal error -- this tool's mistake   */
#define EX_ACCESS   77    /* the OS refused; not the caller's fault  */
#define EX_UNSUPPORTED 69 /* asked for something this platform lacks */

/* ------------------------------------------------------------------ */
/*  test harness                                                       */
/* ------------------------------------------------------------------ */

static unsigned g_checks;
static unsigned g_failed;
static int      g_verbose;

static void check(int cond, const char *what)
{
    g_checks++;
    if (!cond) {
        g_failed++;
        fprintf(stderr, "  FAIL  %s\n", what);
    } else if (g_verbose) {
        fprintf(stderr, "  ok    %s\n", what);
    }
}

/*  Status comparison: on mismatch it prints both names, not just
 *  "did not match".                                                */
static void check_st(gsk_status got, gsk_status want, const char *what)
{
    g_checks++;
    if (got != want) {
        g_failed++;
        fprintf(stderr, "  FAIL  %s (got '%s', want '%s')\n",
                what, gsk_strerror(got), gsk_strerror(want));
    } else if (g_verbose) {
        fprintf(stderr, "  ok    %s [%s]\n", what, gsk_strerror(got));
    }
}

static void section(const char *name)
{
    fprintf(stderr, "[%s]\n", name);
}

/*  ASCII digit string -> array of values 0..9. Separators are
 *  skipped; digits past GSK_MAX_PAN_DIGITS are dropped.            */
static uint8_t to_digits(const char *s, uint8_t *out)
{
    uint8_t n = 0;
    while (*s && n < GSK_MAX_PAN_DIGITS) {
        if (*s >= '0' && *s <= '9') out[n++] = (uint8_t)(*s - '0');
        s++;
    }
    return n;
}

/* ------------------------------------------------------------------ */
/*  tests: luhn.c                                                      */
/* ------------------------------------------------------------------ */

/*  Numbers from ranges PUBLISHED by the card brands for testing.
 *  Real card numbers never appear in this project's sources: once
 *  in git history, they cannot be taken back out.               */
static const char *k_valid[] = {
    "4111111111111111",   /* Visa        */
    "4012888888881881",   /* Visa        */
    "5555555555554444",   /* Mastercard  */
    "5105105105105100",   /* Mastercard  */
    "378282246310005",    /* Amex        */
    "371449635398431",    /* Amex        */
    "6011111111111117",   /* Discover    */
    "3530111333300000",   /* JCB         */
    "30569309025904",     /* Diners, 14  */
    NULL
};

static const char *k_invalid[] = {
    "4111111111111112",   /* check digit broken        */
    "4111111111111121",   /* adjacent transposition    */
    "5555555555554443",
    "378282246310006",
    NULL
};

static void test_luhn(void)
{
    uint8_t d[GSK_MAX_PAN_DIGITS] = { 0 };
    uint8_t n, i;
    char    msg[64] = { 0 };

    section("luhn");

    for (i = 0; k_valid[i]; i++) {
        n = to_digits(k_valid[i], d);
        snprintf(msg, sizeof msg, "valid %s", k_valid[i]);
        check(gsk_luhn_check(d, n) == 1, msg);
    }

    for (i = 0; k_invalid[i]; i++) {
        n = to_digits(k_invalid[i], d);
        snprintf(msg, sizeof msg, "invalid %s", k_invalid[i]);
        check(gsk_luhn_check(d, n) == 0, msg);
    }

    /* boundary conditions */
    check(gsk_luhn_check(NULL, 16) == 0, "null pointer rejected");
    n = to_digits("4111111111111111", d);
    check(gsk_luhn_check(d, 0) == 0,  "n=0 rejected");
    check(gsk_luhn_check(d, 1) == 0,  "n=1 rejected");
    check(gsk_luhn_check(d, 20) == 0, "n>19 rejected");

    /*  A value outside 0..9 must be rejected BEFORE any arithmetic.
     *  At n=16 index 14 lands on a doubled position, so without the
     *  guard gsk_dbl[15] reads past the end of a 10-element array.
     *  The doubled position is the one that matters: on a plain
     *  position the test would pass for the wrong reason -- because
     *  the sum broke, not because the guard held.                  */
    n = to_digits("4111111111111111", d);
    d[14] = 0x0F;
    check(gsk_luhn_check(d, n) == 0, "digit>9 at doubled position rejected");

    n = to_digits("4111111111111111", d);
    d[13] = 0x0F;
    check(gsk_luhn_check(d, n) == 0, "digit>9 at plain position rejected");

    n = to_digits("4111111111111111", d);
    d[14] = 0x0F;
    check(gsk_luhn_checkdigit(d, (uint8_t)(n - 1)) == 0xFF,
          "checkdigit: digit>9 rejected");

    /* generation and verification must agree */
    for (i = 0; k_valid[i]; i++) {
        uint8_t full[GSK_MAX_PAN_DIGITS];
        uint8_t cd;

        n  = to_digits(k_valid[i], full);
        cd = gsk_luhn_checkdigit(full, (uint8_t)(n - 1));
        snprintf(msg, sizeof msg, "checkdigit roundtrip %s", k_valid[i]);
        check(cd == full[n - 1], msg);
    }

    check(gsk_luhn_checkdigit(NULL, 15) == 0xFF, "checkdigit null rejected");
    check(gsk_luhn_checkdigit(d, 0)     == 0xFF, "checkdigit n=0 rejected");
    check(gsk_luhn_checkdigit(d, GSK_MAX_PAN_DIGITS) == 0xFF,
          "checkdigit n=max rejected");
}

/* ------------------------------------------------------------------ */
/*  tests: decode.c                                                    */
/* ------------------------------------------------------------------ */

static int digits_equal(const gsk_digits *dg, const char *expect)
{
    uint8_t exp[GSK_MAX_PAN_DIGITS] = { 0 };
    uint8_t n = to_digits(expect, exp);
    uint8_t i;

    if (dg->n != n) return 0;
    for (i = 0; i < n; i++)
        if (dg->d[i] != exp[i]) return 0;
    return 1;
}

static gsk_status run_decode(const uint8_t *buf, size_t len,
                             gsk_encoding enc, gsk_digits *dg)
{
    gsk_candidate c = { 0 };
    c.offset = 0;
    c.span   = (uint32_t)len;
    c.enc    = enc;
    return gsk_decode(buf, len, &c, dg);
}

static void test_decode_ascii(void)
{
    gsk_digits dg = { 0 };
    gsk_status st = GSK_OK;
    const uint8_t plain[] = "4111111111111111";
    const uint8_t tail[]  = "4111111111111111X trailing";
    const uint8_t shortn[]= "411111111111";          /* 12 digits */

    st = run_decode(plain, sizeof plain - 1, GSK_ENC_ASCII, &dg);
    check_st(st, GSK_OK, "ascii: plain ok");
    check(digits_equal(&dg, "4111111111111111"), "ascii: digits match");
    check(dg.consumed == 16, "ascii: consumed = 16");
    check(dg.truncated == 0, "ascii: not truncated");

    st = run_decode(tail, sizeof tail - 1, GSK_ENC_ASCII, &dg);
    check_st(st, GSK_OK, "ascii: stops at non-digit");
    check(dg.n == 16 && dg.consumed == 16, "ascii: consumed excludes tail");

    st = run_decode(shortn, sizeof shortn - 1, GSK_ENC_ASCII, &dg);
    check_st(st, GSK_E_NOT_CANDIDATE, "ascii: 12 digits -> not candidate");
}

static void test_decode_truncation(void)
{
    gsk_digits dg = { 0 };
    gsk_status st = GSK_OK;
    const uint8_t longrun[] = "12345678901234567890123456789";  /* 29 */

    st = run_decode(longrun, sizeof longrun - 1, GSK_ENC_ASCII, &dg);
    check_st(st, GSK_OK, "trunc: long run decodes");
    check(dg.n == GSK_MAX_PAN_DIGITS, "trunc: capped at 19");
    check(dg.truncated == 1, "trunc: flag set");
}

static void test_decode_utf16(void)
{
    gsk_digits dg = { 0 };
    gsk_status st = GSK_OK;
    /*  "4111111111111111" in UTF-16 plus a 33rd digit byte with no
     *  pair, to exercise odd-length behaviour.                    */
    uint8_t le[33] = { 0 };
    uint8_t be[33] = { 0 };
    const char *src = "4111111111111111";
    int i;

    for (i = 0; i < 16; i++) {
        le[i * 2]     = (uint8_t)src[i];
        le[i * 2 + 1] = 0x00;
        be[i * 2]     = 0x00;
        be[i * 2 + 1] = (uint8_t)src[i];
    }
    le[32] = (uint8_t)'7';
    be[32] = (uint8_t)'7';

    st = run_decode(le, 32, GSK_ENC_UTF16LE, &dg);
    check_st(st, GSK_OK, "utf16le: ok");
    check(digits_equal(&dg, src), "utf16le: digits match");
    check(dg.consumed == 32, "utf16le: consumed = 32");

    st = run_decode(be, 32, GSK_ENC_UTF16BE, &dg);
    check_st(st, GSK_OK, "utf16be: ok");
    check(digits_equal(&dg, src), "utf16be: digits match");

    /* LE data read as BE must not decode */
    st = run_decode(le, 32, GSK_ENC_UTF16BE, &dg);
    check_st(st, GSK_E_NOT_CANDIDATE, "utf16: LE data rejected as BE");

    /*  Odd length: the last byte is a digit with no paired zero. The
     *  decoder must stop without reading p[i+1] past the end. On an
     *  even-length buffer this bug does not show, so the test has to
     *  use an odd one.                                            */
    st = run_decode(le, 33, GSK_ENC_UTF16LE, &dg);
    check_st(st, GSK_OK, "utf16le: odd-length buffer ok");
    check(dg.n == 16 && dg.consumed == 32,
          "utf16le: odd tail byte not consumed");

    st = run_decode(be, 33, GSK_ENC_UTF16BE, &dg);
    check_st(st, GSK_OK, "utf16be: odd-length buffer ok");
    check(dg.consumed == 32, "utf16be: odd tail byte not consumed");

    /*  A single byte: the loop must not run at all. */
    st = run_decode(le, 1, GSK_ENC_UTF16LE, &dg);
    check_st(st, GSK_E_NOT_CANDIDATE, "utf16le: single byte rejected");
}

static void test_decode_separated(void)
{
    gsk_digits dg = { 0 };
    gsk_status st = GSK_OK;
    const uint8_t spaces[] = "4111 1111 1111 1111";
    const uint8_t dashes[] = "4111-1111-1111-1111";
    const uint8_t trail[]  = "4111 1111 1111 1111   ";
    const uint8_t stop[]   = "4111 1111 1111 1111 tail";
    const uint8_t lead[]   = " 4111111111111111";

    st = run_decode(spaces, sizeof spaces - 1, GSK_ENC_SEPARATED, &dg);
    check_st(st, GSK_OK, "sep: spaces ok");
    check(digits_equal(&dg, "4111111111111111"), "sep: digits match");
    check(dg.separators == 3, "sep: 3 separators counted");
    check(dg.consumed == 19, "sep: consumed = 19");

    st = run_decode(dashes, sizeof dashes - 1, GSK_ENC_SEPARATED, &dg);
    check_st(st, GSK_OK, "sep: dashes ok");
    check(dg.separators == 3, "sep: dashes counted");

    /*  consumed and separators must describe the same region. The
     *  mismatch was found by the manual probe: a trailing separator
     *  fell outside consumed but was still counted.               */
    st = run_decode(trail, sizeof trail - 1, GSK_ENC_SEPARATED, &dg);
    check_st(st, GSK_OK, "sep: trailing spaces ok");
    check(dg.consumed == 19, "sep: consumed excludes trailing separators");
    check(dg.separators == 3, "sep: separators exclude trailing too");

    st = run_decode(stop, sizeof stop - 1, GSK_ENC_SEPARATED, &dg);
    check_st(st, GSK_OK, "sep: stops at non-separator tail");
    check(dg.consumed == 19 && dg.separators == 3,
          "sep: separator before tail word not counted");

    st = run_decode(lead, sizeof lead - 1, GSK_ENC_SEPARATED, &dg);
    check_st(st, GSK_E_NOT_CANDIDATE, "sep: leading separator rejected");
}

static void test_decode_bcd(void)
{
    gsk_digits dg = { 0 };
    gsk_status st = GSK_OK;
    /* 4111111111111111 -- 16 digits, exactly 8 bytes, no padding */
    const uint8_t even[8]  = { 0x41,0x11,0x11,0x11,0x11,0x11,0x11,0x11 };
    /* 411111111111111 -- 15 digits, 8 bytes with a trailing F pad  */
    const uint8_t odd[8]   = { 0x41,0x11,0x11,0x11,0x11,0x11,0x11,0x1F };
    /* F in the middle -- not BCD */
    const uint8_t midf[8]  = { 0x41,0x11,0x1F,0x11,0x11,0x11,0x11,0x11 };
    /* nibble A -- not BCD */
    const uint8_t bad[8]   = { 0x41,0x11,0xA1,0x11,0x11,0x11,0x11,0x11 };

    st = run_decode(even, sizeof even, GSK_ENC_BCD, &dg);
    check_st(st, GSK_OK, "bcd: even ok");
    check(digits_equal(&dg, "4111111111111111"), "bcd: digits match");
    check(dg.pad_f == 0, "bcd: no padding flag");
    check(dg.consumed == 8, "bcd: consumed = 8");

    st = run_decode(odd, sizeof odd, GSK_ENC_BCD, &dg);
    check_st(st, GSK_OK, "bcd: odd length ok");
    check(dg.n == 15, "bcd: 15 digits");
    check(dg.pad_f == 1, "bcd: padding flag set");
    check(dg.consumed == 8, "bcd: consumed = 8 with padding");

    /*  A bad nibble ends the run rather than voiding it. Both of
     *  these stop after four digits, which is below the minimum, so
     *  the pipeline answer is "not a candidate" -- the same answer
     *  ASCII gives for a short digit run.                        */
    st = run_decode(midf, sizeof midf, GSK_ENC_BCD, &dg);
    check_st(st, GSK_E_NOT_CANDIDATE, "bcd: F in middle ends the run");
    check(dg.n == 5 && dg.consumed == 3, "bcd: F in middle keeps prefix");
    check(dg.pad_f == 1, "bcd: mid F recorded as pad");

    st = run_decode(bad, sizeof bad, GSK_ENC_BCD, &dg);
    check_st(st, GSK_E_NOT_CANDIDATE, "bcd: nibble>9 ends the run");
    check(dg.n == 4, "bcd: nibble>9 keeps prefix");

    /*  The regression this rule was written for: a real PAN packed
     *  as BCD, followed by bytes that are not BCD at all. The old
     *  rule discarded the whole region and the number vanished. */
    {
        const uint8_t tail[12] = { 0x86,0x00,0x12,0x34,0x56,0x78,0x90,0x12,
                                   0x08,0xFF,0x70,0x04 };
        st = run_decode(tail, sizeof tail, GSK_ENC_BCD, &dg);
        check_st(st, GSK_OK, "bcd: pan followed by non-bcd still decodes");
        check(dg.n == 18, "bcd: stops at the bad nibble");
        check(dg.d[0] == 8 && dg.d[1] == 6 && dg.d[2] == 0 && dg.d[3] == 0,
              "bcd: leading digits intact");
        check(gsk_luhn_check(dg.d, 16) == 1, "bcd: 16-digit window passes luhn");
    }
}

static void test_decode_ebcdic(void)
{
    gsk_digits dg = { 0 };
    gsk_status st = GSK_OK;
    uint8_t buf[16] = { 0 };
    const char *src = "4111111111111111";
    int i;

    for (i = 0; i < 16; i++)
        buf[i] = (uint8_t)(0xF0 + (src[i] - '0'));

    st = run_decode(buf, sizeof buf, GSK_ENC_EBCDIC, &dg);
    check_st(st, GSK_OK, "ebcdic: ok");
    check(digits_equal(&dg, src), "ebcdic: digits match");

    /* ASCII data must not decode as EBCDIC */
    st = run_decode((const uint8_t *)src, 16, GSK_ENC_EBCDIC, &dg);
    check_st(st, GSK_E_NOT_CANDIDATE, "ebcdic: ascii data rejected");
}

static void test_decode_bounds(void)
{
    gsk_digits    dg = { 0 };
    gsk_candidate c = { 0 };
    gsk_status    st = GSK_OK;
    const uint8_t buf[] = "4111111111111111";

    /*  Initialising is mandatory: the decoder must reject NULL before
     *  reading the candidate, but passing an uninitialised struct is
     *  still wrong -- both /W4 and static analysis flag it.       */
    c.offset = 0; c.span = 16; c.enc = GSK_ENC_ASCII;

    st = gsk_decode(NULL, 16, &c, &dg);
    check_st(st, GSK_E_INVALID_ARG, "bounds: null buf");

    st = gsk_decode(buf, 16, NULL, &dg);
    check_st(st, GSK_E_INVALID_ARG, "bounds: null cand");

    st = gsk_decode(buf, 16, &c, NULL);
    check_st(st, GSK_E_INVALID_ARG, "bounds: null out");

    c.offset = 100; c.span = 16; c.enc = GSK_ENC_ASCII;
    st = gsk_decode(buf, 16, &c, &dg);
    check_st(st, GSK_E_INVALID_ARG, "bounds: offset past end");

    c.offset = 16; c.span = 16;
    st = gsk_decode(buf, 16, &c, &dg);
    check_st(st, GSK_E_INVALID_ARG, "bounds: offset == len");

    /* span larger than the remainder is clamped, not read past */
    c.offset = 0; c.span = 1000;
    st = gsk_decode(buf, 16, &c, &dg);
    check(st == GSK_OK && dg.n == 16, "bounds: span clamped to len");

    /* span shorter than the run limits the read */
    c.offset = 0; c.span = 14;
    st = gsk_decode(buf, 16, &c, &dg);
    check(st == GSK_OK && dg.n == 14, "bounds: span limits read");

    c.offset = 0; c.span = 0;
    st = gsk_decode(buf, 16, &c, &dg);
    check_st(st, GSK_E_INVALID_ARG, "bounds: zero span");

    c.offset = 0; c.span = 16; c.enc = (gsk_encoding)0x800;
    st = gsk_decode(buf, 16, &c, &dg);
    check_st(st, GSK_E_INVALID_ARG, "bounds: unknown encoding");
}

static void test_decode(void)
{
    section("decode");
    test_decode_ascii();
    test_decode_truncation();
    test_decode_utf16();
    test_decode_separated();
    test_decode_bcd();
    test_decode_ebcdic();
    test_decode_bounds();
}



/* ------------------------------------------------------------------ */
/*  tests: bin.c                                                       */
/* ------------------------------------------------------------------ */

static gsk_bin_result bin_of(const char *s)
{
    gsk_bin_result r = { 0 };
    uint8_t        d[GSK_MAX_PAN_DIGITS] = { 0 };
    uint8_t        n = 0;

    n = to_digits(s, d);

    if (gsk_bin_lookup(d, n, &r) != GSK_OK) {
        r.brand = GSK_BRAND_UNKNOWN;
        r.prefix_hit = 0; r.length_ok = 0; r.verified = 0;
    }
    return r;
}

static void check_brand(const char *num, gsk_brand want, const char *what)
{
    gsk_bin_result r = bin_of(num);
    char           msg[96] = { 0 };

    g_checks++;
    if (r.brand != want) {
        g_failed++;
        fprintf(stderr, "  FAIL  %s (got '%s', want '%s')\n",
                what, gsk_brand_name(r.brand), gsk_brand_name(want));
    } else if (g_verbose) {
        snprintf(msg, sizeof msg, "%s [%s]", what, gsk_brand_name(r.brand));
        fprintf(stderr, "  ok    %s\n", msg);
    }
}

static void test_bin(void)
{
    gsk_bin_result r = { 0 };
    uint8_t        d[GSK_MAX_PAN_DIGITS] = { 0 };
    uint8_t        n = 0;

    section("bin");

    check_brand("4111111111111111", GSK_BRAND_VISA,       "visa 16");
    check_brand("4111111111111",    GSK_BRAND_VISA,       "visa 13");
    check_brand("5555555555554444", GSK_BRAND_MASTERCARD, "mc 51-55");
    check_brand("2221000000000009", GSK_BRAND_MASTERCARD, "mc 2-series low");
    check_brand("2720999999999999", GSK_BRAND_MASTERCARD, "mc 2-series high");
    check_brand("378282246310005",  GSK_BRAND_AMEX,       "amex 37");
    check_brand("343434343434343",  GSK_BRAND_AMEX,       "amex 34");
    check_brand("6011111111111117", GSK_BRAND_DISCOVER,   "discover 6011");
    check_brand("3530111333300000", GSK_BRAND_JCB,        "jcb 3528-3589");
    check_brand("30569309025904",   GSK_BRAND_DINERS,     "diners 300-305");
    check_brand("6200000000000000", GSK_BRAND_UNIONPAY,   "unionpay 62");
    check_brand("2200000000000000", GSK_BRAND_MIR,        "mir 2200");
    check_brand("8600000000000000", GSK_BRAND_UZCARD,     "uzcard 8600");
    check_brand("9860000000000000", GSK_BRAND_HUMO,       "humo 9860");

    /*  The longer prefix must win: 6011 is Discover although 6 as a
     *  whole is Maestro territory, and 2200 is Mir although 2221-2720
     *  belongs to Mastercard.                                      */
    check_brand("5612345678901234", GSK_BRAND_MAESTRO,    "maestro 56");
    check_brand("2204000000000000", GSK_BRAND_MIR,        "mir beats mc");
    check_brand("2221000000000009", GSK_BRAND_MASTERCARD, "mc beats nothing");

    /*  Prefix assigned, length not used by that scheme. This is the
     *  case that must stay distinguishable from an unassigned
     *  prefix -- it is what a truncated PAN looks like.           */
    r = bin_of("5555555555554");            /* 13 digits, mc wants 16 */
    check(r.prefix_hit == 1, "bin: mc 13 digits -> prefix hit");
    check(r.length_ok == 0,  "bin: mc 13 digits -> length rejected");
    check(r.brand == GSK_BRAND_UNKNOWN, "bin: mc 13 digits -> no brand");

    /*  Shapes of the two false positives seen in real corpora. The
     *  numbers here are synthetic: only published test ranges and
     *  constructed values belong in a repository, never a number
     *  that was ever issued to anyone.                          */
    r = bin_of("2198765432109");   /* an unassigned 2-series prefix */
    check(r.prefix_hit == 0, "bin: 2154 unassigned");
    check(r.brand == GSK_BRAND_UNKNOWN, "bin: 2154 rejected");

    /*  5614 is Uzcard, and the longer prefix must beat the Maestro
     *  block it sits inside.                                     */
    check_brand("5614123456789012", GSK_BRAND_UZCARD, "uzcard 5614 beats maestro");

    /*  Its 14-digit prefix keeps the same leading digits but Uzcard
     *  uses only length 16, so BIN now rejects on length alone --
     *  the nested window that BIN could not touch before.        */
    r = bin_of("56141234567890");
    check(r.prefix_hit == 1, "bin: nested window still hits the prefix");
    check(r.brand == GSK_BRAND_UNKNOWN,
          "bin: nested window rejected on length");

    /*  Regional rows are reported as unverified so a report can say
     *  where the claim came from.                                */
    r = bin_of("8600000000000000");
    check(r.verified == 0, "bin: uzcard marked unverified");
    r = bin_of("4111111111111111");
    check(r.verified == 1, "bin: visa marked verified");

    /* argument checks */
    n = to_digits("4111111111111111", d);
    check_st(gsk_bin_lookup(NULL, n, &r), GSK_E_INVALID_ARG,
             "bin: null digits rejected");
    check_st(gsk_bin_lookup(d, n, NULL), GSK_E_INVALID_ARG,
             "bin: null out rejected");
    check_st(gsk_bin_lookup(d, 0, &r), GSK_E_INVALID_ARG,
             "bin: n=0 rejected");
    check_st(gsk_bin_lookup(d, 20, &r), GSK_E_INVALID_ARG,
             "bin: n>19 rejected");
    d[3] = 0x0F;
    check_st(gsk_bin_lookup(d, n, &r), GSK_E_INVALID_ARG,
             "bin: digit>9 rejected");
}


/* ------------------------------------------------------------------ */
/*  tests: score.c                                                     */
/* ------------------------------------------------------------------ */

static gsk_hit hit_of(const char *num, gsk_encoding enc, uint8_t seps)
{
    gsk_hit h = { 0 };
    uint8_t i = 0;

    h.offset = 0; h.enc = enc; h.separators = seps; h.pad_f = 0;
    h.region = GSK_REGION_UNKNOWN; h.writable = 0; h.tag = 0;
    h.n = to_digits(num, h.d);
    h.span = h.n;
    for (i = h.n; i < GSK_MAX_PAN_DIGITS; i++) h.d[i] = 0;
    return h;
}

static int16_t score_of(const char *num, gsk_encoding enc, uint8_t seps)
{
    gsk_hit          h  = hit_of(num, enc, seps);
    gsk_score_result sc;

    if (gsk_score(&h, &sc) != GSK_OK) return -1;
    return sc.score;
}

static void test_score(void)
{
    gsk_hit          h =  { 0 };
    gsk_score_result sc = { 0 };

    section("score");

    /*  A narrow range must outscore a wide one on otherwise equal
     *  evidence. This is the whole point of the spec column.    */
    check(score_of("8600123456789012", GSK_ENC_ASCII, 0) >
          score_of("4111111111111111", GSK_ENC_ASCII, 0),
          "score: uzcard outscores visa");
    check(score_of("5321987654321099", GSK_ENC_ASCII, 0) >
          score_of("5612345678901234", GSK_ENC_ASCII, 0),
          "score: mastercard outscores maestro");

    /*  An unassigned prefix must score near the floor: Luhn alone is
     *  a one-in-ten filter and worth almost nothing.            */
    check(score_of("2198765432109", GSK_ENC_ASCII, 0) < 10,
          "score: unassigned prefix scores low");

    /*  Formatting is the strongest non-BIN signal, so the same
     *  digits laid out for a human must score higher.           */
    check(score_of("5321987654321099", GSK_ENC_SEPARATED, 3) >
          score_of("5321987654321099", GSK_ENC_ASCII, 0),
          "score: grouped layout raises the score");

    /*  Degenerate digit variety must pull the score down even when
     *  the BIN is real -- that is what test numbers look like.  */
    h = hit_of("4111111111111111", GSK_ENC_ASCII, 0);
    check(gsk_score(&h, &sc) == GSK_OK, "score: ok");
    check((sc.evidence & GSK_EV_FEW_DIGITS) != 0,
          "score: two distinct digits flagged");
    check(sc.distinct == 2, "score: distinct counted");

    h = hit_of("5321987654321099", GSK_ENC_ASCII, 0);
    check(gsk_score(&h, &sc) == GSK_OK, "score: real pan ok");
    check((sc.evidence & GSK_EV_FEW_DIGITS) == 0,
          "score: real pan not flagged as degenerate");
    check((sc.evidence & GSK_EV_BIN) != 0, "score: bin evidence set");
    check((sc.evidence & GSK_EV_LEN_COMMON) != 0, "score: len16 set");

    /* bounds */
    check(gsk_score(NULL, &sc) == GSK_E_INVALID_ARG, "score: null hit");
    h = hit_of("5321987654321099", GSK_ENC_ASCII, 0);
    check(gsk_score(&h, NULL) == GSK_E_INVALID_ARG, "score: null out");
    h.n = 5;
    check(gsk_score(&h, &sc) == GSK_E_INVALID_ARG, "score: short n rejected");
    h.n = 20;
    check(gsk_score(&h, &sc) == GSK_E_INVALID_ARG, "score: long n rejected");
}

/* ------------------------------------------------------------------ */
/*  tests: scan_naive.c                                                */
/* ------------------------------------------------------------------ */

typedef struct {
    unsigned count;
    uint64_t first_offset;
    uint8_t  first_n;
    uint32_t first_span;
    uint8_t  first_region;
    uint8_t  first_writable;
    unsigned longest;
} scan_tally;

static void tally_cb(const gsk_hit *hit, void *ctx)
{
    scan_tally *t = (scan_tally *)ctx;

    if (t->count == 0) {
        t->first_offset   = hit->offset;
        t->first_n        = hit->n;
        t->first_span     = hit->span;
        t->first_region   = hit->region;
        t->first_writable = hit->writable;
    }
    if (hit->n > t->longest) t->longest = hit->n;
    t->count++;
}

static void tally_clear(scan_tally *t)
{
    t->count = 0; t->first_offset = 0; t->first_n = 0;
    t->first_span = 0; t->longest = 0;
    t->first_region = 0; t->first_writable = 0;
}

static void test_scan(void)
{
    scan_tally t = { 0 };
    gsk_status st = GSK_OK;

    /*  A PAN embedded in junk, which is the only shape that matters
     *  in practice and the one decode.c alone cannot handle.      */
    const uint8_t buried[] = "xxxx4111111111111111yyyy";
    /*  Digits either side of the PAN: the scanner must still reach
     *  it, since it starts at every offset.                       */
    const uint8_t glued[]  = "99994111111111111111";
    const uint8_t clean[]  = "the quick brown fox jumps over the lazy dog";
    const uint8_t sep[]    = "note: 4111 1111 1111 1111 end";
    uint8_t       u16[40];
    const char   *src = "4111111111111111";
    int           i;

    section("scan_naive");

    tally_clear(&t);
    st = gsk_scan_naive(buried, sizeof buried - 1, GSK_ENC_ASCII,
                        tally_cb, &t);
    check_st(st, GSK_OK, "scan: buried ok");
    check(t.count >= 1, "scan: buried found");
    check(t.first_offset == 4, "scan: buried offset = 4");
    check(t.first_n == 16, "scan: buried n = 16");
    check(t.first_span == 16, "scan: buried span = 16");

    /*  Nothing that passes Luhn anywhere -- the scanner must be
     *  capable of finding nothing. A scanner that cannot report an
     *  empty result is not usable for a negative assertion.
     *
     *  BCD is excluded here deliberately. Ordinary lowercase ASCII
     *  is largely valid packed BCD: bytes 0x61..0x69 are nibble
     *  pairs in 0..9, so plain English prose decodes into digit
     *  runs. That is a property of the encoding, not a defect, and
     *  it is why BCD has to be anchored to a TLV tag rather than
     *  swept blindly -- see the following check.               */
    tally_clear(&t);
    st = gsk_scan_naive(clean, sizeof clean - 1,
                        GSK_ENC_ALL & ~(unsigned)GSK_ENC_BCD,
                        tally_cb, &t);
    check_st(st, GSK_OK, "scan: clean text ok");
    check(t.count == 0, "scan: clean text yields nothing outside bcd");

    /*  The same text under BCD does produce hits. Asserting this
     *  keeps the cost of the encoding visible instead of letting it
     *  be rediscovered on a customer's disk image.              */
    tally_clear(&t);
    st = gsk_scan_naive(clean, sizeof clean - 1, GSK_ENC_BCD, tally_cb, &t);
    check_st(st, GSK_OK, "scan: clean text under bcd ok");
    check(t.count > 0, "scan: bcd finds noise in plain prose");

    /*  Leading digits: the PAN begins at offset 4 and the scanner
     *  reaches it despite a longer digit run around it.          */
    tally_clear(&t);
    st = gsk_scan_naive(glued, sizeof glued - 1, GSK_ENC_ASCII,
                        tally_cb, &t);
    check_st(st, GSK_OK, "scan: glued ok");
    check(t.longest >= 16, "scan: glued reaches the 16-digit window");

    /*  Formatted number: span covers the separators, n does not. */
    tally_clear(&t);
    st = gsk_scan_naive(sep, sizeof sep - 1, GSK_ENC_SEPARATED,
                        tally_cb, &t);
    check_st(st, GSK_OK, "scan: separated ok");
    check(t.count >= 1, "scan: separated found");
    check(t.first_offset == 6, "scan: separated offset = 6");
    check(t.first_n == 16 && t.first_span == 19,
          "scan: separated n=16 span=19");

    for (i = 0; i < 16; i++) {
        u16[i * 2]     = (uint8_t)src[i];
        u16[i * 2 + 1] = 0x00;
    }
    u16[32] = 'z'; u16[33] = 0; u16[34] = 0; u16[35] = 0;
    u16[36] = 0;   u16[37] = 0; u16[38] = 0; u16[39] = 0;

    tally_clear(&t);
    st = gsk_scan_naive(u16, sizeof u16, GSK_ENC_UTF16LE, tally_cb, &t);
    check_st(st, GSK_OK, "scan: utf16le ok");
    check(t.count >= 1, "scan: utf16le found");
    check(t.first_offset == 0 && t.first_n == 16 && t.first_span == 32,
          "scan: utf16le span = 32 bytes for 16 digits");

    /* argument checks */
    tally_clear(&t);
    check_st(gsk_scan_naive(NULL, 10, GSK_ENC_ASCII, tally_cb, &t),
             GSK_E_INVALID_ARG, "scan: null buffer rejected");
    check_st(gsk_scan_naive(buried, 10, GSK_ENC_ASCII, NULL, &t),
             GSK_E_INVALID_ARG, "scan: null callback rejected");
    check_st(gsk_scan_naive(buried, 10, 0u, tally_cb, &t),
             GSK_E_INVALID_ARG, "scan: empty mask rejected");
    check_st(gsk_scan_naive(buried, 0, GSK_ENC_ASCII, tally_cb, &t),
             GSK_OK, "scan: zero length is not an error");
    check(t.count == 0, "scan: zero length yields nothing");
}


/* ------------------------------------------------------------------ */
/*  tests: tlv.c                                                       */
/* ------------------------------------------------------------------ */

static void test_tlv(void)
{
    scan_tally t;
    gsk_status st;

    /*  5A 08 <8 bytes of packed BCD> -- a complete EMV PAN frame.
     *  4012888888881881 is a published Visa test number.          */
    const uint8_t pan5a[16] = {
        0xFF, 0x5A, 0x08,
        0x40,0x12,0x88,0x88,0x88,0x88,0x18,0x81,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF
    };
    /*  Same bytes with the length claiming seven, so the decode
     *  cannot consume the value exactly.                          */
    const uint8_t badlen[16] = {
        0xFF, 0x5A, 0x07,
        0x40,0x12,0x88,0x88,0x88,0x88,0x18,0x81,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF
    };
    /*  Tag 57: PAN, then 0xD, then an expiry. The decode must stop
     *  at the separator and leave bytes unconsumed.               */
    const uint8_t track2[16] = {
        0xFF, 0x57, 0x0B,
        0x40,0x12,0x88,0x88,0x88,0x88,0x18,0x81,
        0xD2,0x51,0x21,0xFF
    };
    /*  The same PAN with no frame at all: the anchored scanner must
     *  find nothing, however valid the digits are.                */
    const uint8_t bare[12] = {
        0xFF, 0xFF, 0xFF,
        0x40,0x12,0x88,0x88,0x88,0x88,0x18,0x81,
        0xFF
    };

    section("tlv");

    tally_clear(&t);
    st = gsk_tlv_scan(pan5a, sizeof pan5a, tally_cb, &t);
    check_st(st, GSK_OK, "tlv: 5A frame ok");
    check(t.count == 1, "tlv: exactly one hit");
    check(t.first_offset == 3, "tlv: offset is the value, not the tag");
    check(t.first_n == 16, "tlv: 16 digits");
    check(t.first_span == 8, "tlv: span is 8 bytes");

    tally_clear(&t);
    st = gsk_tlv_scan(badlen, sizeof badlen, tally_cb, &t);
    check_st(st, GSK_OK, "tlv: short length ok");
    check(t.count == 0, "tlv: 5A rejected when decode misses the length");

    tally_clear(&t);
    st = gsk_tlv_scan(track2, sizeof track2, tally_cb, &t);
    check_st(st, GSK_OK, "tlv: 57 frame ok");
    check(t.count == 1, "tlv: track2 found");
    check(t.first_n == 16, "tlv: track2 stops at the D separator");

    /*  The point of the module in one assertion: the same digits,
     *  unframed, produce nothing. Blind sweeping would find them,
     *  along with thousands of things that are not cards.        */
    tally_clear(&t);
    st = gsk_tlv_scan(bare, sizeof bare, tally_cb, &t);
    check_st(st, GSK_OK, "tlv: unframed ok");
    check(t.count == 0, "tlv: unframed digits are not a hit");

    /*  And the contrast, measured rather than asserted. */
    tally_clear(&t);
    st = gsk_scan_naive(bare, sizeof bare, GSK_ENC_BCD, tally_cb, &t);
    check_st(st, GSK_OK, "tlv: naive on the same bytes ok");
    check(t.count > 0, "tlv: naive does find the unframed digits");

    check_st(gsk_tlv_scan(NULL, 10, tally_cb, &t), GSK_E_INVALID_ARG,
             "tlv: null buffer rejected");
    check_st(gsk_tlv_scan(pan5a, 10, NULL, &t), GSK_E_INVALID_ARG,
             "tlv: null callback rejected");
    check_st(gsk_tlv_scan(pan5a, 0, tally_cb, &t), GSK_OK,
             "tlv: zero length is not an error");

    check(gsk_tlv_tag_name(0x005Au) != NULL, "tlv: 5A named");
    check(gsk_tlv_tag_name(0x0057u) != NULL, "tlv: 57 named");
    check(gsk_tlv_tag_name(0x1234u) == NULL, "tlv: unknown tag unnamed");
}


/* ------------------------------------------------------------------ */
/*  tests: mem.c chunk seams                                           */
/* ------------------------------------------------------------------ */

/*  Only the seam logic is tested here: reading another process needs
 *  a process, but the rule for which hits at a chunk boundary are
 *  duplicates is pure arithmetic, and it is the one place in the
 *  module where being wrong is silent.                            */
static void test_mem(void)
{
    scan_tally   t;
    gsk_mem_emit e;
    gsk_hit      h;

    section("mem");

    h.enc = GSK_ENC_ASCII; h.n = 16; h.span = 16;
    h.separators = 0; h.pad_f = 0; h.tag = 0;
    h.region = GSK_REGION_PRIVATE; h.writable = 1;
    memset(h.d, 0, sizeof h.d);

    /*  First chunk: nothing was seen before, so everything passes and
     *  the offset becomes an address in the target.               */
    tally_clear(&t);
    e.cb = tally_cb; e.ctx = &t;
    e.base_va = 0x7FF000000000ull; e.prev_end = 0; e.emitted = 0;
    h.offset = 0x100;
    gsk_mem_emit_hit(&h, &e);
    check(t.count == 1, "mem: first chunk emits");
    check(t.first_offset == 0x7FF000000100ull,
          "mem: offset rebased to the target address");

    /*  Second chunk starts inside the previous one. A hit that ended
     *  before the old boundary was already reported.              */
    tally_clear(&t);
    e.cb = tally_cb; e.ctx = &t;
    e.base_va = 0x7FF000001000ull;
    e.prev_end = 0x7FF000001100ull;   /* previous chunk ended here */
    e.emitted = 0;

    h.offset = 0x10;                  /* 0x1010..0x1020, inside prev */
    gsk_mem_emit_hit(&h, &e);
    check(t.count == 0, "mem: hit contained in the previous chunk dropped");

    /*  ...but a hit crossing the old boundary is exactly what the
     *  overlap exists for and must survive.                       */
    h.offset = 0xF8;                  /* 0x10F8..0x1108, crosses 0x1100 */
    gsk_mem_emit_hit(&h, &e);
    check(t.count == 1, "mem: hit crossing the seam survives");
    check(t.first_offset == 0x7FF0000010F8ull, "mem: crossing hit rebased");

    /*  A hit ending exactly on the boundary was fully visible before. */
    tally_clear(&t);
    e.cb = tally_cb; e.ctx = &t; e.emitted = 0;
    h.offset = 0xF0;                  /* 0x10F0..0x1100 */
    gsk_mem_emit_hit(&h, &e);
    check(t.count == 0, "mem: hit ending on the seam dropped");

    /*  Provenance is attached by the wrapper, not by the scanner:
     *  only this layer holds both the bytes and the region they came
     *  from.                                                     */
    tally_clear(&t);
    e.cb = tally_cb; e.ctx = &t;
    e.base_va = 0x1000; e.prev_end = 0; e.emitted = 0;
    e.region = (uint8_t)GSK_REGION_IMAGE; e.writable = 0;
    h.offset = 0; h.region = GSK_REGION_UNKNOWN; h.writable = 1;
    gsk_mem_emit_hit(&h, &e);
    check(t.count == 1, "mem: provenance case emits");
    check(t.first_region == GSK_REGION_IMAGE,
          "mem: region comes from the wrapper, not the scanner");
    check(t.first_writable == 0, "mem: writability comes with it");

    /* argument checks */
    gsk_mem_emit_hit(NULL, &e);
    gsk_mem_emit_hit(&h, NULL);
    check(1, "mem: null arguments do not crash");
}

/* ------------------------------------------------------------------ */
/*  manual probe                                                       */
/* ------------------------------------------------------------------ */

/*  No logic of its own: input, a call into what already exists, and
 *  printing. Everything printed comes out of gsk_digits -- nothing
 *  is invented or recomputed here.                               */

#define PROBE_MAX_FILE  (64u * 1024u * 1024u)

static int g_show_digits;   /* --unsafe-show */
static unsigned g_ndjson;
static unsigned g_redact_strict;

static const struct {
    const char  *name;
    gsk_encoding enc;
} k_encs[] = {
    { "ascii",     GSK_ENC_ASCII     },
    { "separated", GSK_ENC_SEPARATED },
    { "utf16le",   GSK_ENC_UTF16LE   },
    { "utf16be",   GSK_ENC_UTF16BE   },
    { "bcd",       GSK_ENC_BCD       },
    { "ebcdic",    GSK_ENC_EBCDIC    }
};

#define K_ENCS (sizeof k_encs / sizeof k_encs[0])

/*  Full digit runs are not printed even in debug mode. first6/last4
 *  is the maximum PCI DSS 3.4.1 permits for display; a tool that
 *  grants itself an exception "just while developing" forfeits the
 *  right to claim it never emits a PAN. --unsafe-show lifts the
 *  limit explicitly, by name, and with a warning.                */
static void print_digits(const gsk_digits *dg)
{
    unsigned i;

    if (dg->n == 0) { fputs("-", stdout); return; }

    if (g_show_digits) {
        for (i = 0; i < dg->n; i++) putchar('0' + dg->d[i]);
        return;
    }
    if (dg->n < 10) {
        for (i = 0; i < dg->n; i++) putchar('.');
        return;
    }
    for (i = 0; i < 6u; i++)                       putchar('0' + dg->d[i]);
    for (i = 6u; i < (unsigned)dg->n - 4u; i++)    putchar('.');
    for (i = (unsigned)dg->n - 4u; i < dg->n; i++) putchar('0' + dg->d[i]);
}

static void probe_one(const uint8_t *buf, size_t len,
                      gsk_encoding enc, uint64_t offset, uint32_t span)
{
    gsk_candidate c = { 0 };
    gsk_digits    dg = { 0 };
    gsk_status    st = GSK_OK;

    c.offset = offset;
    c.span   = span;
    c.enc    = enc;

    st = gsk_decode(buf, len, &c, &dg);

    printf("  %-10s %-23s", gsk_encoding_name(enc), gsk_strerror(st));
    if (st != GSK_OK) { putchar('\n'); return; }

    printf(" n=%2u consumed=%-6u sep=%u padF=%u trunc=%u  luhn=%-4s  ",
           (unsigned)dg.n, (unsigned)dg.consumed,
           (unsigned)dg.separators, (unsigned)dg.pad_f,
           (unsigned)dg.truncated,
           gsk_luhn_check(dg.d, dg.n) ? "PASS" : "fail");
    print_digits(&dg);
    putchar('\n');
}

static int probe_buffer(const uint8_t *buf, size_t len, const char *enc_name,
                        uint64_t offset, uint32_t span)
{
    size_t i = 0;
    int    matched = 0;

    if (len == 0) {
        fprintf(stderr, "empty buffer\n");
        return EX_DATAERR;
    }
    if (offset >= (uint64_t)len) {
        fprintf(stderr, "offset %llu is beyond buffer of %llu bytes\n",
                (unsigned long long)offset, (unsigned long long)len);
        return EX_DATAERR;
    }
    if (span == 0) {
        uint64_t rest = (uint64_t)len - offset;
        span = (rest > 0xFFFFFFFFull) ? 0xFFFFFFFFu : (uint32_t)rest;
    }

    /*  The encoding name is validated before anything is printed:
     *  otherwise a typo first shows a header full of parameters, as
     *  though work had started, and only then the refusal.        */
    for (i = 0; i < K_ENCS; i++)
        if (enc_name == NULL || strcmp(enc_name, k_encs[i].name) == 0)
            matched = 1;

    if (!matched) {
        fprintf(stderr, "unknown encoding: %s\n", enc_name);
        return EX_USAGE;
    }

    printf("buffer %llu bytes, offset %llu, span %u\n",
           (unsigned long long)len, (unsigned long long)offset,
           (unsigned)span);

    for (i = 0; i < K_ENCS; i++) {
        if (enc_name != NULL && strcmp(enc_name, k_encs[i].name) != 0)
            continue;
        probe_one(buf, len, k_encs[i].enc, offset, span);
    }
    return EX_OK;
}

static int hex_nibble(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/*  Separators are skipped so a string can be pasted straight out of
 *  a hex editor. An odd number of nibbles is an input error, not a
 *  reason to append a zero.                                       */
static uint8_t *hex_to_bytes(const char *s, size_t *out_len)
{
    size_t   cap = strlen(s) / 2u + 1u;
    uint8_t *buf = (uint8_t *)malloc(cap);
    size_t   n   = 0;
    int      hi  = -1;

    if (buf == NULL) return NULL;

    for (; *s != '\0'; s++) {
        int v;
        if (*s == ' ' || *s == '-' || *s == ':' || *s == '_' || *s == ',')
            continue;
        v = hex_nibble((unsigned char)*s);
        if (v < 0)   { free(buf); return NULL; }
        if (hi < 0)  { hi = v; }
        else         { buf[n++] = (uint8_t)((hi << 4) | v); hi = -1; }
    }
    if (hi >= 0) { free(buf); return NULL; }

    *out_len = n;
    return buf;
}

static uint8_t *read_file(const char *path, size_t *out_len)
{
    FILE    *f = 0;
    long     sz = 0;
    uint8_t *buf = 0;
    size_t   got =  0;

    f = fopen(path, "rb");
    if (f == NULL) {
        fprintf(stderr, "cannot open %s: %s\n", path, strerror(errno));
        return NULL;
    }
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    sz = ftell(f);
    if (sz < 0) { fclose(f); return NULL; }
    rewind(f);

    if ((unsigned long)sz > PROBE_MAX_FILE) {
        fprintf(stderr, "file too large: %ld bytes, limit %u\n",
                sz, (unsigned)PROBE_MAX_FILE);
        fclose(f);
        return NULL;
    }

    buf = (uint8_t *)malloc((size_t)sz + 1u);
    if (buf == NULL) { fclose(f); return NULL; }

    got = fread(buf, 1, (size_t)sz, f);
    fclose(f);

    if (got != (size_t)sz) { free(buf); return NULL; }
    *out_len = got;
    return buf;
}

static int probe_luhn(const char *s)
{
    gsk_digits  dg = { 0 };
    const char *p = 0;
    unsigned    total = 0;

    gsk_digits_clear(&dg);
    dg.n = to_digits(s, dg.d);

    for (p = s; *p != '\0'; p++)
        if (*p >= '0' && *p <= '9') total++;

    if (dg.n == 0) {
        fprintf(stderr, "no digits in argument\n");
        return EX_USAGE;
    }
    if (total > GSK_MAX_PAN_DIGITS)
        fprintf(stderr, "warning: %u digits given, using first %u\n",
                total, (unsigned)GSK_MAX_PAN_DIGITS);

    printf("digits=%u  luhn=%-4s  ", (unsigned)dg.n,
           gsk_luhn_check(dg.d, dg.n) ? "PASS" : "fail");
    print_digits(&dg);

    if (dg.n >= 2) {
        uint8_t cd = gsk_luhn_checkdigit(dg.d, (uint8_t)(dg.n - 1));
        if (cd != 0xFF)
            printf("   expected check digit for first %u: %u",
                   (unsigned)(dg.n - 1), (unsigned)cd);
    }
    putchar('\n');
    return EX_OK;
}


/*  Scanner output. One line per hit, offsets in hex because that is
 *  how a hex editor and a memory dump both address bytes.        */
typedef struct {
    unsigned count;
    unsigned known;       /* hits with a usable brand + length pair */
    unsigned limit;
    unsigned suppressed;
    unsigned bin_only;
    unsigned ndjson;
    unsigned redact_strict;
    unsigned min_score;
    unsigned best;        /* keep only the top window per offset+enc */
    uint64_t base;        /* added to reported offsets under --offset */
    unsigned shown;
    gsk_hit *keep;        /* under --best: hits held back for arbitration */
    size_t   nkeep;
    size_t   cap;
} scan_print_ctx;

/*  Evidence flags as a compact string, so the score can be taken
 *  apart on the spot instead of being trusted.                   */
static void print_evidence(uint32_t ev)
{
    static const gsk_evidence all[] = {
        GSK_EV_BIN, GSK_EV_BIN_BADLEN, GSK_EV_PUBLISHED,
        GSK_EV_LEN_COMMON, GSK_EV_GROUPED, GSK_EV_BCD_PAD,
        GSK_EV_FEW_DIGITS, GSK_EV_TLV
    };
    size_t i;
    int    first = 1;

    for (i = 0; i < sizeof all / sizeof all[0]; i++) {
        if ((ev & (uint32_t)all[i]) == 0) continue;
        printf("%s%s", first ? "" : ",", gsk_evidence_name(all[i]));
        first = 0;
    }
    if (first) fputs("-", stdout);
}

static void render_ndjson(const gsk_hit *hit, uint64_t base,
                          unsigned strict)
{
    gsk_hit     h = *hit;
    gsk_finding f;

    h.offset = hit->offset + base;
    if (gsk_redact(&h, strict ? GSK_REDACT_STRICT : 0u, &f) != GSK_OK)
        return;
    (void)gsk_ndjson_finding(stdout, &f);
}

static void render_hit(const gsk_hit *hit, uint64_t base)
{
    gsk_bin_result   bin = { 0 };
    gsk_score_result sc = { 0 };
    gsk_digits       dg = { 0 };
    uint8_t          i = 0;
    const char      *mark = 0;

    if (gsk_bin_lookup(hit->d, hit->n, &bin) != GSK_OK) {
        bin.brand = GSK_BRAND_UNKNOWN;
        bin.prefix_hit = 0; bin.length_ok = 0; bin.verified = 0; bin.spec = 0;
    }
    if (gsk_score(hit, &sc) != GSK_OK) {
        sc.score = 0; sc.evidence = 0; sc.bin_spec = 0; sc.distinct = 0;
    }

    /*  print_digits takes gsk_digits; the hit carries the same digits
     *  in the same representation, so it is copied rather than given
     *  a second printing routine to drift apart from.            */
    gsk_digits_clear(&dg);
    dg.n = hit->n;
    for (i = 0; i < hit->n; i++) dg.d[i] = hit->d[i];

    /*  A prefix that lands in an assigned range but with a length the
     *  scheme does not use is worth seeing: it is what a truncated
     *  PAN or a window cut short looks like.                      */
    if (bin.brand != GSK_BRAND_UNKNOWN) mark = bin.verified ? "" : "?";
    else if (bin.prefix_hit)            mark = "badlen";
    else                                mark = "";

    printf("  0x%08llx  %-9s n=%2u span=%-3u %-10s%-7s s=%-3d ",
           (unsigned long long)(hit->offset + base),
           gsk_encoding_name(hit->enc),
           (unsigned)hit->n, (unsigned)hit->span,
           gsk_brand_name(bin.brand), mark, (int)sc.score);
    if (hit->region != GSK_REGION_UNKNOWN)
        printf("[%s%s] ", gsk_region_name(hit->region),
               hit->writable ? " rw" : " ro");

    if (hit->tag != 0) {
        const char *tn = gsk_tlv_tag_name(hit->tag);
        printf("[%s] ", tn ? tn : "tlv");
    }
    print_digits(&dg);
    fputs("  ", stdout);
    print_evidence(sc.evidence);
    putchar('\n');
}

static int16_t hit_score(const gsk_hit *h)
{
    gsk_score_result sc = { 0 };
    if (gsk_score(h, &sc) != GSK_OK) return 0;
    return sc.score;
}

static void print_hit(const gsk_hit *hit, void *ctx)
{
    scan_print_ctx *pc = (scan_print_ctx *)ctx;
    gsk_bin_result  bin = { 0 };

    pc->count++;

    if (gsk_bin_lookup(hit->d, hit->n, &bin) != GSK_OK)
        bin.brand = GSK_BRAND_UNKNOWN;
    if (bin.brand != GSK_BRAND_UNKNOWN) pc->known++;

    if (pc->bin_only && bin.brand == GSK_BRAND_UNKNOWN) return;
    if ((unsigned)hit_score(hit) < pc->min_score) return;

    /*  Under --best nothing is printed yet: the winner among
     *  overlapping windows is only known once they have all been
     *  seen. Without it the hit goes straight out, and the scanner
     *  stays a stream rather than a buffer.                     */
    if (pc->best) {
        if (pc->nkeep == pc->cap) {
            size_t   ncap = pc->cap ? pc->cap * 2u : 256u;
            gsk_hit *nb   = (gsk_hit *)realloc(pc->keep, ncap * sizeof *nb);
            if (nb == NULL) return;        /* drop rather than abort */
            pc->keep = nb; pc->cap = ncap;
        }
        pc->keep[pc->nkeep++] = *hit;
        return;
    }

    if (pc->limit != 0 && pc->count > pc->limit) { pc->suppressed++; return; }
    if (pc->ndjson) render_ndjson(hit, pc->base, pc->redact_strict);
    else            render_hit(hit, pc->base);
}

/*  Arbitration between overlapping windows.
 *
 *  Windows that start at the same offset under the same encoding are
 *  the same run seen at different lengths -- a 16-digit PAN and its
 *  14-digit prefix, for instance. Only one of them can be the thing
 *  that was actually stored, so the highest-scoring one wins and
 *  ties go to the longer window.
 *
 *  This does not resolve windows at *different* offsets that overlap
 *  in bytes; that needs interval reasoning and is a separate
 *  problem. Stating the limit is better than implying it is solved.
 */
/*  Is this hit superseded by another in the set?
 *
 *  Split out from arbitrate so it can be tested: the rule decides
 *  what a user sees, and a rule that can only be observed through
 *  printed output is a rule nobody checks.                       */
static int hit_beaten(const gsk_hit *keep, size_t n, size_t self)
{
    const gsk_hit *a = &keep[self];
    int16_t        sa = hit_score(a);
    size_t         j;

    for (j = 0; j < n; j++) {
        const gsk_hit *b = &keep[j];
        int16_t        sb;

        if (j == self) continue;
        if (b->offset != a->offset) continue;

        sb = hit_score(b);

        if (b->enc == a->enc) {
            /*  Same run seen at different lengths: a PAN and its own
             *  prefix. The longer, better-scoring one wins.       */
            if (sb > sa)                      return 1;
            if (sb == sa && b->n > a->n)      return 1;
            continue;
        }

        /*  Different decoders, identical result. SEPARATED with no
         *  separators is ASCII read by another routine, not a second
         *  piece of evidence -- same bytes, same span, same digits.
         *  The lower encoding value wins so the choice is
         *  deterministic rather than dependent on arrival order. */
        if (b->span == a->span && b->n == a->n &&
            memcmp(b->d, a->d, a->n) == 0) {
            if (sb > sa) return 1;
            if (sb == sa && (unsigned)b->enc < (unsigned)a->enc) return 1;
        }
    }
    return 0;
}

static void arbitrate(scan_print_ctx *pc)
{
    size_t i;

    for (i = 0; i < pc->nkeep; i++) {
        const gsk_hit *a = &pc->keep[i];
        if (hit_beaten(pc->keep, pc->nkeep, i)) continue;

        if (pc->limit != 0 && pc->shown >= pc->limit) { pc->suppressed++; continue; }
        pc->shown++;
        if (pc->ndjson) render_ndjson(a, pc->base, pc->redact_strict);
        else            render_hit(a, pc->base);
    }
}

static int scan_buffer(const uint8_t *buf, size_t len, const char *enc_name,
                       unsigned limit, unsigned bin_only, unsigned min_score,
                       unsigned best, unsigned tlv,
                       uint64_t offset, uint32_t span)
{
    scan_print_ctx pc = { 0 };
    gsk_status     st = GSK_OK;
    unsigned       mask = 0;
    size_t         i;

    if (len == 0) { fprintf(stderr, "empty buffer\n"); return EX_DATAERR; }

    /*  --offset and --span narrow the region rather than being
     *  ignored: a flag that silently does nothing is worse than one
     *  that refuses.                                              */
    if (offset >= (uint64_t)len) {
        fprintf(stderr, "offset %llu is beyond buffer of %llu bytes\n",
                (unsigned long long)offset, (unsigned long long)len);
        return EX_DATAERR;
    }
    buf += (size_t)offset;
    len -= (size_t)offset;
    if (span != 0 && (uint64_t)span < (uint64_t)len) len = (size_t)span;

    for (i = 0; i < K_ENCS; i++)
        if (enc_name == NULL || strcmp(enc_name, k_encs[i].name) == 0)
            mask |= (unsigned)k_encs[i].enc;

    if (mask == 0) {
        fprintf(stderr, "unknown encoding: %s\n", enc_name);
        return EX_USAGE;
    }

    pc.count = 0; pc.known = 0; pc.limit = limit; pc.suppressed = 0;
    pc.bin_only = bin_only; pc.base = offset;
    pc.ndjson = g_ndjson; pc.redact_strict = g_redact_strict;
    pc.min_score = min_score; pc.best = best; pc.shown = 0;
    pc.keep = NULL; pc.nkeep = 0; pc.cap = 0;

    if (!g_ndjson)
    printf("scanning %llu bytes from 0x%llx, %s\n",
           (unsigned long long)len, (unsigned long long)offset,
           tlv ? "anchored on BER-TLV tags"
               : (enc_name ? enc_name : "all encodings"));

    /*  Anchored and blind are alternatives, not layers. Running one
     *  or the other on the same bytes is what makes the difference
     *  between them measurable.                                   */
    st = tlv ? gsk_tlv_scan(buf, len, print_hit, &pc)
             : gsk_scan_naive(buf, len, mask, print_hit, &pc);
    if (st != GSK_OK) {
        free(pc.keep);
        fprintf(stderr, "scan failed: %s\n", gsk_strerror(st));
        return EX_SOFTWARE;
    }

    if (pc.best) arbitrate(&pc);
    free(pc.keep);

    if (g_ndjson) {
        (void)gsk_ndjson_summary(stdout, "buffer",
                                 (uint64_t)pc.count, (uint64_t)pc.shown);
    } else {
        printf("%u hit(s), %u with a known brand and length\n",
               pc.count, pc.known);
        if (pc.suppressed) printf("%u not shown (--limit)\n", pc.suppressed);
    }

    /*  Overlapping windows are expected, not a defect: this scanner
     *  applies no selection policy. See scan_naive.c.            */
    return EX_OK;
}


/*  Coverage is printed whether or not anything was found, and with
 *  the same prominence. A report that says only "0 hits" invites a
 *  conclusion the scan did not support.                          */
static void print_coverage(const gsk_coverage *c)
{
    printf("\ncoverage\n");
    printf("  process opened        %s\n", c->process_opened ? "yes" : "no");
    printf("  SeDebugPrivilege      %s\n",
           c->debug_privilege ? "held" : "not held");
    printf("  bytes scanned         %llu in %u regions\n",
           (unsigned long long)c->bytes_scanned,
           (unsigned)c->regions_scanned);
    printf("  skipped, image        %llu\n",
           (unsigned long long)c->bytes_skipped_image);
    printf("  skipped, mapped       %llu\n",
           (unsigned long long)c->bytes_skipped_mapped);
    printf("  skipped, guarded      %llu\n",
           (unsigned long long)c->bytes_skipped_guarded);
    printf("  refused on read       %llu in %u regions\n",
           (unsigned long long)c->bytes_failed_read,
           (unsigned)c->regions_failed);

    if (c->bytes_failed_read != 0 || !c->debug_privilege)
        printf("  NOTE: the scan did not reach everything. A negative\n"
               "        result covers only the bytes counted above.\n");
}

static int scan_pid(uint32_t pid, const char *enc_name, unsigned limit,
                    unsigned bin_only, unsigned min_score, unsigned best,
                    unsigned tlv, unsigned memflags)
{
    scan_print_ctx pc;
    gsk_coverage   cov;
    gsk_status     st;
    unsigned       mask = 0, flags = memflags;
    size_t         i;

    for (i = 0; i < K_ENCS; i++)
        if (enc_name == NULL || strcmp(enc_name, k_encs[i].name) == 0)
            mask |= (unsigned)k_encs[i].enc;

    if (mask == 0) {
        fprintf(stderr, "unknown encoding: %s\n", enc_name);
        return EX_USAGE;
    }

    /*  BCD is left out unless asked for by name. Sweeping it blindly
     *  over a live heap has the same problem it has everywhere else,
     *  and here the volume is far larger.                         */
    if (enc_name == NULL) mask &= ~(unsigned)GSK_ENC_BCD;

    if (tlv) flags |= GSK_MEM_ANCHORED;

    pc.count = 0; pc.known = 0; pc.limit = limit; pc.suppressed = 0;
    pc.bin_only = bin_only; pc.base = 0;
    pc.ndjson = g_ndjson; pc.redact_strict = g_redact_strict;
    pc.min_score = min_score; pc.best = best; pc.shown = 0;
    pc.keep = NULL; pc.nkeep = 0; pc.cap = 0;

    if (!g_ndjson)
    printf("scanning pid %u, %s\n", (unsigned)pid,
           tlv ? "anchored on BER-TLV tags"
               : (enc_name ? enc_name : "text encodings"));

    st = gsk_mem_scan_pid(pid, mask, flags, print_hit, &pc, &cov);

    if (st == GSK_E_UNSUPPORTED) {
        fprintf(stderr, "reading process memory is implemented on "
                        "Windows only\n");
        free(pc.keep);
        return EX_UNSUPPORTED;
    }
    if (st == GSK_E_ACCESS) {
        fprintf(stderr, "cannot open pid %u: access refused or no such "
                        "process\n", (unsigned)pid);
        if (!cov.debug_privilege)
            fprintf(stderr, "SeDebugPrivilege was not obtained; try an "
                            "elevated prompt\n");
        free(pc.keep);
        return EX_ACCESS;
    }
    if (st != GSK_OK) {
        fprintf(stderr, "scan failed: %s\n", gsk_strerror(st));
        free(pc.keep);
        return EX_SOFTWARE;
    }

    if (pc.best) arbitrate(&pc);
    free(pc.keep);

    if (g_ndjson) {
        (void)gsk_ndjson_coverage(stdout, pid, &cov);
        (void)gsk_ndjson_summary(stdout, "process",
                                 (uint64_t)pc.count, (uint64_t)pc.shown);
    } else {
        printf("%u hit(s), %u with a known brand and length\n",
               pc.count, pc.known);
        if (pc.suppressed) printf("%u not shown (--limit)\n", pc.suppressed);
        print_coverage(&cov);
    }
    return EX_OK;
}



/* ------------------------------------------------------------------ */
/*  tests: redact.c                                                    */
/* ------------------------------------------------------------------ */

static void test_redact(void)
{
    gsk_hit     a, b;
    gsk_finding fa, fb, fc;
    uint8_t     d[GSK_MAX_PAN_DIGITS];
    char        keep[17];

    section("redact");

    check(gsk_redact_selftest() == 1,
          "redact: siphash matches its reference vectors");

    (void)to_digits("4012888888881881", d);
    a.offset = 0x1000; a.span = 16; a.enc = GSK_ENC_ASCII;
    a.n = 16; a.separators = 0; a.pad_f = 0; a.tag = 0;
    a.region = GSK_REGION_PRIVATE; a.writable = 1;
    memcpy(a.d, d, sizeof d);

    check(gsk_redact(&a, 0, &fa) == GSK_OK, "redact: ok");
    check(strcmp(fa.first6, "401288") == 0, "redact: first6");
    check(strcmp(fa.last4, "1881") == 0, "redact: last4");
    check(fa.n == 16, "redact: length preserved");
    check(fa.brand == GSK_BRAND_VISA, "redact: brand preserved");
    check(fa.offset == 0x1000 && fa.span == 16, "redact: locator preserved");
    check(strlen(fa.digest) == 16, "redact: digest is 16 hex chars");

    /*  The same number found twice must correlate, whatever the
     *  encoding or location -- that is the only reason the digest
     *  exists.                                                    */
    b = a;
    b.offset = 0x9999; b.enc = GSK_ENC_UTF16LE; b.span = 32;
    check(gsk_redact(&b, 0, &fb) == GSK_OK, "redact: second ok");
    check(strcmp(fa.digest, fb.digest) == 0,
          "redact: same digits give the same digest");

    /*  A different number must not. */
    (void)to_digits("4111111111111111", b.d);
    check(gsk_redact(&b, 0, &fc) == GSK_OK, "redact: third ok");
    check(strcmp(fa.digest, fc.digest) != 0,
          "redact: different digits give a different digest");

    /*  Strict output carries no leading digits at all. On a 13-digit
     *  PAN first6 and last4 leave about a hundred candidates once
     *  Luhn is applied, which is why the option exists.          */
    check(gsk_redact(&a, GSK_REDACT_STRICT, &fb) == GSK_OK,
          "redact: strict ok");
    check(fb.first6[0] == '\0', "redact: strict drops first6");
    check(strcmp(fb.last4, "1881") == 0, "redact: strict keeps last4");

    /*  A new key must produce new digests, or the key is not
     *  ephemeral and the output outlives the run.               */
    /*  Copied one short and terminated explicitly. gsk_redact always
     *  writes a terminator, but /analyze cannot see across the call
     *  and is right not to assume it: the day the digest width
     *  changes, this is where it would silently overrun.       */
    memcpy(keep, fa.digest, sizeof keep - 1u);
    keep[sizeof keep - 1u] = '\0';
    check(gsk_redact_init() == GSK_OK, "redact: rekey ok");
    check(gsk_redact(&a, 0, &fb) == GSK_OK, "redact: after rekey ok");
    check(strcmp(keep, fb.digest) != 0,
          "redact: a new key changes the digest");

    /*  Without a key there is no safe output, so there is none. */
    gsk_redact_wipe();
    check(gsk_redact(&a, 0, &fb) == GSK_E_ACCESS,
          "redact: refuses without a key");
    check(gsk_redact_init() == GSK_OK, "redact: reinit for later tests");

    check(gsk_redact(NULL, 0, &fa) == GSK_E_INVALID_ARG, "redact: null hit");
    check(gsk_redact(&a, 0, NULL) == GSK_E_INVALID_ARG, "redact: null out");
    a.n = 5;
    check(gsk_redact(&a, 0, &fa) == GSK_E_INVALID_ARG, "redact: short n");
}

/* ------------------------------------------------------------------ */
/*  tests: window arbitration                                          */
/* ------------------------------------------------------------------ */

static void test_arbitrate(void)
{
    gsk_hit set[3];
    uint8_t d[GSK_MAX_PAN_DIGITS];
    int     i;

    section("arbitrate");

    (void)to_digits("4012888888881881", d);

    /*  Same offset, same encoding, one window a prefix of the other.
     *  The shorter loses; the longer stays.                       */
    for (i = 0; i < 2; i++) {
        set[i].offset = 0x1000; set[i].enc = GSK_ENC_ASCII;
        set[i].separators = 0; set[i].pad_f = 0; set[i].tag = 0;
        set[i].region = GSK_REGION_UNKNOWN; set[i].writable = 0;
        memcpy(set[i].d, d, sizeof d);
    }
    set[0].n = 16; set[0].span = 16;
    set[1].n = 13; set[1].span = 13;

    check(hit_beaten(set, 2, 1) == 1, "arb: shorter prefix loses");
    check(hit_beaten(set, 2, 0) == 0, "arb: longer window stays");

    /*  Same offset, same span, same digits, different decoders.
     *  SEPARATED with no separators is ASCII by another name, so one
     *  of the two must go -- and always the same one, or two runs of
     *  the tool would disagree.                                   */
    set[1].enc = GSK_ENC_SEPARATED;
    set[1].n = 16; set[1].span = 16;

    check(hit_beaten(set, 2, 1) == 1, "arb: separated duplicate of ascii loses");
    check(hit_beaten(set, 2, 0) == 0, "arb: ascii kept");

    /*  A genuinely formatted number is not a duplicate: the same
     *  digits, but a wider span and real separators. Both survive
     *  because they are different evidence about different bytes. */
    set[1].span = 19; set[1].separators = 3;
    check(hit_beaten(set, 2, 1) == 0, "arb: formatted number is not a duplicate");
    check(hit_beaten(set, 2, 0) == 0, "arb: plain number kept alongside");

    /*  Different offsets never arbitrate against each other. */
    set[1].offset = 0x1002; set[1].span = 16; set[1].separators = 0;
    check(hit_beaten(set, 2, 0) == 0, "arb: other offset does not beat");
    check(hit_beaten(set, 2, 1) == 0, "arb: neither does the reverse");

    /* A lone hit is never beaten. */
    check(hit_beaten(set, 1, 0) == 0, "arb: single hit survives");
}

/* ------------------------------------------------------------------ */
/*  entry point                                                        */
/* ------------------------------------------------------------------ */

typedef enum {
    M_NONE = 0,
    M_TEST,
    M_LUHN,
    M_HEX,
    M_FILE,
    M_SCAN_HEX,
    M_SCAN_FILE,
    M_SCAN_PID,
    M_CORPUS
} probe_mode;

static void usage(void)
{
    fprintf(stderr,
        "goshawk " GSK_VERSION_STR "\n"
        "\n"
        "  --self-test [luhn|decode|bin|score|scan|tlv|mem|arb|redact|all]  run the built-in tests\n"
        "  --luhn <digits>                check Luhn by hand\n"
        "  --decode-hex <hex>             decode a hex string\n"
        "  --decode-file <path>           decode a file\n"
        "  --scan-hex <hex>               scan a hex string for numbers\n"
        "  --scan-file <path>             scan a file for numbers\n"
        "  --scan-pid <pid>               scan a live process (Windows)\n"
        "  --corpus <recipe>              build and check a corpus recipe\n"
        "\n"
        "  --enc <encoding>    ascii|separated|utf16le|utf16be|bcd|ebcdic\n"
        "                      all six are tried when omitted\n"
        "  --offset <N>        start here, 0x... accepted\n"
        "  --span <N>          how many bytes may be read\n"
        "  --limit <N>         stop printing scan hits after N\n"
        "  --bin-only          print only hits with a known brand\n"
        "  --min-score <0-100> print only hits scoring at least N\n"
        "  --best              among windows at one offset, keep the top\n"
        "  --tlv               anchor on BER-TLV tags instead of sweeping\n"
        "  --include-image     also read mapped executables (noisy)\n"
        "  --include-mapped    also read file mappings\n"
        "  --ndjson            emit redacted findings as NDJSON\n"
        "  --redact-strict     drop first6 as well, leaving last4 only\n"
        "  --unsafe-show       print digit runs in full (masked to\n"
        "                      first6/last4 by default)\n"
        "  --verbose           print passing checks too\n"
        "  --version\n"
        "\n"
        "decode-* answers what lies at one offset; scan-* searches the\n"
        "whole buffer. Both mask digits unless --unsafe-show is given.\n");
}

#define NEED_VALUE(flag)                                                  \
    do {                                                                  \
        if (i + 1 >= argc) {                                              \
            fprintf(stderr, "%s requires a value\n", (flag));             \
            return EX_USAGE;                                              \
        }                                                                 \
    } while (0)

#define ONE_MODE()                                                        \
    do {                                                                  \
        if (mode != M_NONE) {                                             \
            fprintf(stderr, "only one mode per run\n");                   \
            return EX_USAGE;                                              \
        }                                                                 \
    } while (0)

static int parse_u64(const char *s, uint64_t *out)
{
    char              *end;
    unsigned long long v;

    errno = 0;
    v = strtoull(s, &end, 0);
    if (end == s || *end != '\0' || errno != 0) return 0;
    *out = (uint64_t)v;
    return 1;
}

int main(int argc, char **argv)
{
    probe_mode  mode   = M_NONE;
    const char *which  = "all";
    const char *arg    = NULL;
    const char *enc    = NULL;
    uint64_t    offset = 0;
    uint64_t    spanv  = 0;
    uint64_t    limitv = 0;
    uint64_t    pidv   = 0;
    unsigned    bin_only = 0;
    unsigned    best = 0;
    unsigned    tlv = 0;
    unsigned    memflags = 0;
    uint64_t    minsc = 0;
    uint8_t    *buf    = NULL;
    size_t      len    = 0;
    int         rc, i;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--self-test") == 0) {
            ONE_MODE();
            mode = M_TEST;
            if (i + 1 < argc && argv[i + 1][0] != '-') which = argv[++i];

        } else if (strcmp(argv[i], "--luhn") == 0) {
            ONE_MODE(); NEED_VALUE("--luhn");
            mode = M_LUHN; arg = argv[++i];

        } else if (strcmp(argv[i], "--decode-hex") == 0) {
            ONE_MODE(); NEED_VALUE("--decode-hex");
            mode = M_HEX;  arg = argv[++i];

        } else if (strcmp(argv[i], "--decode-file") == 0) {
            ONE_MODE(); NEED_VALUE("--decode-file");
            mode = M_FILE; arg = argv[++i];

        } else if (strcmp(argv[i], "--scan-hex") == 0) {
            ONE_MODE(); NEED_VALUE("--scan-hex");
            mode = M_SCAN_HEX;  arg = argv[++i];

        } else if (strcmp(argv[i], "--scan-file") == 0) {
            ONE_MODE(); NEED_VALUE("--scan-file");
            mode = M_SCAN_FILE; arg = argv[++i];

        } else if (strcmp(argv[i], "--limit") == 0) {
            NEED_VALUE("--limit");
            if (!parse_u64(argv[++i], &limitv) || limitv > 0xFFFFFFFFull) {
                fprintf(stderr, "bad --limit value: %s\n", argv[i]);
                return EX_USAGE;
            }
        } else if (strcmp(argv[i], "--scan-pid") == 0) {
            ONE_MODE(); NEED_VALUE("--scan-pid");
            if (!parse_u64(argv[++i], &pidv) || pidv > 0xFFFFFFFFull) {
                fprintf(stderr, "bad --scan-pid value: %s\n", argv[i]);
                return EX_USAGE;
            }
            mode = M_SCAN_PID;

        } else if (strcmp(argv[i], "--corpus") == 0) {
            ONE_MODE(); NEED_VALUE("--corpus");
            mode = M_CORPUS; arg = argv[++i];

        } else if (strcmp(argv[i], "--enc") == 0) {
            NEED_VALUE("--enc");
            enc = argv[++i];

        } else if (strcmp(argv[i], "--offset") == 0) {
            NEED_VALUE("--offset");
            if (!parse_u64(argv[++i], &offset)) {
                fprintf(stderr, "bad --offset value: %s\n", argv[i]);
                return EX_USAGE;
            }
        } else if (strcmp(argv[i], "--span") == 0) {
            NEED_VALUE("--span");
            if (!parse_u64(argv[++i], &spanv) || spanv > 0xFFFFFFFFull) {
                fprintf(stderr, "bad --span value: %s\n", argv[i]);
                return EX_USAGE;
            }
        } else if (strcmp(argv[i], "--bin-only") == 0) {
            bin_only = 1;

        } else if (strcmp(argv[i], "--best") == 0) {
            best = 1;

        } else if (strcmp(argv[i], "--tlv") == 0) {
            tlv = 1;

        } else if (strcmp(argv[i], "--include-image") == 0) {
            memflags |= GSK_MEM_INCLUDE_IMAGE;

        } else if (strcmp(argv[i], "--include-mapped") == 0) {
            memflags |= GSK_MEM_INCLUDE_MAPPED;

        } else if (strcmp(argv[i], "--min-score") == 0) {
            NEED_VALUE("--min-score");
            if (!parse_u64(argv[++i], &minsc) || minsc > 100u) {
                fprintf(stderr, "bad --min-score value: %s\n", argv[i]);
                return EX_USAGE;
            }

        } else if (strcmp(argv[i], "--ndjson") == 0) {
            g_ndjson = 1;

        } else if (strcmp(argv[i], "--redact-strict") == 0) {
            g_redact_strict = 1;

        } else if (strcmp(argv[i], "--unsafe-show") == 0) {
            g_show_digits = 1;

        } else if (strcmp(argv[i], "--verbose") == 0) {
            g_verbose = 1;

        } else if (strcmp(argv[i], "--version") == 0) {
            printf("goshawk %s\n", GSK_VERSION_STR);
            return EX_OK;

        } else {
            fprintf(stderr, "unknown option: %s\n\n", argv[i]);
            usage();
            return EX_USAGE;
        }
    }

    if (mode == M_NONE) { usage(); return EX_USAGE; }

    /*  The per-run key exists only while the process does. Set up
     *  before any scan and wiped on every exit path below.       */
    if (gsk_redact_init() != GSK_OK) {
        fprintf(stderr, "cannot obtain randomness for the redaction key\n");
        return EX_SOFTWARE;
    }

    if (g_show_digits)
        fprintf(stderr,
                "warning: --unsafe-show prints full digit runs to stdout\n");

    switch (mode) {
    case M_LUHN:
        rc = probe_luhn(arg);
        gsk_redact_wipe();
        return rc;

    case M_HEX:
        buf = hex_to_bytes(arg, &len);
        if (buf == NULL) {
            fprintf(stderr, "bad hex input: expected an even number of "
                            "hex digits\n");
            return EX_DATAERR;
        }
        rc = probe_buffer(buf, len, enc, offset, (uint32_t)spanv);
        free(buf);
        gsk_redact_wipe();
        return rc;

    case M_FILE:
        buf = read_file(arg, &len);
        if (buf == NULL) return EX_DATAERR;
        rc = probe_buffer(buf, len, enc, offset, (uint32_t)spanv);
        free(buf);
        return rc;

    case M_SCAN_HEX:
        buf = hex_to_bytes(arg, &len);
        if (buf == NULL) {
            fprintf(stderr, "bad hex input: expected an even number of "
                            "hex digits\n");
            return EX_DATAERR;
        }
        rc = scan_buffer(buf, len, enc, (unsigned)limitv, bin_only,
                         (unsigned)minsc, best, tlv, offset, (uint32_t)spanv);
        free(buf);
        return rc;

    case M_SCAN_FILE:
        buf = read_file(arg, &len);
        if (buf == NULL) return EX_DATAERR;
        rc = scan_buffer(buf, len, enc, (unsigned)limitv, bin_only,
                         (unsigned)minsc, best, tlv, offset, (uint32_t)spanv);
        free(buf);
        return rc;

    case M_SCAN_PID:
        return scan_pid((uint32_t)pidv, enc, (unsigned)limitv, bin_only,
                        (unsigned)minsc, best, tlv, memflags);

    case M_CORPUS: {
        gsk_corpus_stats cs;
        cs.checks = 0; cs.failed = 0;
        if (gsk_corpus_run(arg, g_verbose, &cs) != GSK_OK) return EX_SOFTWARE;
        fprintf(stderr, "%u corpus checks, %u failed\n", cs.checks, cs.failed);
        return cs.failed ? EX_FAILED : EX_OK;
    }

    case M_TEST:
        break;

    case M_NONE:
    default:
        usage();
        return EX_USAGE;
    }

    if (strcmp(which, "luhn") == 0)        test_luhn();
    else if (strcmp(which, "decode") == 0) test_decode();
    else if (strcmp(which, "bin") == 0)    test_bin();
    else if (strcmp(which, "score") == 0)  test_score();
    else if (strcmp(which, "scan") == 0)   test_scan();
    else if (strcmp(which, "tlv") == 0)    test_tlv();
    else if (strcmp(which, "mem") == 0)    test_mem();
    else if (strcmp(which, "arb") == 0)    test_arbitrate();
    else if (strcmp(which, "redact") == 0) test_redact();
    else if (strcmp(which, "all") == 0)  { test_luhn(); test_decode();
                                           test_bin();  test_score();
                                           test_scan(); test_tlv();
                                           test_mem(); test_arbitrate();
                                           test_redact(); }
    else { usage(); return EX_USAGE; }

    fprintf(stderr, "\n%u checks, %u failed\n", g_checks, g_failed);
    gsk_redact_wipe();
    return g_failed ? EX_FAILED : EX_OK;
}
