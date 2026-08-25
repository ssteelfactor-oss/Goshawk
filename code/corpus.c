/*  code/corpus.c -- regression harness over synthetic corpora.
 *
 *  Three defects were found by hand during development: two in the
 *  tests themselves and one in the BCD decoder, where a real PAN
 *  packed into a binary went missing because a stray 0xFF followed
 *  it. Each was found by running something once and reading the
 *  output. Nothing about that is repeatable, and a fix nobody can
 *  re-verify is a fix only until the next refactor.
 *
 *  This module turns those runs into assertions. A recipe describes
 *  a buffer and what must be found in it; the harness assembles the
 *  bytes, scans them, and compares. Expectations are semantic --
 *  offset, encoding, length, brand, minimum score -- not lines of
 *  text, so reformatting the report does not break the tests.
 *
 *  Recipe grammar, one directive per line, '#' starts a comment:
 *
 *      name    <free text>
 *      filler  <bytes|digits|prose> <length> <seed>
 *      insert  <offset> <encoding> <digits>
 *      expect  <offset> <encoding> <n> <brand|-> <min score>
 *      maxhits <encoding> <count>
 *
 *  insert writes guard bytes either side of the planted number so a
 *  test cannot silently depend on what the filler happens to put
 *  next to it. Text encodings get '*', which no decoder accepts;
 *  BCD gets 0xFF, which is deliberately the exact byte that once
 *  erased a real card.
 *
 *  maxhits is a ceiling on total hits for an encoding. It is the
 *  only guard against a change that finds everything by finding
 *  everything -- recall without it proves nothing.
 */
#if defined(_MSC_VER)
#  define _CRT_SECURE_NO_WARNINGS 1
#endif

#include "../include/gsk.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_LINE     512
#define MAX_EXPECT    32
#define MAX_MAXHITS    8
#define MAX_FILLER  (16u * 1024u * 1024u)

/* ------------------------------------------------------------------ */
/*  deterministic filler                                               */
/* ------------------------------------------------------------------ */

/*  xorshift32. Not a good generator and not meant to be one: the
 *  only requirement is that every machine produces the same bytes
 *  from the same seed, which rules out rand() and its
 *  implementation-defined sequence.                                */
static uint32_t xs_next(uint32_t *s)
{
    uint32_t x = *s;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *s = x;
    return x;
}

typedef enum { F_BYTES, F_DIGITS, F_PROSE } filler_kind;

static void fill_buffer(uint8_t *buf, size_t len, filler_kind k, uint32_t seed)
{
    /*  A zero seed is a fixed point of xorshift, so it is nudged
     *  rather than silently producing a buffer of zeros.        */
    uint32_t s = seed ? seed : 0x9E3779B9u;
    size_t   i = 0;

    for (i = 0; i < len; i++) {
        uint32_t r = xs_next(&s);

        switch (k) {
        case F_DIGITS:
            buf[i] = (uint8_t)('0' + (r % 10u));
            break;
        case F_PROSE:
            /*  Lowercase letters and spaces. Bytes 0x61..0x69 are
             *  valid BCD nibble pairs, which is why plain prose
             *  produces BCD hits -- a property worth having under
             *  test rather than rediscovered in the field.      */
            buf[i] = (r % 7u == 0u) ? (uint8_t)' '
                                    : (uint8_t)('a' + (r % 26u));
            break;
        case F_BYTES:
        default:
            buf[i] = (uint8_t)(r & 0xFFu);
            break;
        }
    }
}

/* ------------------------------------------------------------------ */
/*  planting a number                                                  */
/* ------------------------------------------------------------------ */

/*  A pseudo-encoding for recipes: plants a complete BER-TLV frame
 *  rather than a bare value. Not a gsk_encoding because nothing
 *  decodes "tlv" -- the frame is what tlv.c looks for, and what it
 *  hands to the BCD decoder is the value inside.               */
#define ENC_TLV5A ((gsk_encoding)0x4000)


/*  Returns bytes written, or 0 if the number does not fit or the
 *  encoding is unsupported for planting.                           */
/*  ENC_TLV5A sits outside gsk_encoding on purpose, so it is handled
 *  before the switch rather than inside it: a case label for a value
 *  the enum does not contain is a warning, and warnings are errors
 *  here.                                                          */
static size_t plant_tlv5a(uint8_t *buf, size_t len, size_t off,
                          const uint8_t *d, uint8_t n)
{
    size_t need = 2u + ((size_t)n + 1u) / 2u;
    size_t i, w = 0;

    if (off < 1u || off + need + 1u > len) return 0;

    buf[off - 1u] = 0xFFu;
    buf[off + w++] = 0x5Au;                              /* tag        */
    buf[off + w++] = (uint8_t)(((size_t)n + 1u) / 2u);   /* length     */
    for (i = 0; i < n; i += 2u) {
        uint8_t lo = (i + 1u < n) ? d[i + 1u] : 0x0Fu;
        buf[off + w++] = (uint8_t)((d[i] << 4) | lo);
    }
    buf[off + w] = 0xFFu;
    return w;
}

static size_t plant(uint8_t *buf, size_t len, size_t off,
                    gsk_encoding enc, const uint8_t *d, uint8_t n)
{
    size_t  need, i, w = 0;
    uint8_t guard = (enc == GSK_ENC_BCD) ? 0xFFu : (uint8_t)'*';

    if (enc == ENC_TLV5A) return plant_tlv5a(buf, len, off, d, n);

    switch (enc) {
    case GSK_ENC_ASCII:
    case GSK_ENC_EBCDIC:   need = n;                    break;
    case GSK_ENC_UTF16LE:
    case GSK_ENC_UTF16BE:  need = (size_t)n * 2u;       break;
    case GSK_ENC_BCD:      need = ((size_t)n + 1u) / 2u; break;
    case GSK_ENC_SEPARATED:need = (size_t)n + (size_t)((n - 1u) / 4u); break;
    default:               return 0;
    }

    if (off < 1u || off + need + 1u > len) return 0;

    buf[off - 1u] = guard;

    switch (enc) {
    case GSK_ENC_ASCII:
        for (i = 0; i < n; i++) buf[off + w++] = (uint8_t)('0' + d[i]);
        break;
    case GSK_ENC_EBCDIC:
        for (i = 0; i < n; i++) buf[off + w++] = (uint8_t)(0xF0u + d[i]);
        break;
    case GSK_ENC_UTF16LE:
        for (i = 0; i < n; i++) {
            buf[off + w++] = (uint8_t)('0' + d[i]);
            buf[off + w++] = 0x00u;
        }
        break;
    case GSK_ENC_UTF16BE:
        for (i = 0; i < n; i++) {
            buf[off + w++] = 0x00u;
            buf[off + w++] = (uint8_t)('0' + d[i]);
        }
        break;
    case GSK_ENC_SEPARATED:
        for (i = 0; i < n; i++) {
            if (i > 0 && i % 4u == 0u) buf[off + w++] = (uint8_t)' ';
            buf[off + w++] = (uint8_t)('0' + d[i]);
        }
        break;
    case GSK_ENC_BCD:
        for (i = 0; i < n; i += 2u) {
            uint8_t lo = (i + 1u < n) ? d[i + 1u] : 0x0Fu;
            buf[off + w++] = (uint8_t)((d[i] << 4) | lo);
        }
        break;
    default:
        return 0;
    }

    buf[off + w] = guard;
    return w;
}

/* ------------------------------------------------------------------ */
/*  recipe                                                             */
/* ------------------------------------------------------------------ */

typedef struct {
    uint64_t     offset;
    gsk_encoding enc;
    uint8_t      n;
    gsk_brand    brand;      /* GSK_BRAND_UNKNOWN means "any"        */
    int          any_brand;
    int          min_score;
    int          seen;
} expect_rec;

typedef struct {
    gsk_encoding enc;
    unsigned     ceiling;
    unsigned     seen;
} maxhits_rec;

typedef struct {
    char        name[128];
    uint8_t    *buf;
    size_t      len;
    unsigned    mask;
    expect_rec  exp[MAX_EXPECT];
    size_t      nexp;
    maxhits_rec cap[MAX_MAXHITS];
    size_t      ncap;
} recipe;

static gsk_encoding enc_from_name(const char *s)
{
    static const gsk_encoding all[] = {
        GSK_ENC_ASCII, GSK_ENC_SEPARATED, GSK_ENC_UTF16LE,
        GSK_ENC_UTF16BE, GSK_ENC_BCD, GSK_ENC_EBCDIC
    };
    size_t i;

    if (strcmp(s, "tlv5a") == 0) return ENC_TLV5A;

    for (i = 0; i < sizeof all / sizeof all[0]; i++)
        if (strcmp(s, gsk_encoding_name(all[i])) == 0) return all[i];
    return (gsk_encoding)0;
}

static int brand_from_name(const char *s, gsk_brand *out)
{
    int b;

    for (b = 0; b <= (int)GSK_BRAND_HUMO; b++) {
        if (strcmp(s, gsk_brand_name((gsk_brand)b)) == 0) {
            *out = (gsk_brand)b;
            return 1;
        }
    }
    return 0;
}

static uint8_t digits_from(const char *s, uint8_t *out)
{
    uint8_t n = 0;

    while (*s && n < GSK_MAX_PAN_DIGITS) {
        if (*s >= '0' && *s <= '9') out[n++] = (uint8_t)(*s - '0');
        s++;
    }
    return n;
}

/* ------------------------------------------------------------------ */
/*  collecting hits                                                    */
/* ------------------------------------------------------------------ */

/*  A hit is "tlv" when a tag framed it, whatever byte encoding the
 *  value used. Recipes name that separately so an expectation can
 *  say "anchored", not merely "bcd".                            */
static int hit_is_tlv(const gsk_hit *hit) { return hit->tag != 0; }

static void corpus_cb(const gsk_hit *hit, void *ctx)
{
    recipe          *r = (recipe *)ctx;
    gsk_score_result sc = { 0 };
    gsk_bin_result   bin = { 0 };
    size_t           i = 0;

    for (i = 0; i < r->ncap; i++) {
        if (r->cap[i].enc == ENC_TLV5A) {
            if (hit_is_tlv(hit)) r->cap[i].seen++;
        } else if (r->cap[i].enc == hit->enc && !hit_is_tlv(hit)) {
            r->cap[i].seen++;
        }
    }

    if (gsk_score(hit, &sc) != GSK_OK) return;
    if (gsk_bin_lookup(hit->d, hit->n, &bin) != GSK_OK) return;

    for (i = 0; i < r->nexp; i++) {
        expect_rec *e = &r->exp[i];

        if (e->seen)                       continue;
        if (e->offset != hit->offset)      continue;
        if (e->enc == ENC_TLV5A) {
            if (!hit_is_tlv(hit)) continue;
        } else if (e->enc != hit->enc || hit_is_tlv(hit)) {
            continue;
        }
        if (e->n      != hit->n)           continue;
        if (!e->any_brand && e->brand != bin.brand) continue;
        if (sc.score < e->min_score)       continue;
        e->seen = 1;
    }
}

/* ------------------------------------------------------------------ */

static void recipe_free(recipe *r)
{
    free(r->buf);
    r->buf = 0;
}

static int parse_line(recipe *r, char *line, int lineno, const char *path)
{
    char *tok = strtok(line, " \t\r\n");

    if (tok == NULL || tok[0] == '#') return 1;

    if (strcmp(tok, "name") == 0) {
        char *rest = strtok(NULL, "\r\n");
        if (rest == NULL) rest = "unnamed";
        while (*rest == ' ' || *rest == '\t') rest++;
        snprintf(r->name, sizeof r->name, "%s", rest);
        return 1;
    }

    if (strcmp(tok, "filler") == 0) {
        char       *kind = strtok(NULL, " \t\r\n");
        char       *slen = strtok(NULL, " \t\r\n");
        char       *seed = strtok(NULL, " \t\r\n");
        filler_kind k = F_BYTES;
        size_t      n = 0;

        if (kind == NULL || slen == NULL || seed == NULL) goto bad;
        if      (strcmp(kind, "bytes")  == 0) k = F_BYTES;
        else if (strcmp(kind, "digits") == 0) k = F_DIGITS;
        else if (strcmp(kind, "prose")  == 0) k = F_PROSE;
        else goto bad;

        n = (size_t)strtoul(slen, NULL, 0);
        if (n == 0 || n > MAX_FILLER) goto bad;

        free(r->buf);
        r->buf = (uint8_t *)malloc(n);
        if (r->buf == NULL) goto bad;
        r->len = n;
        fill_buffer(r->buf, n, k, (uint32_t)strtoul(seed, NULL, 0));
        return 1;
    }

    if (strcmp(tok, "insert") == 0) {
        char        *soff = strtok(NULL, " \t\r\n");
        char        *senc = strtok(NULL, " \t\r\n");
        char        *snum = strtok(NULL, " \t\r\n");
        uint8_t      d[GSK_MAX_PAN_DIGITS] = { 0 };
        uint8_t      n = 0;
        gsk_encoding e = 0;
        size_t       off = 0;

        if (soff == NULL || senc == NULL || snum == NULL) goto bad;
        if (r->buf == NULL) goto bad;         /* filler must come first */

        e = enc_from_name(senc);
        if (e == 0) goto bad;
        n = digits_from(snum, d);
        if (n < GSK_MIN_PAN_DIGITS) goto bad;

        off = (size_t)strtoul(soff, NULL, 0);
        if (plant(r->buf, r->len, off, e, d, n) == 0) goto bad;
        r->mask |= (unsigned)e;
        return 1;
    }

    if (strcmp(tok, "expect") == 0) {
        char       *soff  = strtok(NULL, " \t\r\n");
        char       *senc  = strtok(NULL, " \t\r\n");
        char       *sn    = strtok(NULL, " \t\r\n");
        char       *sbr   = strtok(NULL, " \t\r\n");
        char       *ssc   = strtok(NULL, " \t\r\n");
        expect_rec *e;

        if (soff == NULL || senc == NULL || sn == NULL ||
            sbr == NULL || ssc == NULL) goto bad;
        if (r->nexp >= MAX_EXPECT) goto bad;

        e = &r->exp[r->nexp];
        e->enc = enc_from_name(senc);
        if (e->enc == 0) goto bad;

        e->offset    = (uint64_t)strtoull(soff, NULL, 0);
        e->n         = (uint8_t)strtoul(sn, NULL, 0);
        e->min_score = (int)strtol(ssc, NULL, 0);
        e->seen      = 0;
        e->any_brand = (strcmp(sbr, "any") == 0);
        e->brand     = GSK_BRAND_UNKNOWN;
        if (!e->any_brand && !brand_from_name(sbr, &e->brand)) goto bad;

        r->mask |= (unsigned)e->enc;
        r->nexp++;
        return 1;
    }

    if (strcmp(tok, "maxhits") == 0) {
        char *senc = strtok(NULL, " \t\r\n");
        char *scnt = strtok(NULL, " \t\r\n");

        if (senc == NULL || scnt == NULL) goto bad;
        if (r->ncap >= MAX_MAXHITS) goto bad;

        r->cap[r->ncap].enc = enc_from_name(senc);
        if (r->cap[r->ncap].enc == 0) goto bad;
        r->cap[r->ncap].ceiling = (unsigned)strtoul(scnt, NULL, 0);
        r->cap[r->ncap].seen    = 0;
        r->mask |= (unsigned)r->cap[r->ncap].enc;
        r->ncap++;
        return 1;
    }

bad:
    fprintf(stderr, "%s:%d: bad directive\n", path, lineno);
    return 0;
}

gsk_status gsk_corpus_run(const char *path, int verbose,
                          gsk_corpus_stats *stats)
{
    FILE      *f = 0;
    recipe     r = { 0 };
    char       line[MAX_LINE] = { 0 };
    int        lineno = 0;
    size_t     i = 0;
    gsk_status st = GSK_OK;
    unsigned   local_fail = 0;

    if (path == NULL || stats == NULL) return GSK_E_INVALID_ARG;

    memset(&r, 0, sizeof r);
    snprintf(r.name, sizeof r.name, "%s", path);

    f = fopen(path, "rb");
    if (f == NULL) {
        fprintf(stderr, "cannot open %s\n", path);
        return GSK_E_INVALID_ARG;
    }

    while (fgets(line, (int)sizeof line, f) != NULL) {
        lineno++;
        if (!parse_line(&r, line, lineno, path)) {
            fclose(f);
            recipe_free(&r);
            return GSK_E_MALFORMED;
        }
    }
    fclose(f);

    if (r.buf == NULL) {
        fprintf(stderr, "%s: no filler directive\n", path);
        return GSK_E_MALFORMED;
    }
    if (r.mask == 0) r.mask = GSK_ENC_ALL;

    /*  A recipe that mentions tlv gets both scanners over the same
     *  bytes: that is the only way an expectation can say the anchor
     *  found one thing where the sweep found many.              */
    if (r.mask & (unsigned)ENC_TLV5A) {
        st = gsk_tlv_scan(r.buf, r.len, corpus_cb, &r);
        if (st != GSK_OK) { recipe_free(&r); return st; }
    }
    if (r.mask & GSK_ENC_ALL) {
        st = gsk_scan_naive(r.buf, r.len, r.mask & GSK_ENC_ALL,
                            corpus_cb, &r);
        if (st != GSK_OK) { recipe_free(&r); return st; }
    }

    for (i = 0; i < r.nexp; i++) {
        const expect_rec *e = &r.exp[i];

        stats->checks++;
        if (e->seen) {
            if (verbose)
                printf("  ok    %s: 0x%08llx %s n=%u\n", r.name,
                       (unsigned long long)e->offset,
                       e->enc == ENC_TLV5A ? "tlv5a"
                                           : gsk_encoding_name(e->enc),
                       (unsigned)e->n);
            continue;
        }
        stats->failed++;
        local_fail++;
        printf("  FAIL  %s: expected 0x%08llx %s n=%u %s score>=%d, "
               "not found\n", r.name, (unsigned long long)e->offset,
               e->enc == ENC_TLV5A ? "tlv5a" : gsk_encoding_name(e->enc),
               (unsigned)e->n,
               e->any_brand ? "any" : gsk_brand_name(e->brand),
               e->min_score);
    }

    for (i = 0; i < r.ncap; i++) {
        const maxhits_rec *c = &r.cap[i];

        stats->checks++;
        if (c->seen <= c->ceiling) {
            if (verbose)
                printf("  ok    %s: %s %u hits, ceiling %u\n", r.name,
                       c->enc == ENC_TLV5A ? "tlv5a"
                                           : gsk_encoding_name(c->enc),
                       c->seen, c->ceiling);
            continue;
        }
        stats->failed++;
        local_fail++;
        printf("  FAIL  %s: %s produced %u hits, ceiling %u\n", r.name,
               c->enc == ENC_TLV5A ? "tlv5a" : gsk_encoding_name(c->enc),
               c->seen, c->ceiling);
    }

    if (local_fail == 0)
        printf("  PASS  %s (%llu bytes)\n", r.name,
               (unsigned long long)r.len);

    recipe_free(&r);
    return GSK_OK;
}
