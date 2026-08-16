/*  gsk.h -- the single header of the project.
 *
 *  Stage 0.1: only luhn.c and decode.c exist.
 *  Anything absent from this file has not been designed yet and is
 *  therefore not declared here.
 *
 *  Rule: the header holds exactly what the existing modules need.
 *  No forward declarations "for later" -- a contract is fixed
 *  together with its implementation, never ahead of it.
 */
#ifndef GSK_H
#define GSK_H

#include <stddef.h>
#include <stdint.h>

#define GSK_VERSION_STR "0.1.0-dev"

#define GSK_MIN_PAN_DIGITS 13
#define GSK_MAX_PAN_DIGITS 19

/* ------------------------------------------------------------------ */
/*  status codes                                                       */
/* ------------------------------------------------------------------ */

/*  Some codes describe a normal pipeline outcome rather than a
 *  failure: the overwhelming majority of inspected regions are not
 *  candidates, and saying so is the module working, not breaking. */
typedef enum {
    GSK_OK = 0,

    /* failures */
    GSK_E_INVALID_ARG,

    /* ordinary pipeline outcomes */
    GSK_E_NOT_CANDIDATE,   /* fewer digits than the minimum          */
    GSK_E_MALFORMED        /* structure does not match the encoding  */
} gsk_status;

/*  Implemented in decode.c next to gsk_encoding_name: both map an
 *  enum to a string. Deliberately not inline in the header -- that
 *  would create an unused static function in every translation unit
 *  (MSVC C4505 under /W4).                                          */
const char *gsk_strerror(gsk_status s);

/* ------------------------------------------------------------------ */
/*  encodings                                                          */
/* ------------------------------------------------------------------ */

typedef enum {
    GSK_ENC_ASCII     = 1u << 0,
    GSK_ENC_SEPARATED = 1u << 1,  /* ASCII with spaces or dashes      */
    GSK_ENC_UTF16LE   = 1u << 2,
    GSK_ENC_UTF16BE   = 1u << 3,
    GSK_ENC_BCD       = 1u << 4,  /* packed BCD, F padding -- EMV     */
    GSK_ENC_EBCDIC    = 1u << 5   /* CP037 / CP1047 -- mainframe      */
} gsk_encoding;

/*  Every encoding at once. Used as a scanner mask and as the "try
 *  everything" default; kept here so the list has one home.      */
#define GSK_ENC_ALL                                                       \
    ((unsigned)GSK_ENC_ASCII   | (unsigned)GSK_ENC_SEPARATED |            \
     (unsigned)GSK_ENC_UTF16LE | (unsigned)GSK_ENC_UTF16BE   |            \
     (unsigned)GSK_ENC_BCD     | (unsigned)GSK_ENC_EBCDIC)

const char *gsk_encoding_name(gsk_encoding e);

/* ------------------------------------------------------------------ */
/*  candidate -- input to the decoder                                  */
/* ------------------------------------------------------------------ */

typedef struct {
    uint64_t     offset;   /* from the start of the buffer            */
    uint32_t     span;     /* how many bytes may be read              */
    gsk_encoding enc;
} gsk_candidate;

/* ------------------------------------------------------------------ */
/*  normalised digits -- output of the decoder                         */
/* ------------------------------------------------------------------ */

/*  Not merely digits, but digits with provenance. consumed gives the
 *  true byte span of a hit; separators and pad_f feed later scoring:
 *  4111-1111-... and 41111111... are different evidence even though
 *  the digits are identical.
 *
 *  dend[i] is how many bytes from the start of the candidate are
 *  consumed through digit i inclusive. It exists because a run of
 *  digits is not the same thing as a hit: a 25-digit run may contain
 *  a 16-digit PAN, and whoever emits that hit must state its byte
 *  extent. Only the decoder knows how digits map onto bytes -- in
 *  BCD two digits share one byte, in UTF-16 one digit takes two,
 *  under SEPARATED the mapping is irregular -- so the decoder is the
 *  only place that can record it without duplicating the rules.
 *  By construction consumed == dend[n-1] whenever n > 0.        */
typedef struct {
    uint8_t  d[GSK_MAX_PAN_DIGITS];  /* values 0..9, NOT ASCII        */
    uint8_t  n;
    uint32_t consumed;               /* source bytes consumed         */
    uint32_t dend[GSK_MAX_PAN_DIGITS];
    uint8_t  separators;
    uint8_t  pad_f;                  /* F padding was present (BCD)   */
    uint8_t  truncated;              /* run longer than 19, cut short */
} gsk_digits;

/* ------------------------------------------------------------------ */
/*  hit -- output of the scanner                                       */
/* ------------------------------------------------------------------ */

/*  d[] holds cleartext digits and MUST NOT leave this address space.
 *  Redaction to first6/last4 belongs to a later module; the boundary
 *  is written down here, at the moment the field is introduced,
 *  rather than discovered later.                                   */
typedef struct {
    uint64_t     offset;     /* byte offset of the first digit       */
    uint32_t     span;       /* bytes covered by exactly these digits */
    gsk_encoding enc;
    uint8_t      d[GSK_MAX_PAN_DIGITS];
    uint8_t      n;
    uint8_t      separators;
    uint8_t      pad_f;
} gsk_hit;

typedef void (*gsk_hit_fn)(const gsk_hit *hit, void *ctx);


/* ------------------------------------------------------------------ */
/*  API                                                                */
/* ------------------------------------------------------------------ */

/*  luhn.c */
int     gsk_luhn_check(const uint8_t *d, uint8_t n);
uint8_t gsk_luhn_checkdigit(const uint8_t *d, uint8_t n);

/*  decode.c */
void       gsk_digits_clear(gsk_digits *dg);
gsk_status gsk_decode(const uint8_t *buf, size_t len,
                      const gsk_candidate *cand, gsk_digits *out);

/* ------------------------------------------------------------------ */
/*  BIN classification                                                 */
/* ------------------------------------------------------------------ */

typedef enum {
    GSK_BRAND_UNKNOWN = 0,
    GSK_BRAND_VISA,
    GSK_BRAND_MASTERCARD,
    GSK_BRAND_AMEX,
    GSK_BRAND_DISCOVER,
    GSK_BRAND_DINERS,
    GSK_BRAND_JCB,
    GSK_BRAND_MAESTRO,
    GSK_BRAND_UNIONPAY,
    GSK_BRAND_MIR,
    GSK_BRAND_UZCARD,
    GSK_BRAND_HUMO
} gsk_brand;

const char *gsk_brand_name(gsk_brand b);

/*  prefix_hit and length_ok are kept apart on purpose. "Prefix sits
 *  in an assigned range but the length is wrong" is different
 *  evidence from "prefix belongs to nobody": the first can be a
 *  truncated PAN or a window cut short, the second is almost always
 *  arithmetic noise. Collapsing them into one boolean would throw
 *  that distinction away before scoring ever sees it.             */
typedef struct {
    gsk_brand brand;        /* set only when both conditions hold  */
    uint8_t   prefix_hit;   /* some range matched on prefix alone  */
    uint8_t   length_ok;    /* ...and this length is allowed by it */
    uint8_t   verified;     /* range published by the scheme itself */
    uint8_t   spec;         /* range strength, tenths of a decimal digit */
} gsk_bin_result;

gsk_status gsk_bin_lookup(const uint8_t *d, uint8_t n, gsk_bin_result *out);

/* ------------------------------------------------------------------ */
/*  corpus regression harness                                          */
/* ------------------------------------------------------------------ */

/*  A corpus is stored as a recipe, never as bytes.
 *
 *  Two reasons, and the first is not negotiable. A file containing a
 *  real PAN cannot be committed: once in git history it cannot be
 *  taken back out, and the repository itself becomes cardholder data.
 *  A recipe names a filler and the test numbers to plant in it, and
 *  the bytes are assembled in memory at check time.
 *
 *  The second reason is reproducibility. The filler comes from a
 *  seeded generator defined in this project, so every machine builds
 *  byte-identical input without shipping a megabyte of sample data.
 */
typedef struct {
    unsigned checks;
    unsigned failed;
} gsk_corpus_stats;

gsk_status gsk_corpus_run(const char *path, int verbose,
                          gsk_corpus_stats *stats);

/* ------------------------------------------------------------------ */
/*  scoring                                                            */
/* ------------------------------------------------------------------ */

/*  Named evidence, not an opaque number. Every point in the score
 *  traces back to one of these flags, so a finding can be argued
 *  about rather than merely believed.                             */
typedef enum {
    GSK_EV_LUHN        = 1u << 0,  /* passed the check digit         */
    GSK_EV_BIN         = 1u << 1,  /* prefix and length match a range */
    GSK_EV_BIN_BADLEN  = 1u << 2,  /* prefix matches, length does not */
    GSK_EV_PUBLISHED   = 1u << 3,  /* that range comes from the scheme */
    GSK_EV_LEN_COMMON  = 1u << 4,  /* 16 digits, the usual case      */
    GSK_EV_GROUPED     = 1u << 5,  /* separators in a card layout    */
    GSK_EV_BCD_PAD     = 1u << 6,  /* F pad, a structural marker     */
    GSK_EV_FEW_DIGITS  = 1u << 7   /* degenerate digit variety       */
} gsk_evidence;

typedef struct {
    int16_t  score;      /* 0..100                                  */
    uint32_t evidence;   /* OR of gsk_evidence                      */
    uint8_t  bin_spec;   /* range strength that fed the score       */
    uint8_t  distinct;   /* how many different digit values occur   */
} gsk_score_result;

/*  score.c -- stateless evidence weighting for one hit.
 *
 *  Deliberately does not arbitrate between overlapping windows:
 *  that needs a set of hits, and a set operation does not belong in
 *  a per-item function. Arbitration consumes this score, so this
 *  module has to exist first.                                     */
gsk_status gsk_score(const gsk_hit *hit, gsk_score_result *out);

const char *gsk_evidence_name(gsk_evidence e);

/*  scan_naive.c -- the reference scanner.
 *
 *  Deliberately exhaustive and deliberately slow. It tries every byte
 *  offset under every requested encoding and emits every window of
 *  13..19 digits that passes Luhn, overlapping windows included. It
 *  does not choose between them and does not filter by BIN.
 *
 *  That is the whole point: a reference used to measure later stages
 *  must not contain a selection policy of its own, or the recall lost
 *  to that policy becomes unmeasurable by construction. Arbitration
 *  belongs to score.c, where it will be explicit and tunable.
 *
 *  enc_mask is an OR of gsk_encoding values. The callback runs once
 *  per hit; the scanner allocates nothing and keeps no state, so
 *  memory policy stays with the caller.                          */
gsk_status gsk_scan_naive(const uint8_t *buf, size_t len,
                          unsigned enc_mask, gsk_hit_fn cb, void *ctx);

#endif /* GSK_H */
