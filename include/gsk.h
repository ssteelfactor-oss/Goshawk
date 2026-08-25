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

    GSK_E_ACCESS,          /* the OS refused, not our mistake        */
    GSK_E_UNSUPPORTED,     /* not available on this platform         */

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

    /*  Where the bytes came from, when the caller knows. A scan of a
     *  buffer cannot know; a scan of a process can, and the answer
     *  changes what the finding means. Data in writable private
     *  memory is live working data. The same digits in a read-only
     *  mapped image are a constant compiled into a binary.
     *
     *  Deliberately NOT "heap" or "stack". VirtualQueryEx reports
     *  the type and the protection and nothing finer; separating a
     *  heap from a thread stack needs every thread's TEB, which is
     *  a different piece of work. Labelling a guess as a fact in a
     *  forensic report is worse than saying less.               */
    uint8_t      region;     /* gsk_region                           */
    uint8_t      writable;   /* the page was writable when read      */

    /*  BER-TLV tag that framed this value, or 0 when the hit was
     *  found by sweeping rather than by anchor. The distinction is
     *  the strongest single piece of evidence available: a length
     *  field that says "the next eight bytes are a PAN", followed by
     *  eight bytes that decode to a Luhn-valid PAN, is not something
     *  random data produces.                                      */
    uint16_t     tag;
} gsk_hit;

typedef void (*gsk_hit_fn)(const gsk_hit *hit, void *ctx);

typedef enum {
    GSK_REGION_UNKNOWN = 0,  /* a buffer scan; provenance not known  */
    GSK_REGION_PRIVATE,      /* MEM_PRIVATE -- heap, stack, VirtualAlloc */
    GSK_REGION_IMAGE,        /* MEM_IMAGE -- a mapped executable     */
    GSK_REGION_MAPPED        /* MEM_MAPPED -- a file mapping         */
} gsk_region;

const char *gsk_region_name(uint8_t r);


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
    GSK_EV_FEW_DIGITS  = 1u << 7,  /* degenerate digit variety       */
    GSK_EV_TLV         = 1u << 8   /* framed by a BER-TLV tag        */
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

/* ------------------------------------------------------------------ */
/*  redaction                                                          */
/* ------------------------------------------------------------------ */

/*  What a finding looks like once it is allowed to leave this
 *  address space.
 *
 *  gsk_hit carries cleartext digits and must never be serialised.
 *  This is what replaces it: enough to act on, not enough to
 *  transact with. first6 and last4 are the maximum PCI DSS 3.4.1
 *  permits for display.
 *
 *  Worth knowing rather than assuming: on a 13-digit PAN, first6 and
 *  last4 leave three unknown digits, one of which Luhn determines --
 *  about a hundred candidates. The standard permits it; the
 *  arithmetic is what it is. GSK_REDACT_STRICT drops first6 for
 *  output that leaves a scanned host.                             */
typedef struct {
    char         first6[7];      /* empty under strict redaction     */
    char         last4[5];
    uint8_t      n;              /* digits in the original           */
    gsk_brand    brand;
    uint8_t      brand_verified;
    int16_t      score;
    uint32_t     evidence;

    /* locator: where it was, precisely enough to go back and look */
    uint64_t     offset;
    uint32_t     span;
    gsk_encoding enc;
    uint16_t     tag;            /* BER-TLV frame, 0 if swept        */
    uint8_t      region;         /* gsk_region                       */
    uint8_t      writable;

    /*  Keyed digest of the full digits, for correlating the same
     *  number across sources without carrying the number. Hex, 16
     *  characters.                                                */
    char         digest[17];
} gsk_finding;

#define GSK_REDACT_STRICT  (1u << 0)   /* drop first6 as well */

/*  Generates the per-run key. Must be called once before
 *  gsk_redact, and gsk_redact_wipe called when done.            */
gsk_status gsk_redact_init(void);
void       gsk_redact_wipe(void);

gsk_status gsk_redact(const gsk_hit *hit, unsigned flags,
                      gsk_finding *out);

/*  Checks SipHash against its published reference vectors. Returns
 *  1 when they match.                                             */
int gsk_redact_selftest(void);

/* ------------------------------------------------------------------ */
/*  process memory                                                     */
/* ------------------------------------------------------------------ */

/*  What was NOT read, and why.
 *
 *  This structure is the point of the module, not a by-product. An
 *  assessor asking "where is cardholder data" needs an answer that
 *  can be wrong in a knowable direction. "Nothing found" is worth
 *  nothing on its own; "nothing found in 412 MB across 88 regions,
 *  with 3 regions refused and 2 processes unopenable" is an
 *  assertion someone can act on.
 *
 *  A scanner that silently skips what it cannot read turns a negative
 *  result into a lie, and does so most often exactly where the
 *  interesting data lives -- the process nobody could open.      */
typedef struct {
    uint64_t bytes_scanned;
    uint64_t bytes_skipped_image;    /* mapped executables, .text/.rdata */
    uint64_t bytes_skipped_mapped;   /* file mappings                    */
    uint64_t bytes_skipped_guarded;  /* no-access or guard pages         */
    uint64_t bytes_failed_read;      /* readable on paper, refused in fact */
    uint32_t regions_scanned;
    uint32_t regions_skipped;
    uint32_t regions_failed;
    uint8_t  debug_privilege;        /* SeDebugPrivilege was obtained    */
    uint8_t  process_opened;
} gsk_coverage;

/*  MEM_IMAGE holds code and constants and is where blind BCD sweeping
 *  produced 30,000 false hits on a 112 KB binary. It is excluded by
 *  default for that reason, not to save time.                     */
#define GSK_MEM_INCLUDE_IMAGE   (1u << 0)
#define GSK_MEM_INCLUDE_MAPPED  (1u << 1)
#define GSK_MEM_ANCHORED        (1u << 2)  /* TLV frames, not sweeping */

/*  mem.c -- read another process and scan what comes back.
 *
 *  Hit offsets are virtual addresses in the target, not offsets into
 *  any buffer of ours. A locator that cannot be looked up in a
 *  debugger is not a locator.
 *
 *  Windows only. On other platforms it returns GSK_E_UNSUPPORTED
 *  rather than failing to compile, so the portable core keeps
 *  building and being sanitised on Linux in CI.                  */
gsk_status gsk_mem_scan_pid(uint32_t pid, unsigned enc_mask, unsigned flags,
                            gsk_hit_fn cb, void *ctx, gsk_coverage *cov);

/* ------------------------------------------------------------------ */
/*  NDJSON output                                                      */
/* ------------------------------------------------------------------ */

/*  One JSON object per line, three record kinds. A stream rather
 *  than a document so a scan that is killed halfway still leaves
 *  everything it had established up to that point.              */
struct gsk_ndjson_ctx;   /* opaque, defined in ndjson.c */

gsk_status gsk_ndjson_finding(void *fp, const gsk_finding *f);
gsk_status gsk_ndjson_coverage(void *fp, uint32_t pid,
                               const gsk_coverage *cov);
gsk_status gsk_ndjson_summary(void *fp, const char *source,
                              uint64_t hits, uint64_t reported);

/*  The chunking wrapper, exposed because it holds the only subtle
 *  logic in the module and subtle logic that cannot be tested does
 *  not stay correct. Portable; see mem.c for what it guards against.
 */
typedef struct {
    gsk_hit_fn cb;
    void      *ctx;
    uint64_t   base_va;    /* address this chunk starts at            */
    uint64_t   prev_end;   /* end of the previous chunk, 0 if first   */
    uint64_t   emitted;
    uint8_t    region;     /* gsk_region of the region being read     */
    uint8_t    writable;
} gsk_mem_emit;

void gsk_mem_emit_hit(const gsk_hit *hit, void *ctx);

/*  tlv.c -- anchored search inside BER-TLV structures.
 *
 *  Blind BCD sweeping does not work and the measurement is not close:
 *  a 112 KB DLL yields around 30,000 Luhn-passing windows, one per
 *  four bytes. Almost any bytes are valid packed BCD, so the
 *  encoding carries nearly no information on its own.
 *
 *  What makes BCD tractable is that it never occurs loose in
 *  practice. It occurs inside a structure that declares it: an EMV
 *  record where tag 5A is followed by a length and then exactly that
 *  many bytes of PAN. The length is the thing blind sweeping lacks
 *  and cannot invent.
 *
 *  So this module does not decode. It finds frames, hands each one a
 *  bounded span, and lets decode.c do its job under the conditions
 *  it was designed for -- the same conditions under which the strict
 *  "a bad nibble voids the field" rule would have been correct.
 *
 *  Tags handled here carry BCD. Track 1 (tag 56) is ASCII with its
 *  own framing and belongs to a separate module.                 */
gsk_status gsk_tlv_scan(const uint8_t *buf, size_t len,
                        gsk_hit_fn cb, void *ctx);

/*  Name of a handled tag, or NULL. Useful for reports and for
 *  telling 0x5A from 0x57 without a lookup table at the call site. */
const char *gsk_tlv_tag_name(uint16_t tag);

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
