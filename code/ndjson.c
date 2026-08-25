/*  code/ndjson.c -- one JSON object per line.
 *
 *  A stream, not a document. A scan of a live host can be killed by
 *  a timeout, a reboot, or an operator who changed their mind, and
 *  everything established before that point should survive. A JSON
 *  array would need its closing bracket to be readable at all, which
 *  makes the most interesting case -- the scan that did not finish
 *  -- the one that produces nothing.
 *
 *  Three record kinds, and the second matters as much as the first:
 *
 *    finding   what was found, already redacted
 *    coverage  what was not read, and why
 *    summary   totals, so a truncated stream is detectable
 *
 *  A consumer that sees findings but no summary knows the scan was
 *  cut short. That is deliberate: silence should be distinguishable
 *  from a clean result.
 *
 *  Nothing here formats a gsk_hit. The only way into this module is
 *  a gsk_finding, which cannot hold a full number.
 */

#include "../include/gsk.h"

#include <stdio.h>
#include <string.h>

/*  Field values written here are digits, hex, and names from fixed
 *  tables, so there is nothing to escape. The check is present
 *  anyway: the day a field carries a process name or a file path,
 *  the absence of escaping would be a silent injection rather than
 *  a visible one.                                                  */
static void json_str(FILE *f, const char *s)
{
    fputc('"', f);
    for (; *s != '\0'; s++) {
        unsigned char c = (unsigned char)*s;

        if (c == '"' || c == '\\')      { fputc('\\', f); fputc((int)c, f); }
        else if (c < 0x20u || c > 0x7Eu) fprintf(f, "\\u%04x", (unsigned)c);
        else                             fputc((int)c, f);
    }
    fputc('"', f);
}

static void json_evidence(FILE *f, uint32_t ev)
{
    static const gsk_evidence all[] = {
        GSK_EV_LUHN, GSK_EV_BIN, GSK_EV_BIN_BADLEN, GSK_EV_PUBLISHED,
        GSK_EV_LEN_COMMON, GSK_EV_GROUPED, GSK_EV_BCD_PAD,
        GSK_EV_FEW_DIGITS, GSK_EV_TLV
    };
    size_t i;
    int    first = 1;

    fputc('[', f);
    for (i = 0; i < sizeof all / sizeof all[0]; i++) {
        if ((ev & (uint32_t)all[i]) == 0) continue;
        if (!first) fputc(',', f);
        json_str(f, gsk_evidence_name(all[i]));
        first = 0;
    }
    fputc(']', f);
}

gsk_status gsk_ndjson_finding(void *fp, const gsk_finding *fi)
{
    FILE *f = (FILE *)fp;

    if (f == NULL || fi == NULL) return GSK_E_INVALID_ARG;

    fputs("{\"type\":\"finding\"", f);

    /*  Hex, because a locator is looked up in a debugger or a hex
     *  editor and both speak hex. A string rather than a number so
     *  a 64-bit address survives a JSON parser that keeps numbers
     *  as doubles.                                                */
    fprintf(f, ",\"offset\":\"0x%016llx\"",
            (unsigned long long)fi->offset);
    fprintf(f, ",\"span\":%lu", (unsigned long)fi->span);

    fputs(",\"encoding\":", f);
    json_str(f, gsk_encoding_name(fi->enc));

    if (fi->tag != 0) {
        const char *tn = gsk_tlv_tag_name(fi->tag);
        fprintf(f, ",\"tlv_tag\":\"%04x\"", (unsigned)fi->tag);
        fputs(",\"tlv_name\":", f);
        json_str(f, tn ? tn : "unknown");
    }

    if (fi->region != (uint8_t)GSK_REGION_UNKNOWN) {
        fputs(",\"region\":", f);
        json_str(f, gsk_region_name(fi->region));
        fprintf(f, ",\"writable\":%s", fi->writable ? "true" : "false");
    }

    fprintf(f, ",\"length\":%u", (unsigned)fi->n);

    fputs(",\"brand\":", f);
    json_str(f, gsk_brand_name(fi->brand));
    fprintf(f, ",\"brand_verified\":%s",
            fi->brand_verified ? "true" : "false");

    if (fi->first6[0] != '\0') {
        fputs(",\"first6\":", f);
        json_str(f, fi->first6);
    }
    fputs(",\"last4\":", f);
    json_str(f, fi->last4);

    fputs(",\"digest\":", f);
    json_str(f, fi->digest);

    fprintf(f, ",\"score\":%d", (int)fi->score);
    fputs(",\"evidence\":", f);
    json_evidence(f, fi->evidence);

    fputs("}\n", f);
    return GSK_OK;
}

gsk_status gsk_ndjson_coverage(void *fp, uint32_t pid,
                               const gsk_coverage *c)
{
    FILE *f = (FILE *)fp;

    if (f == NULL || c == NULL) return GSK_E_INVALID_ARG;

    fputs("{\"type\":\"coverage\"", f);
    fprintf(f, ",\"pid\":%lu", (unsigned long)pid);
    fprintf(f, ",\"process_opened\":%s",
            c->process_opened ? "true" : "false");
    fprintf(f, ",\"debug_privilege\":%s",
            c->debug_privilege ? "true" : "false");
    fprintf(f, ",\"bytes_scanned\":%llu",
            (unsigned long long)c->bytes_scanned);
    fprintf(f, ",\"regions_scanned\":%lu",
            (unsigned long)c->regions_scanned);
    fprintf(f, ",\"skipped_image\":%llu",
            (unsigned long long)c->bytes_skipped_image);
    fprintf(f, ",\"skipped_mapped\":%llu",
            (unsigned long long)c->bytes_skipped_mapped);
    fprintf(f, ",\"skipped_guarded\":%llu",
            (unsigned long long)c->bytes_skipped_guarded);
    fprintf(f, ",\"failed_read\":%llu",
            (unsigned long long)c->bytes_failed_read);
    fprintf(f, ",\"regions_failed\":%lu",
            (unsigned long)c->regions_failed);

    /*  Stated in the record rather than left to be inferred. A
     *  consumer deciding whether a negative result means anything
     *  should not have to reconstruct the arithmetic.            */
    fprintf(f, ",\"complete\":%s",
            (c->bytes_failed_read == 0 && c->debug_privilege &&
             c->process_opened) ? "true" : "false");

    fputs("}\n", f);
    return GSK_OK;
}

gsk_status gsk_ndjson_summary(void *fp, const char *source,
                              uint64_t hits, uint64_t reported)
{
    FILE *f = (FILE *)fp;

    if (f == NULL) return GSK_E_INVALID_ARG;

    fputs("{\"type\":\"summary\"", f);
    fputs(",\"source\":", f);
    json_str(f, source ? source : "");
    fprintf(f, ",\"hits\":%llu", (unsigned long long)hits);
    fprintf(f, ",\"reported\":%llu", (unsigned long long)reported);
    fputs(",\"tool\":", f);
    json_str(f, "goshawk " GSK_VERSION_STR);
    fputs("}\n", f);

    /*  Flushed here and nowhere else: the summary is what tells a
     *  consumer the stream is whole, so it must not be the record
     *  sitting in a buffer when the process dies.                */
    fflush(f);
    return GSK_OK;
}
