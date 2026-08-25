/*  code/mem.c -- read another process and scan what comes back.
 *
 *  This is where the tool earns its premise. Cardholder data is not
 *  mostly in files: it arrives over a socket, is parsed into a
 *  string, copied a few times, and left in a heap that nobody zeroes.
 *  A discovery tool that only walks directories misses the place the
 *  data actually is.
 *
 *  Three decisions dominate the module, and none of them is about
 *  which API to call.
 *
 *  WHICH REGIONS. MEM_IMAGE is skipped by default. It holds code,
 *  constants and resource strings -- and it is exactly where blind
 *  BCD sweeping produced 30,000 false hits on a 112 KB binary. That
 *  measurement is the argument: classifying the region removes more
 *  noise than any weight in score.c can, because it filters on where
 *  the bytes came from rather than what they look like.
 *
 *  WHAT TO DO ABOUT REFUSALS. A region that cannot be read is
 *  recorded, never passed over in silence. Skipping quietly turns
 *  "nothing found" into a claim the tool has not earned, and it fails
 *  in the worst direction: the region nobody could read is the one
 *  worth reading.
 *
 *  NOT BECOMING PART OF THE PROBLEM. Every byte examined here passes
 *  through this process's own address space. The read buffer is
 *  locked out of the pagefile where possible and wiped after use, so
 *  a tool that checks for stored cardholder data does not itself
 *  become a place cardholder data was stored.
 */

#include "../include/gsk.h"

#include <string.h>

/*  Regions run to hundreds of megabytes, so they are read in chunks.
 *  Chunks overlap because a number lying across a boundary would
 *  otherwise be seen by neither: the tail of one chunk holds its
 *  first half, the head of the next holds the rest, and no single
 *  decode ever sees all of it.
 *
 *  The overlap must exceed the longest byte span a hit can occupy.
 *  Nineteen digits take 38 bytes in UTF-16 and 37 with a separator
 *  between every pair, so 256 is generous. A hit spanning more than
 *  that -- pathological separator runs -- can still be lost at a
 *  boundary, which is stated here rather than left to be found.  */
#define GSK_MEM_CHUNK    (1u << 20)   /* 1 MiB */
#define GSK_MEM_OVERLAP  256u

/* ------------------------------------------------------------------ */
/*  chunk seam handling -- portable, so it can be tested             */
/* ------------------------------------------------------------------ */

/*  Rebases a hit onto the target's address space and drops the
 *  duplicates the overlap creates.
 *
 *  A hit found in the overlap zone was already reported by the
 *  previous chunk if and only if it ended before that chunk did.
 *  Anything extending past the old boundary is new, and is exactly
 *  what the overlap exists to catch. Testing "did it fit in the
 *  previous chunk" is precise; dropping the whole overlap zone would
 *  discard the very hits the overlap was added for.               */
void gsk_mem_emit_hit(const gsk_hit *hit, void *ctx)
{
    gsk_mem_emit *e = (gsk_mem_emit *)ctx;
    gsk_hit       out;
    uint64_t      va;

    if (e == NULL || hit == NULL) return;

    va = e->base_va + hit->offset;

    if (e->prev_end != 0 && va + (uint64_t)hit->span <= e->prev_end)
        return;                       /* the previous chunk saw all of it */

    out          = *hit;
    out.offset   = va;

    /*  The scanner filled a buffer and could not know its origin.
     *  This wrapper does know, because it is the only place holding
     *  both the bytes and the region they came out of.         */
    out.region   = e->region;
    out.writable = e->writable;

    e->emitted++;
    if (e->cb != NULL) e->cb(&out, e->ctx);
}

/* ------------------------------------------------------------------ */

#if defined(_WIN32)

#include <windows.h>

/*  OpenProcessToken, LookupPrivilegeValue and AdjustTokenPrivileges
 *  live in advapi32, not in the kernel32 the linker takes for
 *  granted. A pragma rather than a change to the build script: the
 *  dependency belongs to this file, and a file that carries its own
 *  link requirements can be dropped into a project without anyone
 *  having to know about them.
 *
 *  MSVC only. It is a Microsoft extension, and MinGW rejects it
 *  under -Werror rather than ignoring it quietly -- which is how
 *  this guard came to be written. A MinGW build passes the library
 *  on the link line instead.                                    */
#if defined(_MSC_VER)
#  pragma comment(lib, "advapi32.lib")
#endif

/*  Without SeDebugPrivilege a process running as another user cannot
 *  be opened at all, and that is most of what matters -- a service
 *  account running the payment application. Failure to obtain it is
 *  not fatal; it is recorded, so a report can say the scan ran with
 *  reduced reach rather than implying it saw everything.        */
static int enable_debug_privilege(void)
{
    HANDLE           tok = NULL;
    TOKEN_PRIVILEGES tp;
    LUID             luid;
    int              ok = 0;

    if (!OpenProcessToken(GetCurrentProcess(),
                          TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok))
        return 0;

    /*  The unsuffixed macro, not LookupPrivilegeValueW. Both the
     *  function name and SE_DEBUG_NAME expand according to UNICODE,
     *  so they always agree; pinning one to a suffix means keeping
     *  the literal's width in mind by hand, and getting it wrong
     *  costs a C4133 that /WX turns into a failed build.        */
    if (LookupPrivilegeValue(NULL, SE_DEBUG_NAME, &luid)) {
        tp.PrivilegeCount           = 1;
        tp.Privileges[0].Luid       = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

        if (AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL))
            ok = (GetLastError() == ERROR_SUCCESS);
    }
    CloseHandle(tok);
    return ok;
}

/*  A region is worth reading when it is committed, not guarded, and
 *  private. Everything else is classified and counted, never merely
 *  dropped.                                                       */
static uint8_t region_kind(const MEMORY_BASIC_INFORMATION *mbi)
{
    if (mbi->Type == MEM_IMAGE)  return (uint8_t)GSK_REGION_IMAGE;
    if (mbi->Type == MEM_MAPPED) return (uint8_t)GSK_REGION_MAPPED;
    return (uint8_t)GSK_REGION_PRIVATE;
}

/*  Writable at the moment of reading. A PAN in read-only memory came
 *  from a file or a binary; a PAN in writable memory is something
 *  the process is working with. Different exposure, same digits. */
static uint8_t region_writable(const MEMORY_BASIC_INFORMATION *mbi)
{
    DWORD p = mbi->Protect & 0xFFu;

    return (uint8_t)((p == PAGE_READWRITE || p == PAGE_WRITECOPY ||
                      p == PAGE_EXECUTE_READWRITE ||
                      p == PAGE_EXECUTE_WRITECOPY) ? 1 : 0);
}

static int region_wanted(const MEMORY_BASIC_INFORMATION *mbi, unsigned flags,
                         gsk_coverage *cov)
{
    DWORD prot;

    if (mbi->State != MEM_COMMIT) return 0;    /* reserved or free */

    prot = mbi->Protect & 0xFFu;

    if ((mbi->Protect & PAGE_GUARD) != 0 || prot == PAGE_NOACCESS) {
        cov->bytes_skipped_guarded += (uint64_t)mbi->RegionSize;
        cov->regions_skipped++;
        return 0;
    }

    if (mbi->Type == MEM_IMAGE && (flags & GSK_MEM_INCLUDE_IMAGE) == 0) {
        cov->bytes_skipped_image += (uint64_t)mbi->RegionSize;
        cov->regions_skipped++;
        return 0;
    }
    if (mbi->Type == MEM_MAPPED && (flags & GSK_MEM_INCLUDE_MAPPED) == 0) {
        cov->bytes_skipped_mapped += (uint64_t)mbi->RegionSize;
        cov->regions_skipped++;
        return 0;
    }
    return 1;
}

gsk_status gsk_mem_scan_pid(uint32_t pid, unsigned enc_mask, unsigned flags,
                            gsk_hit_fn cb, void *ctx, gsk_coverage *cov)
{
    HANDLE                    proc;
    MEMORY_BASIC_INFORMATION  mbi;
    uint8_t                  *buf;
    unsigned char            *addr = NULL;
    gsk_status                st   = GSK_OK;

    if (cb == NULL || cov == NULL) return GSK_E_INVALID_ARG;

    memset(cov, 0, sizeof *cov);

    if (enc_mask == 0) enc_mask = GSK_ENC_ALL & ~(unsigned)GSK_ENC_BCD;

    cov->debug_privilege = (uint8_t)(enable_debug_privilege() ? 1 : 0);

    proc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
                       FALSE, (DWORD)pid);
    if (proc == NULL)
        return GSK_E_ACCESS;

    cov->process_opened = 1;

    /*  One buffer for the whole scan. VirtualLock keeps it out of the
     *  pagefile, so cardholder data read from a target does not get
     *  written to disk by the act of looking for it. Best effort:
     *  the working-set limit may refuse, and that is not a reason to
     *  stop.                                                      */
    buf = (uint8_t *)VirtualAlloc(NULL, GSK_MEM_CHUNK,
                                  MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (buf == NULL) {
        CloseHandle(proc);
        return GSK_E_ACCESS;
    }
    (void)VirtualLock(buf, GSK_MEM_CHUNK);

    while (VirtualQueryEx(proc, addr, &mbi, sizeof mbi) == sizeof mbi) {
        unsigned char *base = (unsigned char *)mbi.BaseAddress;
        SIZE_T         size = mbi.RegionSize;
        SIZE_T         pos  = 0;
        uint64_t       prev_end = 0;

        if (size == 0) break;                  /* no forward progress */

        if (!region_wanted(&mbi, flags, cov)) {
            addr = base + size;
            continue;
        }

        cov->regions_scanned++;

        while (pos < size) {
            SIZE_T       want = size - pos;
            SIZE_T       got  = 0;
            gsk_mem_emit emit;

            if (want > GSK_MEM_CHUNK) want = GSK_MEM_CHUNK;

            if (!ReadProcessMemory(proc, base + pos, buf, want, &got) ||
                got == 0) {
                /*  Readable according to the page protection, refused
                 *  in fact. Counted, because the difference between
                 *  "read and found nothing" and "could not read" is
                 *  the whole value of the report.                 */
                cov->bytes_failed_read += (uint64_t)want;
                cov->regions_failed++;
                break;
            }

            emit.cb       = cb;
            emit.ctx      = ctx;
            emit.base_va  = (uint64_t)(uintptr_t)(base + pos);
            emit.prev_end = prev_end;
            emit.emitted  = 0;
            emit.region   = region_kind(&mbi);
            emit.writable = region_writable(&mbi);

            if (flags & GSK_MEM_ANCHORED)
                (void)gsk_tlv_scan(buf, got, gsk_mem_emit_hit, &emit);
            else
                (void)gsk_scan_naive(buf, got, enc_mask,
                                     gsk_mem_emit_hit, &emit);

            cov->bytes_scanned += (uint64_t)got;
            prev_end = (uint64_t)(uintptr_t)(base + pos) + (uint64_t)got;

            if (pos + got >= size) break;
            if (got <= GSK_MEM_OVERLAP) break;    /* cannot advance */
            pos += got - GSK_MEM_OVERLAP;
        }

        addr = base + size;
    }

    /*  Wipe before releasing. SecureZeroMemory is not optimised away,
     *  which an ordinary memset over a buffer about to be freed
     *  reliably is.                                               */
    SecureZeroMemory(buf, GSK_MEM_CHUNK);
    (void)VirtualUnlock(buf, GSK_MEM_CHUNK);
    VirtualFree(buf, 0, MEM_RELEASE);
    CloseHandle(proc);

    return st;
}

#else   /* not Windows */

gsk_status gsk_mem_scan_pid(uint32_t pid, unsigned enc_mask, unsigned flags,
                            gsk_hit_fn cb, void *ctx, gsk_coverage *cov)
{
    (void)pid; (void)enc_mask; (void)flags; (void)cb; (void)ctx;

    /*  Zeroed rather than left untouched: a caller that prints
     *  coverage after an unsupported call should print zeros, not
     *  whatever was on the stack.                                */
    if (cov != NULL) memset(cov, 0, sizeof *cov);
    return GSK_E_UNSUPPORTED;
}

#endif
