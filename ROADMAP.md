# Roadmap

## Where this is

The detection pipeline works end to end and is measured rather than
asserted. Each module was added only after the previous one could be
tested, and several were changed because a real file proved them
wrong.

| Module | Does | Measured |
| --- | --- | --- |
| `luhn.c` | ISO/IEC 7812-1 check digit | passes 9.79% of random windows against a theoretical 10% |
| `decode.c` | bytes to digits with provenance, six encodings | -- |
| `scan_naive.c` | reference scanner, every offset and window | 84 hits on a 94 KB text file holding one card |
| `bin.c` | issuer prefix and length, with range strength | removes 85% of what Luhn passes |
| `score.c` | named evidence weighting | -- |
| `tlv.c` | anchored search inside BER-TLV frames | 30,000 blind BCD hits on a 112 KB binary become an expected count below 1e-6 |
| `mem.c` | process memory, region classification, coverage | -- |
| `corpus.c` | regression harness over synthetic corpora | 7 recipes |

Measured on a live target process: 188 KB read across 15 regions,
against 10.6 MB of mapped image and 1.6 MB of file mappings skipped.
Classifying the region removed 98% of the bytes before a single
decode ran.

226 built-in checks, 7 corpus recipes, six build modes, CI on every
push.

## Next

**Process enumeration.** `--scan-pid` takes one pid typed by hand.
Walking every process, filtering by name, and ranking by signals that
suggest exposure -- listening on 443, .NET loaded, a payment library
mapped -- is the difference between a demonstration and a tool.

**Tell a heap from a thread stack.** The output now carries the
region type and whether the page was writable, which is everything
`VirtualQueryEx` reports. It does not say heap or stack, because
that call does not know: separating the two needs each thread's TEB,
reached through `NtQueryInformationThread` and read back with
`ReadProcessMemory`.

Worth doing -- data on a stack lives for the length of a call, data
in a heap until the process restarts, and an exposure assessment
turns on that difference. Not worth guessing: the adjacent-guard-page
heuristic is usually right, and a forensic report that labels a guess
as a fact is worth less than one that says less.

(This entry originally claimed the tag was three lines of work
because the information was already in hand. It was not. The type is;
the heap-versus-stack distinction is a separate piece of work, and
the correction is left here rather than quietly edited out.)

**Track 1 and Track 2 structure.** `tlv.c` reaches the PAN inside tag
57 and stops at the `0xD` separator. The expiry, service code and
discretionary data after it are cardholder data too, and the service
code in particular says whether the card is chip-capable. Tag 56 is
ASCII with `%B` and `^` framing and needs its own module.

**Redaction and keyed digests.** Hits currently carry cleartext
digits inside the process. Nothing leaves it yet because nothing
serialises output. Before anything does, `redact.c` must reduce a hit
to first six, last four, length, class and an ephemeral HMAC -- so a
finding can be correlated across sources without the finding itself
being cardholder data.

**Age of data.** A PAN in a shadow copy or a crash dump proves a past
state. Requirement 3.2.1 forbids storage *after authorisation*, so
the violation is a duration, and MFT timestamps and snapshot dates
already carry it. Cheap once acquisition exists.

**Prefilter.** Deliberately last. There is nothing to justify one
until the reference scanner has been measured against real
acquisition, and a prefilter that cannot be shown to lose nothing the
reference finds is worse than none.

**Done since this file was written:** a MinGW cross-compile job. It
catches a W-suffixed call against a narrow string macro and an
MSVC-only pragma; it does not catch a missing import library,
because MinGW links advapi32 by default. Two of the three platform
mistakes that prompted it.

## Guards against silent drift

This section exists because of a pattern that showed up four times in
a single working session: **a check that passes for the wrong
reason**. Each was caught by accident. None would have been caught by
the check itself.

- A corpus ceiling set to 900 where the arithmetic gives 2800. It
  failed loudly, which was luck; set to 5000 it would have passed
  forever while measuring nothing.
- A `:corpus` label that never made it into `build.bat`, because a
  text replacement matched on `\n` against a CRLF file and silently
  replaced nothing. The verification afterwards grepped for the word
  "corpus", which appeared in three unrelated lines.
- An ASCII-only CI check whose `grep` returned 2 for a missing
  directory, swallowed by `|| true`, reported as clean.
- A number-audit pass that used `strtonum`, a gawk extension absent
  from the mawk that Ubuntu ships. The awk failed, stderr was
  redirected, the result was empty, the output said "all clean".
- The same audit, later: `printf '%s\n' "$allowed" | grep -qx "$n"`.
  `grep -q` exits on its first match, `printf` takes SIGPIPE for the
  remainder, and `set -o pipefail` reports the pipeline as failed --
  so the check called a permitted number unlisted, a different one
  each run, and passed ten times in a row in between. A race in the
  guard against races.

And the one that mattered most: three live card numbers reached a
public repository through test functions, in two forms -- as digits
and as a hex byte array that no search for digits would ever find.
The rule against it had been written as a comment months earlier.

### Mechanised so far

- `test/check-numbers.sh` and `.ps1` -- every 13..19 digit run in
  every tracked file, plus hex byte arrays decoded as BCD, checked
  against an explicit allowlist. Run in CI and by `gpush.bat` before
  a commit is made.
- `.gitignore` plus a filename guard in `gpush.bat` for local corpora.
- An ASCII-only job, so the encoding property the batch files depend
  on cannot be lost by accident.

### Still to mechanise

**Assumption drift behind a suppression macro.** `_CRT_SECURE_NO_WARNINGS`
is defined in `main.c`, `corpus.c` and `test/target.c`. In each the
justification is specific -- literals of known length into buffers of
known size, or `fopen` on a path the tool itself constructed. The
macro does not know that. The day someone changes `target.c` to read
its number from a file, as was nearly done, the justification is gone
and nothing says so.

Wanted: a build that compiles every file *without* the macro and
compares the resulting C4996 list against a recorded baseline. A new
entry fails until it is either fixed or added to the baseline with a
line saying why. The macro then suppresses noise without also
suppressing news.

**More ways to write a number.** The audit covers decimal digits and
packed BCD in hex arrays. It does not cover a PAN written as UTF-16
byte literals, as separated digits inside a string, in base64, or
split across concatenated string literals. Each is a real way to put
one in a source file. The BCD pass was added only after that exact
form leaked; the others are known now and should not have to leak
first.

**Test numbers that are only probably synthetic.** Constructed values
such as `8600123456789012` have a valid check digit and a real issuer
prefix. Nothing guarantees such a number was never issued -- the
mitigation is that the body is obviously sequential, which is a
convention, not a check. Where a scheme publishes test ranges, use
them; where none exists, say so in `allowed-numbers.txt`. Worth
revisiting if a regional scheme ever publishes one.

**Negative tests for the guards themselves.** Every check above
should be exercised against a deliberately broken tree in CI, not
only by hand. A guard that has never been seen to fail is a guard
whose failure path is untested -- which is how three of the four
incidents above began.

## Known limits

Carried here as well as in the README, because a limit that is only
in the README stops being read.

- Blind BCD sweeping is unusable outside forensic work on
  unstructured images. Use `--tlv`.
- Overlapping windows at different offsets are not arbitrated; only
  windows sharing an offset and encoding are resolved.
- BIN range strength assumes all window lengths equally likely. It
  ranks correctly and compresses the spread at the strong end.
- Uzcard and Humo ranges come from public documentation, not from a
  scheme, and are reported as unverified.
- A hit whose byte span exceeds 256 bytes can be missed at a memory
  chunk boundary. Only pathological separator runs reach that.
