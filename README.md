# Goshawk

Cardholder data discovery for Windows hosts, written in C with no
dependencies beyond the Windows SDK.

**Status: early development.** The detection pipeline works end to
end on files. Live process memory, the pagefile and shadow copies are
not implemented yet.

---

## The problem

PCI DSS requirement 3 protects stored cardholder data. Requirement
12.5.2 asks an organisation to confirm, annually, where that data
actually lives.

Answering the second question is what makes the first one meaningful,
and it is the harder one. You can only protect what you know exists.
Discovery tooling is overwhelmingly file-oriented: it walks
directories, opens documents, and matches regular expressions. That
leaves whole classes of storage unexamined -- the memory of a running
process, the pagefile, hibernation and crash dumps, resident MFT
records, alternate data streams, shadow copies.

A PAN in the heap of a web worker is as much in scope as a PAN in a
spreadsheet. It just does not have a filename.

## The approach

Two ideas separate this from a regular expression over a byte stream.

**Format-aware decoding rather than pattern matching.** A card number
does not always look like sixteen ASCII digits. It can be UTF-16 in a
.NET heap, packed BCD in an EMV field, EBCDIC from a mainframe feed,
or grouped with spaces in a document. Each of those is decoded by a
routine that knows the encoding, and each records how the digits map
back onto bytes.

**A ladder of evidence, not a yes or no.** Luhn lets through one
random number in ten -- measured at 9.79% over a real corpus, against
a theoretical 10%. Issuer prefix and length narrow that further, by an
amount that differs sharply per range: a Visa prefix is one digit, an
Uzcard prefix is four with a fixed length. Formatting, digit variety
and structural markers adjust the rest. Every point in the resulting
score names the evidence that produced it.

**The tool never prints a full PAN.** Output is masked to first six
and last four, the maximum PCI DSS 3.4.1 permits for display. There is
a flag to lift that, named `--unsafe-show`, which warns when used.

## What exists today

| Module | Does |
| --- | --- |
| `luhn.c` | ISO/IEC 7812-1 check digit, branch-free |
| `decode.c` | Bytes to digits with provenance, six encodings |
| `scan_naive.c` | Reference scanner: every offset, every window |
| `bin.c` | Issuer prefix and length rules, with range strength |
| `score.c` | Named evidence weighting |
| `corpus.c` | Regression harness over synthetic corpora |

The scanner is deliberately exhaustive and deliberately slow. It
applies no selection policy at all, because a reference that has
already discarded candidates cannot be used to measure what a faster
filter loses.

## Building

Requires Visual Studio with the x64 toolchain. Run from an
**x64 Native Tools Command Prompt**:

    build.bat            release build and self-test
    build.bat asan       AddressSanitizer
    build.bat analyze    MSVC static analysis
    build.bat clang      clang-cl with ASan and UBSan
    build.bat corpus     build, then run every recipe in test\
    build.bat all        all of the above

The project builds with GCC and Clang too, under
`-Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror`.

## Using it

    goshawk --self-test all
    goshawk --scan-file dump.bin --enc ascii --best --min-score 30
    goshawk --decode-file dump.bin --offset 0x2a40 --span 64
    goshawk --luhn 4012888888881881

`--scan-*` searches a whole buffer. `--decode-*` answers what lies at
one specific offset, which is the tool for understanding a hit rather
than finding one. `--best` keeps the highest-scoring window where
several overlap; `--bin-only` and `--min-score` filter output.

A line of scanner output reads:

    0x000062d0  bcd  n=16 span=8  uzcard ?  s=59  860012......9012  bin,len16

Offset, encoding, digit count, bytes covered, brand, score, masked
digits, and the evidence behind the score. The `?` marks a range
documented publicly rather than published by the scheme itself.

## Testing

Tests live inside the binary. The project has no dependencies and that
holds for its tests: `--self-test all` runs 164 checks.

Corpora are stored as **recipes**, never as bytes. A recipe names a
seeded filler and the test numbers to plant in it, and the buffer is
assembled in memory at check time:

    name    bcd pan followed by non-bcd
    filler  bytes 8192 20260414
    insert  0x0800 bcd 4012888888881881
    expect  0x0800 bcd 16 visa 20

Two reasons. A file containing a real PAN cannot be committed -- once
in git history it cannot be taken back out, and the repository itself
becomes cardholder data. And a seeded generator gives every machine
byte-identical input without shipping sample data.

Every number in this repository comes from a range the card schemes
publish for testing, or is constructed with a computed check digit.
None was ever issued to anyone.

`maxhits` in a recipe caps total hits for an encoding. Without it,
proving recall proves nothing: a change that finds everything by
finding everything would pass every presence check.

## Known limits

These are stated because a tool that hides them cannot be trusted with
the negative assertion an assessor actually needs.

**BCD cannot be swept blindly.** Almost any bytes are valid packed
BCD -- lowercase ASCII letters are nibble pairs in 0..9, so English
prose decodes into digit runs. Measured on a 112 KB DLL: 30,000 hits.
The fix is anchoring to a TLV tag, where a length field bounds the
field. Not implemented yet.

**Overlapping windows at different offsets are not arbitrated.** Only
windows sharing an offset and encoding are resolved against each
other. Interval reasoning is a separate problem.

**Range strength is approximated.** The `spec` column assumes all
window lengths equally likely, which they are not. It ranks correctly
but compresses the spread at the strong end; the measured ordering is
recorded in `bin.c` next to the values.

**Regional ranges are not vendor-published.** Uzcard and Humo prefixes
come from public documentation, and are reported as unverified.

## Not implemented

Process memory, pagefile and hibernation files, crash dumps and WER,
resident MFT records, alternate data streams, shadow copies. TLV
anchoring for BCD. Track 1 and Track 2 structure. Redaction and
keyed digests for cross-source correlation. A prefilter -- there is
nothing to justify one until the reference scanner has been measured
against real acquisition.

## License

MIT.
