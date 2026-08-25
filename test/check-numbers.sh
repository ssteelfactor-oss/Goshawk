#!/usr/bin/env bash
#
# check-numbers.sh -- refuse to let an unlisted card number exist in
# this repository.
#
# Two passes, because a PAN can be written two ways in C:
#
#   1. as digits, anywhere in any tracked file
#   2. as a hex byte array, which is how packed BCD appears in a test
#      -- { 0x86,0x00,0x12,0x34, ... } is a sixteen-digit number that
#      no search for digits will ever find
#
# The second pass is here because the second form is exactly how a
# live card got into a public repository once already.
#
# Runs in CI and locally. On Windows use Git Bash, which ships with
# git for Windows:
#
#     bash test/check-numbers.sh

set -uo pipefail

ALLOW="test/allowed-numbers.txt"
status=0

if [ ! -f "$ALLOW" ]; then
    echo "missing $ALLOW"
    exit 1
fi

cd "$(git rev-parse --show-toplevel)" || exit 1

# Only the digits matter; the comments explaining each entry do not.
allowed=$(grep -oE '^[0-9]{13,19}' "$ALLOW" | sort -u)

# No pipeline, deliberately.
#
# The obvious form, `printf '%s\n' "$allowed" | grep -qx "$1"`, has a
# race: grep -q exits the moment it matches, printf takes SIGPIPE for
# the rest, and set -o pipefail then reports the pipeline as failed.
# The earlier a number appears in the list, the likelier it is
# wrongly called unlisted -- which made the check fail on a different
# permitted number each run and pass ten times in a row between.
#
# A check that fails for a reason unrelated to what it checks is the
# failure mode this whole file exists to prevent, so it does the
# matching in the shell itself.
is_allowed() {
    case "
$allowed
" in
        *"
$1
"*) return 0 ;;
    esac
    return 1
}

# ------------------------------------------------------------------
# Pass 1: digit runs
# ------------------------------------------------------------------

files=$(git ls-files | grep -v "^${ALLOW}$")

found=$(printf '%s\n' "$files" | xargs grep -ohE '[0-9]{13,19}' 2>/dev/null \
        | sort -u)

for n in $found; do
    if ! is_allowed "$n"; then
        echo "UNLISTED NUMBER: $n"
        printf '%s\n' "$files" | xargs grep -ln "$n" 2>/dev/null \
            | sed 's/^/    in /'
        status=1
    fi
done

# ------------------------------------------------------------------
# Pass 2: hex byte arrays decoded as packed BCD
#
# Byte tokens accumulate across lines because a C initialiser wraps.
# A ';' or '}' ends the array, and so does any nibble above 9 -- the
# same rule dec_bcd follows. Every 13..19 digit window that passes
# Luhn is then treated as a card number and must be listed.
# ------------------------------------------------------------------

bcd=$(git ls-files 'code/*.c' 'include/*.h' | xargs awk '
# strtonum is a gawk extension and the default awk on Ubuntu is
# mawk, which does not have it. A table lookup is portable.
function hexval(c) {
    return index("0123456789abcdef", tolower(c)) - 1
}
function flushrun(   i, j, w, n, s, d, dbl) {
    n = length(run)
    if (n < 13) { run = ""; return }
    for (w = 13; w <= 19; w++) {
        for (i = 1; i + w - 1 <= n; i++) {
            s = substr(run, i, w)
            # Luhn over s
            total = 0
            for (j = 0; j < w; j++) {
                d = substr(s, w - j, 1) + 0
                if (j % 2 == 1) { dbl = d * 2; if (dbl > 9) dbl -= 9; d = dbl }
                total += d
            }
            if (total % 10 == 0) print run "|" s
        }
    }
    run = ""
}
{
    line = $0
    while (match(line, /0[xX][0-9a-fA-F][0-9a-fA-F]/)) {
        tok = substr(line, RSTART + 2, 2)
        line = substr(line, RSTART + RLENGTH)
        hi = hexval(substr(tok, 1, 1))
        lo = hexval(substr(tok, 2, 1))
        if (hi > 9 || lo > 9) { flushrun() } else { run = run hi lo }
    }
    if (line ~ /[;}]/) flushrun()
}
END { flushrun() }
' 2>/dev/null | sort -u)

# The BCD pass decodes byte arrays without knowing where a field
# begins or ends, so one array yields many Luhn-passing windows: the
# number itself, its prefixes, and runs where a tag or a length byte
# has merged into the digits. Judging each window on its own would
# mean listing a dozen artifacts per fixture, and a list nobody can
# read is a list nobody maintains.
#
# So the unit judged is the byte run, not the window. A run that
# provably contains a listed number is a test fixture and its
# artifacts are not new numbers. A run containing something else has
# nothing to hide behind.
#
# The limit, stated rather than discovered: two different numbers in
# one byte array would mask each other. Keep one number per array.
run_is_known() {
    local r="$1" a
    for a in $allowed; do
        case "$r" in *"$a"*) return 0 ;; esac
    done
    return 1
}

for pair in $bcd; do
    run="${pair%%|*}"
    win="${pair#*|}"

    if run_is_known "$run"; then continue; fi
    if is_allowed "$win";  then continue; fi

    echo "UNLISTED NUMBER IN HEX BYTES: $win"
    echo "    from a byte run decoding to ${run:0:24}..."
    status=1
done

# ------------------------------------------------------------------

if [ "$status" -ne 0 ]; then
    echo
    echo "Numbers above are not in $ALLOW."
    echo
    echo "If a number is genuinely safe -- published by a card scheme"
    echo "for testing, or constructed with a computed check digit --"
    echo "add it to that file with a line saying which."
    echo
    echo "If it came off a real card, it must not be committed. Remove"
    echo "it, and if it has already been pushed treat the card as"
    echo "compromised: git rm does not remove an object from history."
    exit 1
fi

echo "all card-like numbers are listed in $ALLOW"
