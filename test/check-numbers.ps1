<#
    check-numbers.ps1 -- refuse to let an unlisted card number exist
    in this repository.

    A PowerShell twin of check-numbers.sh. The shell version runs in
    CI on Linux; this one runs on the machine where the mistake is
    actually made, which is the more useful of the two. A check that
    only fires after a push reports a leak already caused.

    Two passes, because a PAN can be written two ways in C:

      1. as digits, anywhere in any tracked file
      2. as a hex byte array, which is how packed BCD appears in a
         test -- { 0x86,0x00,0x12,0x34, ... } is a sixteen-digit
         number that no search for digits will ever find

    The second pass exists because the second form is exactly how a
    live card once reached a public repository.

    Usage, from anywhere inside the working tree:

        powershell -ExecutionPolicy Bypass -File test\check-numbers.ps1

    Exit code 0 when clean, 1 when something is unlisted.

    Written against Windows PowerShell 5.1 and PowerShell 7 both:
    no -Encoding Byte (removed in 7), no script blocks capturing
    loop variables, no operators newer than 5.1.
#>

$ErrorActionPreference = 'Stop'

$script:Allowed = New-Object 'System.Collections.Generic.HashSet[string]'
$script:Bcd     = New-Object 'System.Collections.Generic.HashSet[string]'

function Test-Luhn([string]$s)
{
    $total = 0
    for ($j = 0; $j -lt $s.Length; $j++) {
        $d = [int]$s[$s.Length - 1 - $j] - 48
        if ($j % 2 -eq 1) {
            $d = $d * 2
            if ($d -gt 9) { $d = $d - 9 }
        }
        $total = $total + $d
    }
    return (($total % 10) -eq 0)
}

# Every 13..19 digit window of a decoded byte run that passes Luhn is
# treated as a card number. A function rather than a script block:
# a block defined inside a loop captures the loop variable by
# reference, which is a class of bug worth not inviting.
function Add-BcdWindows([string]$r)
{
    if ($r.Length -lt 13) { return }
    for ($w = 13; $w -le 19; $w++) {
        for ($i = 0; $i + $w -le $r.Length; $i++) {
            $win = $r.Substring($i, $w)
            if (Test-Luhn $win) { [void]$script:Bcd.Add("$r|$win") }
        }
    }
}

#  The unit judged is the byte run, not the window.
#
#  The BCD pass decodes byte arrays without knowing where a field
#  begins or ends, so one array yields many Luhn-passing windows: the
#  number itself, its prefixes, and runs where a tag or a length byte
#  has merged into the digits. Judging each window on its own would
#  mean listing a dozen artifacts per fixture, and a list nobody can
#  read is a list nobody maintains.
#
#  A run that provably contains a listed number is a test fixture and
#  its artifacts are not new numbers. A run containing something else
#  has nothing to hide behind.
#
#  The limit, stated rather than discovered: two different numbers in
#  one byte array would mask each other. Keep one number per array.
function Test-RunKnown([string]$r)
{
    foreach ($a in $script:Allowed) {
        if ($r.Contains($a)) { return $true }
    }
    return $false
}

# ------------------------------------------------------------------
# Locate the repository and the allowlist
# ------------------------------------------------------------------

$root = & git rev-parse --show-toplevel 2>$null
if ($LASTEXITCODE -ne 0 -or -not $root) {
    Write-Host "not a git repository"
    exit 1
}
Set-Location $root

$allowFile = "test/allowed-numbers.txt"
if (-not (Test-Path $allowFile)) {
    Write-Host "missing $allowFile"
    exit 1
}

# Only the digits matter; the comments explaining each entry do not.
foreach ($line in (Get-Content $allowFile)) {
    $m = [regex]::Match($line, '^\d{13,19}')
    if ($m.Success) { [void]$script:Allowed.Add($m.Value) }
}

$status = 0

# ------------------------------------------------------------------
# Pass 1: digit runs in every tracked file
# ------------------------------------------------------------------

$files = @(& git ls-files) | Where-Object { $_ -ne $allowFile }

$hits = @{}
foreach ($f in $files) {
    if (-not (Test-Path -LiteralPath $f)) { continue }

    # Read as bytes and reinterpret as latin1: a stray byte in a
    # binary file must not abort the scan, and every byte maps to
    # exactly one character so digit offsets stay honest.
    $bytes = [System.IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $f))
    $s = [System.Text.Encoding]::GetEncoding(28591).GetString($bytes)

    foreach ($m in [regex]::Matches($s, '\d{13,19}')) {
        $v = $m.Value
        if (-not $hits.ContainsKey($v)) { $hits[$v] = New-Object System.Collections.ArrayList }
        if (-not $hits[$v].Contains($f)) { [void]$hits[$v].Add($f) }
    }
}

foreach ($n in ($hits.Keys | Sort-Object)) {
    if (-not $script:Allowed.Contains($n)) {
        Write-Host "UNLISTED NUMBER: $n"
        foreach ($f in $hits[$n]) { Write-Host "    in $f" }
        $status = 1
    }
}

# ------------------------------------------------------------------
# Pass 2: hex byte arrays decoded as packed BCD
#
# Byte tokens accumulate across lines because a C initialiser wraps.
# A ';' or '}' ends the array, and so does any nibble above 9 -- the
# same rule dec_bcd follows.
# ------------------------------------------------------------------

$sources = @(& git ls-files 'code/*.c' 'include/*.h')

foreach ($f in $sources) {
    if (-not (Test-Path -LiteralPath $f)) { continue }

    $run = New-Object System.Text.StringBuilder

    foreach ($line in (Get-Content -LiteralPath $f)) {
        $rest = $line
        while ($true) {
            $m = [regex]::Match($rest, '0[xX]([0-9a-fA-F]{2})')
            if (-not $m.Success) { break }

            $tok  = $m.Groups[1].Value
            $rest = $rest.Substring($m.Index + $m.Length)

            $hi = [Convert]::ToInt32($tok.Substring(0, 1), 16)
            $lo = [Convert]::ToInt32($tok.Substring(1, 1), 16)

            if ($hi -gt 9 -or $lo -gt 9) {
                Add-BcdWindows $run.ToString()
                [void]$run.Clear()
            } else {
                [void]$run.Append($hi)
                [void]$run.Append($lo)
            }
        }
        if ($rest -match '[;}]') {
            Add-BcdWindows $run.ToString()
            [void]$run.Clear()
        }
    }
    Add-BcdWindows $run.ToString()
    [void]$run.Clear()
}

foreach ($pair in ($script:Bcd | Sort-Object)) {
    $split = $pair.IndexOf('|')
    $run   = $pair.Substring(0, $split)
    $win   = $pair.Substring($split + 1)

    if (Test-RunKnown $run)            { continue }
    if ($script:Allowed.Contains($win)) { continue }

    $head = if ($run.Length -gt 24) { $run.Substring(0, 24) } else { $run }
    Write-Host "UNLISTED NUMBER IN HEX BYTES: $win"
    Write-Host "    from a byte run decoding to $head..."
    $status = 1
}

# ------------------------------------------------------------------

if ($status -ne 0) {
    Write-Host ""
    Write-Host "Numbers above are not in $allowFile."
    Write-Host ""
    Write-Host "If a number is genuinely safe -- published by a card scheme"
    Write-Host "for testing, or constructed with a computed check digit --"
    Write-Host "add it to that file with a line saying which."
    Write-Host ""
    Write-Host "If it came off a real card, it must not be committed. Remove"
    Write-Host "it, and if it has already been pushed treat the card as"
    Write-Host "compromised: git rm does not remove an object from history."
    exit 1
}

Write-Host "all card-like numbers are listed in $allowFile"
exit 0
