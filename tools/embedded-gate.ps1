#Requires -Version 7.0
# The embedded gate: the device image's size and worst-case stack, against stated budgets.
#
# It builds embedded/ (the static library a sketch links, and the probe image that links it the
# same way) for thumbv7em-none-eabihf, the UNO R4 WiFi's RA4M1 (Cortex-M4F, 256 KB flash, 32 KB
# SRAM), and fails unless:
#
#   1. flash  - the probe image's loadable bytes (vector table, code, read-only data, data image)
#               are within $FlashBudget;
#   2. RAM    - its static RAM (data and bss: the fixed arena is most of it) plus its worst-case
#               stack are within $RamBudget, the share of the 32 KB the recogniser may take;
#   3. stack  - its worst-case stack is within $StackBudget.
#
# The worst-case stack is computed from the image's own code, not estimated: the compiler emits the
# assembly of the link-time-optimised image beside it, and this script reads each function's frame
# (its pushes and its stack adjustment) and the calls it makes, builds the call graph from Reset,
# and takes the deepest path. A cycle in the graph is recursion; every recursion in the recogniser
# follows the document's nesting, so a cycle is charged once per level of the declared depth.
# Indirect calls (only core's formatting makes any) are charged as calls to every function whose
# address the image takes, and a call to a function the assembly does not define (the compiler's
# runtime: memcpy and the soft-float routines) is charged $ExternalFrame bytes. Any stack
# adjustment the script cannot read fails the gate rather than being guessed.
#
# The same static library for the board's ESP32-S3 (xtensa-esp32s3-none-elf) needs the Espressif
# toolchain, so CI builds it in a job of its own (.github/workflows/ci.yml, `xtensa`).
[CmdletBinding()]
param(
    [int]$FlashBudget = 64KB,
    [int]$RamBudget = 20KB,
    [int]$StackBudget = 8KB,
    [int]$ExternalFrame = 256
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$embedded = Join-Path $root "embedded"
$target = "thumbv7em-none-eabihf"

function Resolve-Tool {
    param([string]$Name)
    $cmd = Get-Command $Name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd) { return $cmd.Source }
    $home_ = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $HOME ".cargo" }
    $candidate = Join-Path (Join-Path $home_ "bin") ($Name + $(if ($IsWindows) { ".exe" } else { "" }))
    if (Test-Path $candidate) { return $candidate }
    throw "The Rust toolchain is required but '$Name' was not found on PATH or in the cargo home."
}

function Fail([string]$Why) {
    Write-Host "FAILED: $Why"
    exit 1
}

$cargo = Resolve-Tool "cargo"
$global:LASTEXITCODE = 0
$installed = & (Resolve-Tool "rustup") target list --installed
if ($installed -notcontains $target) { Fail "the $target target is not installed (rustup target add $target)" }

# The image and its assembly, from ONE compilation: the assembly is the code that was linked.
Write-Host "==> cargo rustc --release --target $target --bin probe -- --emit=asm,link"
Push-Location $embedded
try {
    $release = Join-Path $embedded "target/$target/release"
    # A fresh compilation every time, so the listing read below is the one this build emitted.
    $global:LASTEXITCODE = 0
    & $cargo clean --release --target $target -p fuaran-program-device
    if ($LASTEXITCODE -ne 0) { Fail "cargo clean failed (exit $LASTEXITCODE)" }
    $global:LASTEXITCODE = 0
    & $cargo rustc --release --target $target --bin probe -- --emit=asm,link
    if ($LASTEXITCODE -ne 0) { Fail "the probe image does not build (exit $LASTEXITCODE)" }
    $global:LASTEXITCODE = 0
    & $cargo build --release --target $target --lib
    if ($LASTEXITCODE -ne 0) { Fail "the static library does not build (exit $LASTEXITCODE)" }
}
finally { Pop-Location }

$elf = Join-Path $embedded "target/$target/release/probe"
# Where the listing lands is the toolchain's layout, not a contract: `deps/probe-<hash>.s` up to Rust 1.99,
# `build/<package>/<hash>/out/probe.s` from 1.100. Search the release directory and require exactly one.
$asm = @(Get-ChildItem $release -Recurse -File -Filter "probe*.s")
if ($asm.Count -ne 1) {
    Fail "expected one assembly listing of the probe under $release, found $($asm.Count) (a listing left by another toolchain's layout is removed with: cargo clean --release --target $target)"
}

# ---- 1-2. Size, from the ELF section headers ----------------------------------------------------
$bytes = [System.IO.File]::ReadAllBytes($elf)
if ($bytes[0] -ne 0x7f -or $bytes[4] -ne 1) { Fail "the probe is not a 32-bit ELF image" }
$shoff = [BitConverter]::ToUInt32($bytes, 0x20)
$shentsize = [BitConverter]::ToUInt16($bytes, 0x2E)
$shnum = [BitConverter]::ToUInt16($bytes, 0x30)
$flash = 0; $ram = 0
for ($i = 0; $i -lt $shnum; $i++) {
    $at = $shoff + $i * $shentsize
    $type = [BitConverter]::ToUInt32($bytes, $at + 4)
    $flags = [BitConverter]::ToUInt32($bytes, $at + 8)
    $addr = [BitConverter]::ToUInt32($bytes, $at + 12)
    $size = [BitConverter]::ToUInt32($bytes, $at + 20)
    if (($flags -band 2) -eq 0) { continue }                        # not SHF_ALLOC
    $inRam = $addr -ge 0x20000000 -and $addr -lt 0x20008000
    if ($inRam) { $ram += $size }
    if ($type -ne 8) { $flash += $size }                            # not NOBITS: it is in the image
}

# ---- 3. Worst-case stack, from the assembly -----------------------------------------------------
$frames = @{}; $calls = @{}; $unread = [System.Collections.Generic.List[string]]::new()
$addressTaken = [System.Collections.Generic.HashSet[string]]::new()
$functions = [System.Collections.Generic.HashSet[string]]::new()
$indirect = [System.Collections.Generic.HashSet[string]]::new()
$current = $null
foreach ($line in [System.IO.File]::ReadLines($asm[0].FullName)) {
    if ($line -match '^\t\.type\t([^,]+),%function') {
        $current = $Matches[1]; [void]$functions.Add($current)
        $frames[$current] = 0; $calls[$current] = [System.Collections.Generic.HashSet[string]]::new()
        continue
    }
    if ($line -match '^\t\.long\t([A-Za-z_$][\w$.]*)') { [void]$addressTaken.Add($Matches[1]); continue }
    if ($null -eq $current -or $line -notmatch '^\t([a-z][a-z0-9.]*)\t(.*)$') { continue }
    $op = $Matches[1]; $args_ = $Matches[2]
    switch -Regex ($op) {
        '^(push|push\.w|stmdb)$' {
            if ($args_ -match '\{([^}]*)\}') { $frames[$current] += 4 * ($Matches[1] -split ',').Count }
        }
        '^vpush$' {
            if ($args_ -match '\{([^}]*)\}') {
                foreach ($r in ($Matches[1] -split ',')) { $frames[$current] += $(if ($r.Trim() -like 'd*') { 8 } else { 4 }) }
            }
        }
        '^(sub|subw|sub\.w)$' {
            if ($args_ -match '^sp, (sp, )?#(\d+)$') { $frames[$current] += [int]$Matches[2] }
            # `sub sp, r7, #n` restores the stack from the frame pointer in an epilogue.
            elseif ($args_ -match '^sp,' -and $args_ -notmatch '^sp, r7, #\d+$') { $unread.Add("$current : $op $args_") }
        }
        '^(bl|blx|b|b\.w|b[a-z]{2}|b[a-z]{2}\.w)$' {
            if ($args_ -match '^r\d+$') { [void]$indirect.Add($current) }
            elseif ($args_ -match '^[A-Za-z_$][\w$.]*$' -and $args_ -notmatch '^\.L') { [void]$calls[$current].Add($args_) }
        }
        '^bx$' { if ($args_ -ne 'lr') { [void]$indirect.Add($current) } }
    }
    if ($args_ -match '\[sp, #-(\d+)\]!') { $frames[$current] += [int]$Matches[1] }
    if ($op -match '^(mov|add|ldr)' -and $args_ -match '^sp, ' -and $args_ -notmatch '^sp, r7') {
        if ($args_ -notmatch '^sp, (sp, )?#\d+$' -and $op -ne 'ldr') { $unread.Add("$current : $op $args_") }
    }
}
if ($unread.Count -gt 0) { Fail ("stack adjustments the gate cannot read:`n  " + ($unread -join "`n  ")) }

# Indirect calls reach any function whose address the image takes (its vtables), except the
# reset vector's own entry.
$targets = @($addressTaken | Where-Object { $functions.Contains($_) -and $_ -ne 'Reset' })
foreach ($f in $indirect) { foreach ($t in $targets) { [void]$calls[$f].Add($t) } }

# Strongly connected components (Tarjan, iterative), then the deepest path over the condensation.
$index = @{}; $low = @{}; $onStack = @{}; $stack = [System.Collections.Generic.Stack[string]]::new()
$component = @{}; $members = [System.Collections.Generic.List[object]]::new(); $next = 0
foreach ($start in $functions) {
    if ($index.ContainsKey($start)) { continue }
    $work = [System.Collections.Generic.Stack[object]]::new()
    $work.Push(@($start, @($calls[$start] | Where-Object { $functions.Contains($_) }), 0))
    $index[$start] = $next; $low[$start] = $next; $next++; $stack.Push($start); $onStack[$start] = $true
    while ($work.Count -gt 0) {
        $frame = $work.Peek(); $v = $frame[0]; $succ = $frame[1]
        if ($frame[2] -lt $succ.Count) {
            $w = $succ[$frame[2]]; $frame[2]++
            if (-not $index.ContainsKey($w)) {
                $index[$w] = $next; $low[$w] = $next; $next++; $stack.Push($w); $onStack[$w] = $true
                $work.Push(@($w, @($calls[$w] | Where-Object { $functions.Contains($_) }), 0))
            }
            elseif ($onStack[$w]) { $low[$v] = [Math]::Min($low[$v], $index[$w]) }
        }
        else {
            [void]$work.Pop()
            if ($work.Count -gt 0) { $p = $work.Peek()[0]; $low[$p] = [Math]::Min($low[$p], $low[$v]) }
            if ($low[$v] -eq $index[$v]) {
                $set = [System.Collections.Generic.List[string]]::new()
                do { $w = $stack.Pop(); $onStack[$w] = $false; $component[$w] = $members.Count; $set.Add($w) } while ($w -ne $v)
                $members.Add($set)
            }
        }
    }
}

# The depth every recursion is charged for: the declared depth, read from the crate itself.
$deviceRs = Get-Content (Join-Path $root "src/device.rs") -Raw
if ($deviceRs -notmatch 'pub const DEVICE_DEPTH: usize = (\d+);') { Fail "src/device.rs declares no DEVICE_DEPTH" }
$depth = [int]$Matches[1]

# Tarjan emits components callees-first, so one pass in emission order sees every callee first.
# A symbol's readable tail: the identifiers of a v0-mangled name are length-prefixed, and its last
# two are enough to say which function it is.
function Get-Readable([string]$Sym) {
    $names = [System.Collections.Generic.List[string]]::new(); $i = 0
    while ($i -lt $Sym.Length) {
        if ([char]::IsDigit($Sym[$i]) -and ($i -eq 0 -or -not [char]::IsDigit($Sym[$i - 1]))) {
            $j = $i; while ($j -lt $Sym.Length -and [char]::IsDigit($Sym[$j])) { $j++ }
            $n = [int]$Sym.Substring($i, $j - $i)
            if ($n -gt 0 -and $j + $n -le $Sym.Length) { $names.Add($Sym.Substring($j, $n)); $i = $j + $n; continue }
        }
        $i++
    }
    if ($names.Count -ge 2) { return ($names[-2] + '::' + $names[-1]) } else { return $Sym }
}
$cycles = [System.Collections.Generic.List[string]]::new()
$worst = @{}; $recursive = 0; $external = [System.Collections.Generic.HashSet[string]]::new()
for ($c = 0; $c -lt $members.Count; $c++) {
    $set = $members[$c]
    $own = ($set | ForEach-Object { $frames[$_] } | Measure-Object -Sum).Sum
    $cyclic = $set.Count -gt 1 -or $calls[$set[0]].Contains($set[0])
    if ($cyclic) {
        $recursive++
        $cycles.Add(("{0,5} bytes per level x {1}: {2}" -f $own, $depth, (($set | ForEach-Object { Get-Readable $_ }) -join ' <-> ')))
        $own *= $depth
    }
    $deepest = 0
    foreach ($f in $set) {
        foreach ($callee in $calls[$f]) {
            if ($functions.Contains($callee)) {
                if ($component[$callee] -ne $c) { $deepest = [Math]::Max($deepest, $worst[$component[$callee]]) }
            }
            else { [void]$external.Add($callee); $deepest = [Math]::Max($deepest, $ExternalFrame) }
        }
    }
    $worst[$c] = $own + $deepest
}
if (-not $functions.Contains('Reset')) { Fail "the probe image defines no Reset" }
$stackBound = $worst[$component['Reset']]

Write-Host ""
Write-Host "embedded gate - $target (RA4M1), declared depth $depth"
Write-Host ("  flash        {0,7} bytes   budget {1,7}" -f $flash, $FlashBudget)
Write-Host ("  static RAM   {0,7} bytes" -f $ram)
Write-Host ("  stack        {0,7} bytes   budget {1,7}   ({2} functions, {3} recursive components, {4} with indirect calls)" -f $stackBound, $StackBudget, $functions.Count, $recursive, $indirect.Count)
Write-Host ("  RAM + stack  {0,7} bytes   budget {1,7}   (of 32768)" -f ($ram + $stackBound), $RamBudget)
foreach ($c in $cycles) { Write-Host "  recursion    $c" }
Write-Host ("  external callees charged {0} bytes each: {1}" -f $ExternalFrame, (($external | Sort-Object) -join ', '))

$failed = $false
if ($flash -gt $FlashBudget) { Write-Host "FAILED: flash $flash > $FlashBudget"; $failed = $true }
if ($stackBound -gt $StackBudget) { Write-Host "FAILED: stack $stackBound > $StackBudget"; $failed = $true }
if ($ram + $stackBound -gt $RamBudget) { Write-Host "FAILED: RAM + stack $($ram + $stackBound) > $RamBudget"; $failed = $true }
if ($failed) { exit 1 }

Write-Host "embedded gate: green"
exit 0
