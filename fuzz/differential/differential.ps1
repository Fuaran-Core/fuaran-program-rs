#Requires -Version 7.0
# The differential leg: this crate and the .NET reference judge the same inputs, and must agree on
# accept or reject for every one of them, under every claim (none, canonical-bytes, integer-only,
# both).
#
# The inputs are the toy subject's corpus (every vector and profile vector of the run) and
# -Count mutations of it, drawn deterministically from -Seed by the harness, so a recorded run
# replays exactly. Each half writes one verdict line per input; this script compares them line by
# line and exits 1 on any accept/reject disagreement. A disagreement in the refusal CLASS, or in the
# bytes an accepted document re-encodes to, is reported beside it and does not fail the leg.
#
#   pwsh fuzz/differential/differential.ps1 -ReferenceBin <dir> -Out <dir> [-Seed n] [-Count n]
#
# -ReferenceBin is the reference's test-project build output (its toy witness lives there):
# fuaran-program-dotnet's tests/Fuaran.Program.Tests/bin/<config>/net10.0. Nothing is built or
# written there. -Out receives the inputs, both verdict files and the report.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ReferenceBin,
    [Parameter(Mandatory)][string]$Out,
    [long]$Seed = 2269,
    [int]$Count = 20000,
    [string]$Fixtures = (Join-Path $PSScriptRoot "../../../fuaran-program-spec/wire-fixtures"),
    [int]$Show = 20
)

$ErrorActionPreference = "Stop"
$fuzz = Split-Path -Parent $PSScriptRoot
$ReferenceBin = (Resolve-Path $ReferenceBin).Path -replace '\\', '/'
$Fixtures = (Resolve-Path $Fixtures).Path
New-Item -ItemType Directory -Force $Out | Out-Null
$Out = (Resolve-Path $Out).Path
if (-not (Test-Path (Join-Path $ReferenceBin "Fuaran.Program.Tests.dll"))) {
    Write-Host "FAILED: $ReferenceBin holds no Fuaran.Program.Tests.dll (build the reference's tests first)"
    exit 1
}

function Invoke-Native([string]$What, [scriptblock]$Body) {
    $global:LASTEXITCODE = 0
    & $Body
    if ($LASTEXITCODE -ne 0) { Write-Host "FAILED: $What (exit $LASTEXITCODE)"; exit 1 }
}

$inputs = Join-Path $Out "inputs.txt"
$rust = Join-Path $Out "verdicts-rust.txt"
$dotnet = Join-Path $Out "verdicts-dotnet.txt"
Push-Location $fuzz
try {
    Invoke-Native "the harness build" { cargo build --release -p fuaran-program-fuzz-harness --bin differential }
}
finally { Pop-Location }
$exe = Join-Path $fuzz "target/release/differential$(if ($IsWindows) { '.exe' } else { '' })"
Invoke-Native "generate" { & $exe generate $Fixtures $Seed $Count $inputs }
Invoke-Native "the Rust verdicts" { & $exe verdicts $inputs $rust }

$script = Join-Path $Out "reference.fsx"
(Get-Content (Join-Path $PSScriptRoot "reference.fsx") -Raw).Replace("__REFERENCE_BIN__", $ReferenceBin) |
    Set-Content -NoNewline $script
Invoke-Native "the reference verdicts" { dotnet fsi $script $inputs $dotnet }

$a = [System.IO.File]::ReadAllLines($rust)
$b = [System.IO.File]::ReadAllLines($dotnet)
if ($a.Count -ne $b.Count -or $a.Count -eq 0) {
    Write-Host "FAILED: $($a.Count) Rust verdict lines and $($b.Count) reference ones"
    exit 1
}
$claims = @("none", "canonical-bytes", "integer-only", "both")
$accept = [System.Collections.Generic.List[string]]::new()
$class = 0; $bytes = 0; $accepted = 0
for ($i = 0; $i -lt $a.Count; $i++) {
    $x = $a[$i].Split("`t"); $y = $b[$i].Split("`t")
    if ($x[0] -ne $y[0] -or $x[1] -ne $y[1]) { Write-Host "FAILED: line $($i + 1) is not the same input"; exit 1 }
    for ($c = 0; $c -lt 4; $c++) {
        $vx = $x[2 + $c]; $vy = $y[2 + $c]
        if ($vx.StartsWith("ok:")) { $accepted++ }
        if ($vx.Split(":")[0] -ne $vy.Split(":")[0]) {
            $text = [System.Text.Encoding]::UTF8.GetString([Convert]::FromHexString($x[1]))
            $accept.Add("$($x[0]) under $($claims[$c]): rust $vx, reference $vy`n    $text")
        }
        elseif ($vx -ne $vy) { if ($vx.StartsWith("ok:")) { $bytes++ } else { $class++ } }
    }
}
$report = @(
    "differential leg: seed $Seed, $($a.Count) inputs ($Count mutations of the corpus), $(4 * $a.Count) verdicts",
    "reference: $ReferenceBin",
    "accepted by this crate: $accepted of $(4 * $a.Count) verdicts",
    "accept/reject disagreements: $($accept.Count)",
    "refusal-class disagreements (not a failure): $class",
    "re-encoding disagreements (not a failure): $bytes"
)
($report + $accept) | Set-Content (Join-Path $Out "report.txt")
($report + ($accept | Select-Object -First $Show)) | ForEach-Object { Write-Host $_ }
if ($accept.Count -gt 0) { exit 1 }
exit 0
