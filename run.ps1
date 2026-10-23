#Requires -Version 7.0
# fuaran-program-rs: the one-command entry point.
# cargo fmt --check -> cargo clippy -> cargo build -> cargo test.
#
# `cargo test` includes the conformance legs (tests/driver_semantics_toy.rs, tests/toy_codec.rs),
# which read the program wire specification's corpus from FUARAN_PROGRAM_SPEC, or from a
# `fuaran-program-spec/` checkout beside this repository. They FAIL when the corpus is not found
# rather than skip, because a skipped leg certifies nothing.
#
# -Embedded adds the no_std build for thumbv7em-none-eabihf (Cortex-M4F), and fails when that
# target is not installed; CI passes it. Without it the leg is not run, and says so.
# Switches: -SkipFormat / -SkipBuild / -SkipTests for fast iteration.
[CmdletBinding()]
param(
    [switch]$SkipFormat,
    [switch]$SkipBuild,
    [switch]$SkipTests,
    [switch]$Embedded
)

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

function Resolve-Tool {
    param([string]$Name)
    $cmd = Get-Command $Name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $cmd) {
        $home_ = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $HOME ".cargo" }
        $candidate = Join-Path (Join-Path $home_ "bin") ($Name + $(if ($IsWindows) { ".exe" } else { "" }))
        if (Test-Path $candidate) { return $candidate }
        throw "The Rust toolchain is required but '$Name' was not found on PATH or in the cargo home."
    }
    return $cmd.Source
}

# Each stage seeds the exit code first and reads only its own: a stage that runs no native command
# must not inherit another stage's verdict.
function Invoke-Stage {
    param([string]$Name, [scriptblock]$Body)
    Write-Host "==> $Name"
    $global:LASTEXITCODE = 0
    & $Body
    if ($LASTEXITCODE -ne 0) {
        Write-Host "FAILED: $Name (exit $LASTEXITCODE)"
        exit $LASTEXITCODE
    }
}

$cargo = Resolve-Tool "cargo"

if (-not $SkipFormat) { Invoke-Stage "cargo fmt --check" { & $cargo fmt --all -- --check } }
if (-not $SkipBuild) {
    Invoke-Stage "cargo clippy" { & $cargo clippy --all-features --all-targets -- -D warnings }
    Invoke-Stage "cargo build" { & $cargo build --all-features }
}
if (-not $SkipTests) { Invoke-Stage "cargo test" { & $cargo test --all-features } }

$target = "thumbv7em-none-eabihf"
if ($Embedded) {
    $rustup = $null
    try { $rustup = Resolve-Tool "rustup" } catch { }
    $installed = if ($rustup) { & $rustup target list --installed } else { @() }
    if ($installed -contains $target) {
        Invoke-Stage "cargo build --no-default-features --target $target" { & $cargo build --no-default-features --target $target }
    }
    else {
        Write-Host "FAILED: the no_std build needs the $target target (rustup target add $target)"
        exit 1
    }
}
else {
    Write-Host "==> the no_std build for $target was NOT RUN (pass -Embedded)"
}
exit 0
