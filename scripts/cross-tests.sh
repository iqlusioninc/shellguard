#!/usr/bin/env bash
# Build every test with its binaries, for this host or another target.
# Collect them into a directory that runs without Cargo or a source checkout.
#   scripts/cross-tests.sh aarch64-apple-darwin OUT
#   scripts/cross-tests.sh x86_64-pc-windows-gnu OUT
set -euo pipefail
cd "$(dirname "$0")/.."
target=$1 out=$2
[[ ! -e $out ]] || { echo "$out already exists" >&2; exit 1; }
mkdir -p "$out"
export CARGO_PROFILE_DEV_DEBUG=0
build=(cargo zigbuild)
if [[ $(rustc -vV | sed -n 's/^host: //p') == "$target" ]]; then
    build=(cargo build)
fi
build+=(--locked --workspace --all-features --target "$target")
# On Windows, Cargo prints backslashes and jq ends lines with CRLF.
artifacts() {
    jq -r 'select(.reason == "compiler-artifact" and .executable != null)
        | (.manifest_path, .executable) |= gsub("\\\\"; "/")
        | '"$1" "$out/build.json" | tr -d '\r'
}
programs=(sg sgd) exe=
if [[ $target == *windows* ]]; then
    exe=.exe
fi
"${build[@]}" --bins
# The terminal emulator's tests replay recordings from the source tree.
"${build[@]}" --exclude iq-vt100 --tests --message-format=json > "$out/build.json"
artifacts 'select(.profile.test)
    | [(.manifest_path | split("/")[-2]), .target.name, .executable] | @tsv' |
while IFS=$'\t' read -r package name path; do
    [[ ! -e $out/test-$package-$name$exe ]] || name+=-bin
    cp "$path" "$out/test-$package-$name$exe"
done
# A target with harness = false reports profile.test as well. Copy the two
# ordinary programs separately, without the test configuration.
dir=$(artifacts 'select(.target.name == "sg" and (.profile.test | not)) | .executable' | sed -n 1p)
for program in "${programs[@]}"; do
    cp "$(dirname "$dir")/$program$exe" "$out/"
done
rm "$out/build.json"
if [[ -n $exe ]]; then
    cat > "$out/run.ps1" <<'RUN'
# Run as an ordinary user, not from an elevated prompt.
param([string[]]$Tests)
Set-Location $PSScriptRoot
$env:SHELLGUARD_TEST_SG = "$PSScriptRoot\sg.exe"
$env:SHELLGUARD_TEST_SGD = "$PSScriptRoot\sgd.exe"
New-Item -ItemType Directory -Force logs | Out-Null
if (-not $Tests) { $Tests = (Get-ChildItem test-*.exe).Name }
$running = foreach ($test in $Tests) {
    $process = Start-Process ".\$test" -PassThru -NoNewWindow `
        -RedirectStandardOutput "logs\$test.log" -RedirectStandardError "logs\$test.err"
    # Read the handle now. Otherwise ExitCode is empty after a fast exit.
    $null = $process.Handle
    [pscustomobject]@{ Name = $test; Process = $process }
}
$failed = 0
foreach ($run in $running) {
    $run.Process.WaitForExit()
    $code = $run.Process.ExitCode
    if ($code -ne 0) { $failed = 1 }
    $result = Select-String -Path "logs\$($run.Name).log" -Pattern '^test result: (.*)$' |
        ForEach-Object { $_.Matches[0].Groups[1].Value }
    "$($run.Name) exit $code $result"
}
exit $failed
RUN
    # Works where policy blocks unsigned PowerShell scripts.
    sed 's/$/\r/' > "$out/run.cmd" <<'RUN'
@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"
set "SHELLGUARD_TEST_SG=%~dp0sg.exe"
set "SHELLGUARD_TEST_SGD=%~dp0sgd.exe"
if not exist logs mkdir logs
set failed=0
for %%t in (test-*.exe) do (
    "%%t" > "logs\%%~nt.log" 2>&1
    set code=!errorlevel!
    if not !code!==0 set failed=1
    echo %%~nt exit !code!
    findstr /b /c:"test result:" "logs\%%~nt.log"
)
exit /b %failed%
RUN
    cp sgd/tests/privsep-windows.ps1 sgd/tests/privsep-platforms.md "$out/"
    exit
fi
cat > "$out/run.sh" <<'RUN'
#!/bin/bash
# Run as an unprivileged user. Pass test names to select some of them.
cd "$(dirname "$0")" || exit 1
umask 022
export SHELLGUARD_TEST_SG=$PWD/sg SHELLGUARD_TEST_SGD=$PWD/sgd
mkdir -p logs
[[ $# -gt 0 ]] || set -- test-*
# Background jobs inherit ignored SIGINT and SIGQUIT from noninteractive
# Bash. Run each harness in the foreground so its signal tests are real.
failed=0
for test; do
    if "./$test" > "logs/$test.log" 2>&1; then status=ok; else status="FAILED ($?)" failed=1; fi
    echo "$test $status $(grep '^test result' "logs/$test.log" | cut -d. -f2-)"
done
exit "$failed"
RUN
chmod +x "$out/run.sh"
cp sgd/tests/privsep-macos.sh sgd/tests/privsep-platforms.md "$out/"
