# Run a bundle from cross-tests.sh as a new standard user. For a disposable
# CI runner only: it creates the local account sgtest and leaves it behind.
# The runner itself is an elevated administrator, which sgd refuses.
param([Parameter(Mandatory)][string]$Bundle, [int]$Minutes = 6)
$ErrorActionPreference = 'Stop'

$password = ConvertTo-SecureString "Aa1!$([guid]::NewGuid())" -AsPlainText -Force
New-LocalUser sgtest -Password $password | Out-Null
Add-LocalGroupMember -SID S-1-5-32-545 -Member sgtest
icacls $Bundle /grant 'sgtest:(OI)(CI)M' | Out-Null
if ($LASTEXITCODE) { throw 'icacls failed' }

# Without a changed environment block the child gets this user's own.
$start = New-Object Diagnostics.ProcessStartInfo "$env:SystemRoot\System32\cmd.exe"
$start.Arguments = '/d /c "(whoami /groups & set) > user.txt 2>&1 & call run.cmd > run.txt 2>&1 < nul"'
$start.WorkingDirectory = $Bundle
$start.UserName = 'sgtest'
$start.Domain = $env:COMPUTERNAME
$start.Password = $password
$start.LoadUserProfile = $true
$start.UseShellExecute = $false
$start.CreateNoWindow = $true
$process = [Diagnostics.Process]::Start($start)
$ended = $process.WaitForExit($Minutes * 60000)

foreach ($name in 'user.txt', 'run.txt') {
    "=== $name"
    Get-Content "$Bundle\$name" -ErrorAction Continue
}
# A run that stops early must not pass for lack of failures.
$expected = (Get-ChildItem "$Bundle\test-*.exe").Count
$passed = @(Select-String -Path "$Bundle\run.txt" -Pattern '^test-\S+ exit 0').Count
if (-not $ended -or $process.ExitCode -ne 0 -or $passed -ne $expected) {
    Get-ChildItem "$Bundle\logs\*.log" -ErrorAction SilentlyContinue | ForEach-Object {
        "=== $($_.Name)"
        Get-Content $_.FullName -ErrorAction Continue
    }
    if (-not $ended) {
        "=== still running after $Minutes minutes"
        foreach ($item in Get-CimInstance -ClassName Win32_Process) {
            $owner = Invoke-CimMethod -InputObject $item -MethodName GetOwner -ErrorAction SilentlyContinue
            if ($owner.User -eq 'sgtest') {
                "$($item.ProcessId) parent $($item.ParentProcessId) since $($item.CreationDate): $($item.CommandLine)"
            }
        }
    }
    throw "$passed of $expected test programs passed"
}
