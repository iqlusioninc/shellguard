# Exercise `sgd supervise` with three real accounts on Windows.
#   powershell -ExecutionPolicy Bypass -File privsep-windows.ps1 -Programs DIR
# Run from an elevated prompt. DIR holds sg.exe, sgd.exe and console.exe, an
# example of the shellguard crate. This creates the
# local accounts sglab-guard, sglab-timer and sglab-job, a scheduled task
# named sglab and two directories, and removes them again at the end.
# Prefer a disposable VM. See privsep-platforms.md.
param([Parameter(Mandatory)][string]$Programs)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$names = 'sglab-guard', 'sglab-timer', 'sglab-job'
$bin = "$env:ProgramFiles\ShellGuardLab"
$data = "$env:ProgramData\ShellGuardLab"
$client = "$env:TEMP\ShellGuardLab"
$log = "$data\log.txt"
$address = '127.0.0.1:51711'
# A bare address would log in as the user running this script.
$login = "sglab-job@$address"

$me = [Security.Principal.WindowsIdentity]::GetCurrent()
$admin = [Security.Principal.WindowsBuiltInRole]::Administrator
if (-not ([Security.Principal.WindowsPrincipal]$me).IsInRole($admin)) { throw 'run this elevated' }
foreach ($name in $names) {
    if (Get-LocalUser $name -ErrorAction SilentlyContinue) { throw "$name already exists" }
}
foreach ($dir in $bin, $data, $client) { if (Test-Path $dir) { throw "$dir already exists" } }
if (Get-ScheduledTask sglab -ErrorAction SilentlyContinue) { throw 'task sglab already exists' }

function Run([string]$program, [string[]]$arguments) {
    # Windows PowerShell turns native stderr into errors. Let cmd merge it.
    $ErrorActionPreference = 'Continue'
    $output = & $program @arguments 2>&1 | ForEach-Object { "$_" }
    if ($LASTEXITCODE -ne 0) { throw "$program failed: $output" }
    $output
}
function Listeners { @(Select-String -Path $log -Pattern '^Listening' -ErrorAction SilentlyContinue).Count }
function Until([string]$what, [int]$seconds, [scriptblock]$done) {
    $end = (Get-Date).AddSeconds($seconds)
    while (-not (& $done)) {
        if ((Get-Date) -gt $end) { throw $what }
        Start-Sleep -Milliseconds 200
    }
}
# Wrap calls in @(). PowerShell unrolls an empty or single result.
function JobProcesses([string]$name = '*') {
    foreach ($item in @(Get-CimInstance Win32_Process)) {
        if ($item.Name -notlike $name) { continue }
        # A process can end before this call and then has no owner.
        $owner = Invoke-CimMethod -InputObject $item -MethodName GetOwner -ErrorAction SilentlyContinue
        if ($null -ne $owner -and $owner.User -eq 'sglab-job') { $item }
    }
}
$script:slots = 0
# The supervisor provisions a fresh slot after each one. Wait for the next.
function NextSlot {
    $script:slots++
    Until 'no fresh slot' 60 { (Listeners) -ge $script:slots }
}
function Client([string]$command, [string]$options = '') {
    $info = New-Object Diagnostics.ProcessStartInfo "$bin\sg.exe"
    # The default limit of a day would exceed the slot's ceiling.
    $info.Arguments = "--config-dir `"$client`" -i `"$client\id`" --timeout 30 $options $login -- $command"
    $info.UseShellExecute = $false
    $info.RedirectStandardInput = $info.RedirectStandardOutput = $info.RedirectStandardError = $true
    $process = [Diagnostics.Process]::Start($info)
    $process.StandardInput.Close()
    $process
}
function Finish($process) {
    $output = $process.StandardOutput.ReadToEndAsync()
    $errors = $process.StandardError.ReadToEndAsync()
    if (-not $process.WaitForExit(40000)) { $process.Kill(); throw 'client timed out' }
    [pscustomobject]@{ Code = $process.ExitCode; Output = $output.Result.Trim(); Errors = $errors.Result }
}

# reg.exe refuses while Windows itself still has the registry of an account
# open. This call does not. Use it only on the accounts created here.
Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class Hive {
    [StructLayout(LayoutKind.Sequential)]
    public struct Text { public ushort Length; public ushort Size; public IntPtr Buffer; }
    [StructLayout(LayoutKind.Sequential)]
    public struct Key {
        public int Length; public IntPtr Root; public IntPtr Name;
        public uint Attributes; public IntPtr Security; public IntPtr Quality;
    }
    [DllImport("ntdll.dll")]
    static extern int RtlAdjustPrivilege(int privilege, byte enable, byte thread, out byte before);
    [DllImport("ntdll.dll")]
    static extern int NtUnloadKey2(ref Key key, uint flags);
    // Returns an NTSTATUS. Zero is success.
    public static int Unload(string name) {
        byte before;
        const int Restore = 18, Force = 1, IgnoreCase = 0x40;
        int status = RtlAdjustPrivilege(Restore, 1, 0, out before);
        if (status != 0) return status;
        string path = "\\Registry\\User\\" + name;
        Text text = new Text();
        text.Length = text.Size = (ushort)(path.Length * 2);
        text.Buffer = Marshal.StringToHGlobalUni(path);
        IntPtr pointer = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(Text)));
        try {
            Marshal.StructureToPtr(text, pointer, false);
            Key key = new Key();
            key.Length = Marshal.SizeOf(typeof(Key));
            key.Name = pointer;
            key.Attributes = IgnoreCase;
            return NtUnloadKey2(ref key, Force);
        } finally {
            Marshal.FreeHGlobal(pointer);
            Marshal.FreeHGlobal(text.Buffer);
        }
    }
}
'@

$created = @()
$left = $null
$unload = 'not tried'
$task = $false
$passed = $false
try {
    foreach ($name in $names) {
        $bytes = New-Object byte[] 24
        $random = [Security.Cryptography.RandomNumberGenerator]::Create()
        $random.GetBytes($bytes)
        # Nobody needs this password. The supervisor logs on without one.
        $password = ConvertTo-SecureString ([Convert]::ToBase64String($bytes) + 'aA1!') -AsPlainText -Force
        New-LocalUser $name -Password $password -PasswordNeverExpires -Description 'ShellGuard test' | Out-Null
        $created += $name
    }
    New-Item -ItemType Directory $bin, $data | Out-Null
    Copy-Item "$Programs\sg.exe", "$Programs\sgd.exe", "$Programs\console.exe" $bin
    Run "$bin\sg.exe" '--config-dir', $client, 'init' | Out-Null
    Run "$bin\sg.exe" '--config-dir', "$data\server", 'init' | Out-Null
    Copy-Item "$client\public.key" "$data\server\peer.pub"
    Copy-Item "$data\server\public.key" "$client\peer.pub"
    # Windows PowerShell drops empty arguments. Pass the empty passphrase via cmd.
    foreach ($key in "$client\ca", "$client\id") {
        cmd /d /c "ssh-keygen -q -t ed25519 -N `"`" -f `"$key`""
        if ($LASTEXITCODE -ne 0) { throw 'ssh-keygen failed' }
    }
    Run 'ssh-keygen' '-q', '-s', "$client\ca", '-I', 'lab', '-n', 'sglab-job', '-V', '-1m:+30m', "$client\id.pub" | Out-Null
    Copy-Item "$client\ca.pub" "$data\server\user_ca.pub"
    $subject = ((Run 'ssh-keygen' '-lf', "$client\id.pub") -split ' ')[1]

    # Only the listener, SYSTEM and administrators may read the server's files.
    $full = [Security.AccessControl.FileSystemRights]::FullControl
    $read = [Security.AccessControl.FileSystemRights]::ReadAndExecute
    foreach ($item in @(Get-Item "$data\server") + @(Get-ChildItem "$data\server")) {
        $acl = if ($item.PSIsContainer) { New-Object Security.AccessControl.DirectorySecurity }
               else { New-Object Security.AccessControl.FileSecurity }
        $acl.SetOwner((New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'))
        $acl.SetAccessRuleProtection($true, $false)
        foreach ($rule in @('S-1-5-18', $full), @('S-1-5-32-544', $full), @((Get-LocalUser sglab-guard).SID.Value, $read)) {
            $sid = New-Object Security.Principal.SecurityIdentifier $rule[0]
            $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule $sid, $rule[1], 'Allow'))
        }
        Set-Acl -LiteralPath $item.FullName -AclObject $acl
    }

    function Action([string]$limits) {
        $command = "`"$bin\sgd.exe`" supervise --listener sglab-guard --monitor sglab-timer --login sglab-job " +
            "--subject $subject $limits -- --config-dir `"$data\server`" --listen $address"
        New-ScheduledTaskAction -Execute 'cmd.exe' -Argument "/d /c `"$command 2>> `"$log`"`""
    }
    $action = Action '--max-seconds 120 --repeat'
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask sglab -Action $action -Settings $settings -User 'S-1-5-18' -RunLevel Highest | Out-Null
    $task = $true
    Start-ScheduledTask sglab

    NextSlot
    $result = Finish (Client 'whoami')
    if ($result.Code -ne 0 -or $result.Output -notmatch '\\sglab-job$') { throw "wrong account: $($result | Out-String)" }
    'ok - a command runs under the login account'

    NextSlot
    # Tell a refusal from a missing file or a failed connection. Never print
    # what arrived on stdout.
    if ((Get-Item "$data\server\private.key").Length -eq 0) { throw 'there is no key to protect' }
    $result = Finish (Client "cmd /d /c type $data\server\private.key")
    if ($result.Output) { throw 'the job read the listener key' }
    if ($result.Code -ne 1 -or $result.Errors -notmatch 'Access is denied') {
        throw "expected an explicit refusal, got code $($result.Code): $($result.Errors)"
    }
    'ok - the job cannot read the listener key'

    NextSlot
    $result = Finish (Client 'cmd /d /c "start /b ping -n 600 127.0.0.1 >nul & exit 3"')
    if ($result.Code -ne 3) { throw "expected exit code 3: $($result | Out-String)" }
    Until 'background processes outlived the slot' 15 { @(JobProcesses 'ping.exe').Count -eq 0 }
    'ok - background processes end with the slot'

    NextSlot
    # Every wanted text differs from what is typed, so an echo cannot match.
    # The prompt shows the account's name too. Match whoami's whole answer.
    # sg looks for a new window size a few times a second, so ask repeatedly.
    $steps = 'want', '>', 'send', 'whoami', 'want', "$env:COMPUTERNAME\sglab-job".ToLower(),
        'send', 'mode con', 'want', 'Lines: 40', 'want', 'Columns: 120',
        'size', '45x132', 'repeat', 'cls& mode con', 'want', 'Lines: 45', 'want', 'Columns: 132',
        'send', 'start /b ping -n 600 127.0.0.1 >nul', 'send', 'set /a 1200+34', 'want', '1234',
        'send', 'exit'
    Run "$bin\console.exe" ($steps + '--', "$bin\sg.exe", '--config-dir', $client, '-i', "$client\id", $login) | Out-Null
    Until 'the shell left processes' 15 { @(JobProcesses 'ping.exe').Count -eq 0 }
    'ok - an interactive shell runs on a resizable console of the login account'

    foreach ($role in 'slot-monitor', 'privsep') {
        NextSlot
        # The job itself counts its launches in a file of the login account.
        # sg closes its own stderr at the end of the remote one. Later
        # messages only reach a log file.
        $messages = "$client\messages-$role"
        $running = Client "cmd /d /c `"echo x>>%USERPROFILE%\launches-$role& ping -n 600 127.0.0.1`"" "--log-file `"$messages`""
        $began = Get-Date
        Until 'the job did not start' 10 { @(JobProcesses 'ping.exe').Count -gt 0 }
        # Match the exact path. Leave every other process alone.
        $target = @(Get-CimInstance Win32_Process | Where-Object {
            $_.ExecutablePath -eq "$bin\sgd.exe" -and $_.CommandLine -match " $role " -and $_.CommandLine -notmatch ' supervise '
        })
        if ($target.Count -ne 1) { throw "cannot identify the $role process" }
        Stop-Process -Id $target[0].ProcessId -Force
        # Both waits together stay below the command's own limit.
        Until "the job survived the loss of its $role" 10 { @(JobProcesses 'ping.exe').Count -eq 0 }
        if ($role -eq 'slot-monitor') {
            # The listener is alive and must report the lost command. A failed
            # connection gives 255 as well, so check the reason and the time.
            $result = Finish $running
            $text = Get-Content $messages -Raw
            if ($result.Code -ne 255 -or $text -notmatch 'remote pipe I/O failed') {
                throw "a lost monitor gave code $($result.Code): $text $($result.Errors)"
            }
            if (((Get-Date) - $began).TotalSeconds -ge 30) { throw 'the job may have reached its own limit' }
            # Stop-Process ends its target with code -1.
            if (-not (Select-String -Path $log -SimpleMatch 'monitor ended, code 0xffffffff')) {
                throw 'the supervisor blames something else'
            }
        } elseif (-not $running.HasExited) { $running.Kill() }
        $sid = (Get-LocalUser sglab-job).SID.Value
        $home_dir = (Get-CimInstance Win32_UserProfile | Where-Object SID -eq $sid).LocalPath
        if (@(Get-Content "$home_dir\launches-$role").Count -ne 1) { throw 'expected exactly one launch' }
        "ok - the job ends with its $role"
    }

    # The supervisor waits before it repeats. Stop it while a slot is live.
    NextSlot
    Stop-ScheduledTask sglab
    $gone = { @(Get-CimInstance Win32_Process | Where-Object ExecutablePath -eq "$bin\sgd.exe").Count -eq 0 }
    Until 'a role survived the supervisor' 15 $gone
    'ok - every role ends with the supervisor'

    # Nobody logs in to this slot. Only its ceiling can end the worker.
    $expired = { @(Select-String -Path $log -SimpleMatch 'slot timer expired').Count }
    if ((& $expired) -ne 0) { throw 'an earlier slot reached its ceiling' }
    Set-ScheduledTask sglab -Action (Action '--max-seconds 20') | Out-Null
    Start-ScheduledTask sglab
    NextSlot
    $worker = @(JobProcesses 'sgd.exe')
    if ($worker.Count -ne 1) { throw 'expected one idle worker' }
    if ((& $expired) -ne 0) { throw 'the ceiling came too early to observe' }
    Until 'an idle worker outlived its ceiling' 35 { @(JobProcesses 'sgd.exe').Count -eq 0 }
    if ((& $expired) -ne 1) { throw 'something other than the ceiling ended the worker' }
    'ok - the ceiling ends an idle worker'
    Stop-ScheduledTask sglab
    Until 'a role survived the last slot' 15 $gone
    $passed = $true
} finally {
    if (-not $passed -and (Test-Path $log)) { Get-Content $log }
    if ($task) {
        Stop-ScheduledTask sglab -ErrorAction SilentlyContinue
        Unregister-ScheduledTask sglab -Confirm:$false
    }
    Get-CimInstance Win32_Process | Where-Object ExecutablePath -like "$bin\*" |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    foreach ($name in $created) {
        $sid = (Get-LocalUser $name).SID.Value
        # Windows can hold a profile open for a while after its last process.
        for ($try = 1; $try -le 20; $try++) {
            $profiles = @(Get-CimInstance Win32_UserProfile | Where-Object SID -eq $sid)
            if ($profiles.Count -eq 0) { break }
            # A supervisor that is killed cannot unload the login profile, and
            # Windows would keep it until a restart. Unload it here, but only
            # once no process of the account is left.
            if ($try -ge 5 -and @(JobProcesses).Count -eq 0) {
                $unload = foreach ($hive in "${sid}_Classes", $sid) {
                    if (Test-Path "Registry::HKEY_USERS\$hive") { '0x{0:x8}' -f [Hive]::Unload($hive) }
                }
            }
            try { $profiles | Remove-CimInstance -ErrorAction Stop } catch {
                if ($try -eq 20) {
                    $reason = "$_"
                    $loaded = Test-Path "Registry::HKEY_USERS\$sid"
                    $owned = @(JobProcesses | ForEach-Object { $_.Name }) -join ', '
                    $left = "the profile of $name was not removed: $reason loaded: $loaded, unload: $unload, processes: $owned"
                }
                Start-Sleep 1
            }
        }
        Remove-LocalUser $name
    }
    foreach ($dir in $bin, $data, $client) { if (Test-Path $dir) { Remove-Item -Recurse -Force $dir } }
}
if ($left) { throw $left }
foreach ($name in $names) {
    if (Get-LocalUser $name -ErrorAction SilentlyContinue) { throw "$name was not removed" }
}
foreach ($dir in $bin, $data, $client) { if (Test-Path $dir) { throw "$dir was not removed" } }
if (Get-ScheduledTask sglab -ErrorAction SilentlyContinue) { throw 'task sglab was not removed' }
'PASSED: Windows privilege separation'
