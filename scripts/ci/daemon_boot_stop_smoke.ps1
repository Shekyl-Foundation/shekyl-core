# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
#
# The Windows job's daemon gate (DAEMON_CONFIG_CUTOVER.md §5.2). It proves
# what a release needs from the binary, and what the configuration cutover
# added to it:
#
#   1. boot: the built daemon, offline on regtest with a fresh data
#      directory, answers daemon_status on its owner's leg (the pipe its
#      rendezvous record names; RT-W12 deleted the plaintext admin
#      listener); while it runs its data directory holds `shekyld.lock`;
#   2. lock: a second daemon on the same data directory is refused with
#      exit 2, naming the lock (DC-Q15);
#   3. stop: asked over daemon_stop, the first daemon exits 0 within a timeout,
#      leaves its chain store, and leaves the `shekyld.network` marker
#      naming regtest and its network id (DC-Q15);
#   4. marker: a daemon on another network is refused that data directory
#      with exit 2, naming the marker;
#   5. configuration file: a file in a directory only this account and
#      administrators (and the platform's own principals) can write is
#      accepted; the same file after its
#      directory's access list grants Users write is refused with exit 2,
#      naming the permissions (§2.4). Windows only: the rule is the
#      access list's; on another platform the case prints that it did not
#      run;
#   6. Ctrl-Break: a daemon started in its own process group
#      (CREATE_NEW_PROCESS_GROUP, which .NET's Process.Start cannot set)
#      is sent CTRL_BREAK_EVENT and takes its one stop path: exit 0 within
#      the stop timeout, the store and the marker kept as the RPC stop
#      keeps them, and the log records `stop requested by Ctrl-Break`
#      (§5.2). Windows only, and it needs a console on the runner, which
#      the pre-flight below reports and the case asserts (rule 47).
#
# It replaces the daemonizer-removal smoke test, which re-proved the link,
# asserted that a deleted code path did nothing, and pinned the
# removed_flags shim the cutover deleted (DC-Q4); its `--help` check
# returned before the logger was initialised, so it exercised less than
# it claimed.
#
# Written for PowerShell 7 and runnable on any platform, so it can be run
# by hand against a Linux build. The spellings are INPUT_GRAMMAR.md's.
#
# Rule 47: every check below asserts its own subject. A daemon that never
# answers is a failure, not a skipped check (and the poll says what the
# last answer was); a store or a marker that is missing is a failure, not
# a quiet pass; a refusal is asserted by its exit status and its code.

param(
    [Parameter(Mandatory = $true)] [string] $Daemon,
    [int] $StartTimeoutSeconds = 120,
    [int] $StopTimeoutSeconds = 60,
    [int] $RefusalTimeoutSeconds = 60
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if (-not (Test-Path -LiteralPath $Daemon -PathType Leaf)) {
    throw "daemon binary not found at '$Daemon'"
}
$Daemon = (Resolve-Path -LiteralPath $Daemon).Path

# Pre-flight (DAEMON_CONFIG_CUTOVER_AUDIT.md §5): does the runner's process
# have a console? Case 6 needs one and asserts it. Reported, not assumed.
$attached = 0
# CREATE_NEW_PROCESS_GROUP (0x00000200): the child is the root of a new
# process group, and its process id is that group's id. CTRL_BREAK_EVENT
# (1) can name the group. Ctrl-C is disabled in the group; Ctrl-Break is not.
$CREATE_NEW_PROCESS_GROUP = [uint32] 0x00000200
$CTRL_BREAK_EVENT = [uint32] 1
# Used only when the launcher could not adopt the child and stops it
# before dropping the last handle. A daemon stop is exit 0.
$UNADOPTED_PROCESS_EXIT = [uint32] 1
# signals.rs latches this cause; the stop is announced on the log
# queue whatever the level (IG-14), so a `warn` log still holds it.
$CtrlBreakStopLine = 'stop requested by Ctrl-Break'
# Wire 4.0 (RPC_WIRE.md). Both take no parameters: an omitted `params`
# member is the empty object. No reply carries `status`. daemon_status's
# result carries `height`, the tip's ordinal (0 is an empty chain).
# daemon_stop's result is `{}` (Done): the reply is sent, then the node stops.
$DaemonStatusMethod = 'daemon_status'
$DaemonStopMethod = 'daemon_stop'
# How long one probe waits on a listener that has not accepted yet, how
# long the stop call itself may take, and how long the poll waits between
# probes. The boot and exit budgets are the parameters above.
$RpcProbeTimeoutSeconds = 5
$RpcStopCallTimeoutSeconds = 10
$RpcPollIntervalMilliseconds = 500
if ($IsWindows) {
    # One interop surface: the console pre-flight and the process-group
    # launch. Process.Start cannot set CREATE_NEW_PROCESS_GROUP.
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace ShekylSmoke {
    public static class Console {
        [DllImport("kernel32.dll")] public static extern IntPtr GetConsoleWindow();
        [DllImport("kernel32.dll", SetLastError = true)] public static extern uint GetConsoleProcessList(uint[] list, uint count);
    }
    public static class Spawn {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct STARTUPINFO {
            public int cb; public string lpReserved; public string lpDesktop; public string lpTitle;
            public int dwX; public int dwY; public int dwXSize; public int dwYSize;
            public int dwXCountChars; public int dwYCountChars; public int dwFillAttribute;
            public int dwFlags; public short wShowWindow; public short cbReserved2;
            public IntPtr lpReserved2; public IntPtr hStdInput; public IntPtr hStdOutput; public IntPtr hStdError;
        }
        [StructLayout(LayoutKind.Sequential)]
        public struct PROCESS_INFORMATION {
            public IntPtr hProcess; public IntPtr hThread; public int dwProcessId; public int dwThreadId;
        }
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern bool CreateProcess(string lpApplicationName, System.Text.StringBuilder lpCommandLine,
            IntPtr lpProcessAttributes, IntPtr lpThreadAttributes, bool bInheritHandles, uint dwCreationFlags,
            IntPtr lpEnvironment, string lpCurrentDirectory, ref STARTUPINFO lpStartupInfo,
            out PROCESS_INFORMATION lpProcessInformation);
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool GenerateConsoleCtrlEvent(uint dwCtrlEvent, uint dwProcessGroupId);
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool CloseHandle(IntPtr hObject);
    }
}
'@
    # The call reports a count. The slots only have to be large enough to
    # hold the runner's list; a short buffer still returns the count.
    $consoleProcessSlots = 64
    $consoleIds = [uint32[]]::new($consoleProcessSlots)
    $attached = [ShekylSmoke.Console]::GetConsoleProcessList($consoleIds, [uint32] $consoleProcessSlots)
    $window = if ([ShekylSmoke.Console]::GetConsoleWindow() -eq [IntPtr]::Zero) { 'none' } else { 'present' }
    Write-Host "runner console: $attached process(es) attached, window $window"
}

# One argument as CreateProcess's command line carries it and
# CommandLineToArgvW reads it back: an argument with no whitespace or quote
# passes as is; otherwise it is wrapped in quotes, each quote inside it is
# escaped, backslashes are literal except where they run up to a quote (or
# to the closing quote), where each is doubled. The same rules .NET's
# ProcessStartInfo.ArgumentList applies; PowerShell's -ArgumentList joins
# with spaces and quotes nothing, so the words are quoted here.
function ConvertTo-Win32Argument {
    param([string] $Argument)
    if ($Argument.Length -gt 0 -and $Argument -notmatch '[\s"]') { return $Argument }
    $out = [System.Text.StringBuilder]::new('"')
    $backslashes = 0
    foreach ($ch in $Argument.ToCharArray()) {
        if ($ch -eq '\') { $backslashes++; continue }
        if ($ch -eq '"') {
            [void] $out.Append('\', 2 * $backslashes + 1)
        } elseif ($backslashes -gt 0) {
            [void] $out.Append('\', $backslashes)
        }
        [void] $out.Append($ch)
        $backslashes = 0
    }
    if ($backslashes -gt 0) { [void] $out.Append('\', 2 * $backslashes) }
    [void] $out.Append('"')
    return $out.ToString()
}

# The encoder's own vectors, including the two the join-and-wrap form gets
# wrong: a backslash run up to a quote, and a trailing backslash inside the
# closing quote. Runs before any launch, on every platform.
function Assert-Win32ArgumentEncoding {
    $vectors = @(
        @{ Argument = 'plain'; Encoded = 'plain' },
        @{ Argument = ''; Encoded = '""' },
        @{ Argument = 'a b'; Encoded = '"a b"' },
        @{ Argument = 'a"b'; Encoded = '"a\"b"' },
        @{ Argument = 'a\b'; Encoded = 'a\b' },
        @{ Argument = 'a\'; Encoded = 'a\' },
        @{ Argument = 'a \'; Encoded = '"a \\"' },
        @{ Argument = 'a\"b'; Encoded = '"a\\\"b"' }
    )
    foreach ($vector in $vectors) {
        $encoded = ConvertTo-Win32Argument $vector.Argument
        if ($encoded -cne $vector.Encoded) {
            throw "ConvertTo-Win32Argument of '$($vector.Argument)' encoded '$encoded', not '$($vector.Encoded)'"
        }
    }
}
Assert-Win32ArgumentEncoding

# argv[0] plus the words, quoted the way CommandLineToArgvW reads them.
function Format-Win32CommandLine {
    param([string] $Application, [string[]] $Words)
    $parts = @(ConvertTo-Win32Argument $Application)
    foreach ($word in $Words) {
        $parts += ConvertTo-Win32Argument $word
    }
    return ($parts -join ' ')
}

# Starts the daemon with the given words, stdout and stderr captured to
# files under $work. Returns the process and the two file paths.
function Start-Shekyld {
    param([string[]] $Words, [string] $Label)
    $out = Join-Path $work "$Label.out"
    $err = Join-Path $work "$Label.err"
    $quoted = $Words | ForEach-Object { ConvertTo-Win32Argument $_ }
    $proc = Start-Process -FilePath $Daemon -ArgumentList $quoted -RedirectStandardOutput $out `
        -RedirectStandardError $err -PassThru -NoNewWindow
    # Cache the handle now: without it, ExitCode is null for a child that
    # exits before the first read, and the refusal cases exit at once.
    $null = $proc.Handle
    return @{ Proc = $proc; Out = $out; Err = $err }
}

# Starts the daemon in its own process group and returns the process.
# The caller records it before waiting. The process id is the group id.
# The handle is cached while CreateProcess's handle still holds the
# process, so an exit in between cannot recycle the id. If the process
# cannot be adopted, it is stopped before that handle is closed.
function Start-ShekyldInNewGroup {
    param([string[]] $Words)
    # CreateProcessW may write into the command line, so the buffer is a
    # StringBuilder. A .NET string can be pinned read-only by the marshaler.
    # lpApplicationName is the executable itself, so the command line's first
    # word is argv[0] and no path search reads it.
    $commandLine = [System.Text.StringBuilder]::new((Format-Win32CommandLine -Application $Daemon -Words $Words))
    $startup = New-Object ShekylSmoke.Spawn+STARTUPINFO
    $startup.cb = [System.Runtime.InteropServices.Marshal]::SizeOf($startup)
    $procInfo = New-Object ShekylSmoke.Spawn+PROCESS_INFORMATION
    # [NullString]::Value is a null LPWSTR. $null becomes "" here, and
    # CreateProcess rejects an empty lpCurrentDirectory (ERROR_INVALID_NAME).
    $created = [ShekylSmoke.Spawn]::CreateProcess($Daemon, $commandLine, [IntPtr]::Zero, [IntPtr]::Zero, $false,
        $CREATE_NEW_PROCESS_GROUP, [IntPtr]::Zero, [NullString]::Value, [ref] $startup, [ref] $procInfo)
    if (-not $created) {
        # Captured before any other call: a later Win32 call would replace it.
        $errorCode = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
        throw "CreateProcess failed with Win32 error $errorCode"
    }
    $adopted = $null
    try {
        $opened = [System.Diagnostics.Process]::GetProcessById($procInfo.dwProcessId)
        $null = $opened.Handle
        $adopted = $opened
    } finally {
        if ($null -eq $adopted -and $procInfo.hProcess -ne [IntPtr]::Zero) {
            [void][ShekylSmoke.Spawn]::TerminateProcess($procInfo.hProcess, $UNADOPTED_PROCESS_EXIT)
        }
        if ($procInfo.hThread -ne [IntPtr]::Zero) {
            [void][ShekylSmoke.Spawn]::CloseHandle($procInfo.hThread)
        }
        if ($procInfo.hProcess -ne [IntPtr]::Zero) {
            [void][ShekylSmoke.Spawn]::CloseHandle($procInfo.hProcess)
        }
    }
    return $adopted
}

# A member read that does not throw when the member is absent. Strict mode
# throws on a missing property, and a JSON-RPC error has no `result`.
function Get-JsonProperty {
    param($Object, [string] $Name)
    if ($null -eq $Object) { return $null }
    $prop = $Object.PSObject.Properties[$Name]
    if ($null -eq $prop) { return $null }
    return $prop.Value
}

function Test-JsonProperty {
    param($Object, [string] $Name)
    return $null -ne $Object -and $null -ne $Object.PSObject.Properties[$Name]
}

# `height` is a JSON integer, the tip's ordinal. 0 is an empty chain, so a
# truthiness check would refuse the only chain this gate boots. A bool is a
# value type and is not a height.
function Test-TipHeight {
    param($Value)
    if ($Value -is [bool]) { return $false }
    # Newtonsoft (this host's ConvertFrom-Json) emits an Int32 or an Int64.
    # The vector below pins whichever of those this host uses for 0.
    if ($Value -is [int] -or $Value -is [long]) {
        return $Value -ge 0
    }
    return $false
}

# daemon_status succeeded when its result carries a tip height.
function Test-DaemonStatusReply {
    param($Reply)
    $result = Get-JsonProperty $Reply 'result'
    if ($null -eq $result) { return $false }
    return Test-TipHeight (Get-JsonProperty $result 'height')
}

# daemon_stop succeeded when its result is Done (`{}`) and it carries no
# error. ConvertFrom-Json may surface `{}` as an empty object or as $null;
# a missing `result` member is a refusal, and a result with a field is not
# this answer.
function Test-DaemonStopReply {
    param($Reply)
    if ((Test-JsonProperty $Reply 'error') -or -not (Test-JsonProperty $Reply 'result')) {
        return $false
    }
    $done = Get-JsonProperty $Reply 'result'
    return $null -eq $done -or @($done.PSObject.Properties).Count -eq 0
}

# The reader's own vectors, against this host's ConvertFrom-Json, which is
# the reader Invoke-RestMethod uses. Runs before any launch: a host whose
# empty object or whose integer 0 does not read as these answers fails here,
# not after the boot timeout.
function Assert-RpcReplyReading {
    $status = '{"jsonrpc":"2.0","id":"0","result":{"height":0,"hash":"ab"}}' | ConvertFrom-Json
    if (-not (Test-DaemonStatusReply $status)) {
        throw 'a daemon_status result whose height is 0 was not read as a tip'
    }
    # A refusal carries `error` and no `result`. This is that payload; the
    # name in the message is not a call this gate makes.
    $refused = '{"jsonrpc":"2.0","id":"0","error":{"code":-32601,"message":"no method is named get_info"}}' | ConvertFrom-Json
    if (Test-DaemonStatusReply $refused) {
        throw 'a method error was read as daemon_status'
    }
    $noHeight = '{"jsonrpc":"2.0","id":"0","result":{"hash":"ab"}}' | ConvertFrom-Json
    if (Test-DaemonStatusReply $noHeight) {
        throw 'a result without a height was read as daemon_status'
    }
    $stopped = '{"jsonrpc":"2.0","id":"0","result":{}}' | ConvertFrom-Json
    if (-not (Test-DaemonStopReply $stopped)) {
        throw 'daemon_stop Done ({}) was not read as an empty success'
    }
    $fields = '{"jsonrpc":"2.0","id":"0","result":{"status":"OK"}}' | ConvertFrom-Json
    if (Test-DaemonStopReply $fields) {
        throw 'a result that carries fields was read as daemon_stop Done'
    }
    if (Test-DaemonStopReply $refused) {
        throw 'a method error was read as daemon_stop'
    }
}
Assert-RpcReplyReading

# Where one daemon serves its owner (RPC_CHANNEL.md section 7.1). RT-W12
# deleted the plaintext admin listener, so the smoke reaches the daemon as
# its owner, which it is. On Windows the rendezvous directory is fixed,
# `Shekyl\rendezvous` under the local application data folder, and the
# daemon refuses `rpc-socket-dir`; elsewhere each daemon is named a short
# private directory of its own (the socket path limit is 104 bytes on
# macOS).
function New-OwnerPlace {
    if ($IsWindows) {
        return Join-Path $env:LOCALAPPDATA 'Shekyl\rendezvous'
    }
    $dir = Join-Path '/tmp' ('shk-smoke-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Path $dir | Out-Null
    & chmod 0700 $dir
    return $dir
}

# One call on the daemon's owner leg in `$Place`: the pipe its record names
# (Windows) or its socket. The entry is the one written since `$Since`, the
# daemon's start, so another node of this account beside the smoke is not
# taken for it. No `params` member: omitting it is the empty object. One
# request per connection: the daemon closes it after the reply.
function Invoke-OwnerRpc {
    param([string] $Place, [datetime] $Since, [string] $Method, [int] $TimeoutSec)
    $body = [System.Text.Encoding]::UTF8.GetBytes('{"jsonrpc":"2.0","id":"0","method":"' + $Method + '"}')
    $head = [System.Text.Encoding]::ASCII.GetBytes(
        "POST /json_rpc HTTP/1.1`r`nHost: localhost`r`nContent-Type: application/json`r`n" +
        "Content-Length: $($body.Length)`r`nConnection: close`r`n`r`n")
    $entries = @(Get-ChildItem -LiteralPath $Place -Filter 'shekyl-*' -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -ge $Since.AddSeconds(-2) })
    if ($entries.Count -ne 1) {
        throw "$($entries.Count) owner rendezvous entries for this daemon in $Place, expected one"
    }
    $timeoutMs = $TimeoutSec * 1000
    if ($IsWindows) {
        $pipeLines = @(Get-Content -LiteralPath $entries[0].FullName | Where-Object { $_ -like 'pipe *' })
        if ($pipeLines.Count -ne 1) {
            throw "the rendezvous record $($entries[0].FullName) names no pipe"
        }
        $name = $pipeLines[0].Substring(5) -replace '^\\\\\.\\pipe\\', ''
        $stream = [System.IO.Pipes.NamedPipeClientStream]::new('.', $name, [System.IO.Pipes.PipeDirection]::InOut)
        $stream.Connect($timeoutMs)
    } else {
        $socket = [System.Net.Sockets.Socket]::new(
            [System.Net.Sockets.AddressFamily]::Unix,
            [System.Net.Sockets.SocketType]::Stream,
            [System.Net.Sockets.ProtocolType]::Unspecified)
        $socket.ReceiveTimeout = $timeoutMs
        $socket.Connect([System.Net.Sockets.UnixDomainSocketEndPoint]::new($entries[0].FullName))
        $stream = [System.Net.Sockets.NetworkStream]::new($socket, $true)
    }
    try {
        $stream.Write($head, 0, $head.Length)
        $stream.Write($body, 0, $body.Length)
        $stream.Flush()
        $buffer = [System.IO.MemoryStream]::new()
        $stream.CopyTo($buffer)
        $text = [System.Text.Encoding]::UTF8.GetString($buffer.ToArray())
    } finally {
        $stream.Dispose()
    }
    $split = $text.IndexOf("`r`n`r`n")
    if ($split -lt 0) {
        throw "the owner leg's reply has no end of head: $text"
    }
    $status = ($text.Substring(0, $text.IndexOf("`r`n")) -split ' ')[1]
    if ($status -ne '200') {
        throw "the owner leg answered HTTP $status"
    }
    return $text.Substring($split + 4) | ConvertFrom-Json
}

# Polls daemon_status on the owner leg. Keeps the last error, so a
# daemon that listens but answers with a refusal is reported as that
# refusal and not as a bare timeout.
function Wait-DaemonStatus {
    param([System.Diagnostics.Process] $Proc, [string] $Place, [int] $TimeoutSeconds, [string] $Label)
    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    $lastError = 'no answer yet'
    while ([DateTime]::UtcNow -lt $deadline) {
        if ($Proc.HasExited) {
            throw "$Label exited with status $($Proc.ExitCode) before answering $DaemonStatusMethod"
        }
        try {
            $reply = Invoke-OwnerRpc -Place $Place -Since $Proc.StartTime -Method $DaemonStatusMethod -TimeoutSec $RpcProbeTimeoutSeconds
            if (Test-DaemonStatusReply $reply) {
                $height = Get-JsonProperty (Get-JsonProperty $reply 'result') 'height'
                Write-Host "${Label}: $DaemonStatusMethod answered, height $height"
                return
            }
            $fault = Get-JsonProperty $reply 'error'
            if ($null -ne $fault) {
                $lastError = "$DaemonStatusMethod refused: $($fault | ConvertTo-Json -Compress -Depth 4)"
            } else {
                $lastError = "$DaemonStatusMethod answered without a tip height: $($reply | ConvertTo-Json -Compress -Depth 4)"
            }
        } catch {
            $lastError = $_.Exception.Message
        }
        Start-Sleep -Milliseconds $RpcPollIntervalMilliseconds
    }
    throw "$Label did not answer $DaemonStatusMethod within $TimeoutSeconds s; last error: $lastError"
}

# Starts the daemon expecting a refusal: exit 2 within the timeout, with
# the refusal's code on stderr.
function Assert-Refused {
    param([string[]] $Words, [string] $Label, [string] $Code)
    $run = Start-Shekyld -Words $Words -Label $Label
    $running.Add($run.Proc)
    if (-not $run.Proc.WaitForExit($RefusalTimeoutSeconds * 1000)) {
        throw "$Label was not refused: still running after $RefusalTimeoutSeconds s"
    }
    $stderr = if (Test-Path -LiteralPath $run.Err) { Get-Content -LiteralPath $run.Err -Raw } else { '' }
    if ($run.Proc.ExitCode -ne 2) {
        throw "$Label exited with status $($run.Proc.ExitCode), not the refusal status 2; stderr:`n$stderr"
    }
    if ($stderr -notmatch [regex]::Escape($Code)) {
        throw "$Label was refused without naming $Code; stderr:`n$stderr"
    }
    Write-Host "${Label}: refused with exit 2 naming $Code"
}

function Stop-OverRpc {
    param([System.Diagnostics.Process] $Proc, [string] $Place, [string] $Label)
    $stop = Invoke-OwnerRpc -Place $Place -Since $Proc.StartTime -Method $DaemonStopMethod -TimeoutSec $RpcStopCallTimeoutSeconds
    if (-not (Test-DaemonStopReply $stop)) {
        throw "$Label ${DaemonStopMethod} was refused: $($stop | ConvertTo-Json -Compress -Depth 4)"
    }
    if (-not $Proc.WaitForExit($StopTimeoutSeconds * 1000)) {
        throw "$Label did not exit within $StopTimeoutSeconds s of $DaemonStopMethod"
    }
    if ($Proc.ExitCode -ne 0) {
        throw "$Label exited with status $($Proc.ExitCode) after $DaemonStopMethod"
    }
    Write-Host "${Label}: stopped over RPC, exit 0"
}

# The chain store and the network marker a clean stop leaves. Both stop
# paths assert this, so one of them cannot accept an empty marker.
function Assert-StoreKept {
    param([string] $Data, [string] $Network, [string] $Label)
    $storePath = Join-Path $Data 'chain.db'
    $markerPath = Join-Path $Data 'shekyld.network'
    if (-not (Test-Path -LiteralPath $storePath -PathType Leaf)) {
        throw "$Label left no chain store at '$storePath'"
    }
    if (-not (Test-Path -LiteralPath $markerPath -PathType Leaf)) {
        throw "$Label left no network marker at '$markerPath'"
    }
    $marker = Get-Content -LiteralPath $markerPath -Raw
    $networkLine = '(?m)^network = "' + [regex]::Escape($Network) + '"$'
    if ($marker -notmatch $networkLine) {
        throw "$Label marker does not name ${Network}:`n$marker"
    }
    if ($marker -notmatch '(?m)^network-id = "[0-9a-f]{32}"$') {
        throw "$Label marker does not hold a 32-hex network id:`n$marker"
    }
    Write-Host "${Label}: store kept, marker names $Network and its network id"
}

# Sends CTRL_BREAK_EVENT to the process group and asserts the clean stop.
# The process id is the group id because the launcher passed
# CREATE_NEW_PROCESS_GROUP. The log must record the Ctrl-Break latch,
# which is what distinguishes this stop from any other exit 0.
function Stop-ByCtrlBreak {
    param(
        [System.Diagnostics.Process] $Proc,
        [string] $Data,
        [string] $Log,
        [string] $Network,
        [string] $Label
    )
    if (-not [ShekylSmoke.Spawn]::GenerateConsoleCtrlEvent($CTRL_BREAK_EVENT, [uint32] $Proc.Id)) {
        $errorCode = [System.Runtime.InteropServices.Marshal]::GetLastWin32Error()
        throw "GenerateConsoleCtrlEvent failed with Win32 error $errorCode"
    }
    if (-not $Proc.WaitForExit($StopTimeoutSeconds * 1000)) {
        throw "$Label did not exit within $StopTimeoutSeconds s of Ctrl-Break"
    }
    if ($Proc.ExitCode -ne 0) {
        throw "$Label exited with status $($Proc.ExitCode) after Ctrl-Break"
    }
    Assert-StoreKept -Data $Data -Network $Network -Label $Label
    $text = if (Test-Path -LiteralPath $Log) { Get-Content -LiteralPath $Log -Raw } else { '' }
    if ($text -notmatch [regex]::Escape($CtrlBreakStopLine)) {
        throw "$Label exited 0 without logging '$CtrlBreakStopLine'; log:`n$text"
    }
    Write-Host "${Label}: Ctrl-Break logged, exit 0"
}

$work = Join-Path ([System.IO.Path]::GetTempPath()) ("shekyld-smoke-" + [guid]::NewGuid().ToString('N'))
$dataDir = Join-Path $work 'data'
$cfgDir = Join-Path $work 'config'
New-Item -ItemType Directory -Path $dataDir | Out-Null
New-Item -ItemType Directory -Path $cfgDir | Out-Null
$logFile = Join-Path $dataDir 'shekyld.log'
$lockFile = Join-Path $dataDir 'shekyld.lock'

function Get-DaemonWords {
    param([string] $Network, [string] $Data, [string] $Place, [string] $Log, [string[]] $Extra = @())
    # `dev-difficulty` is a regtest-only row: on another network it is
    # refused at resolve (config.dev.network), before the data directory is
    # looked at, so the testnet daemon of case 4 must not carry it.
    $lever = @(if ($Network -eq 'regtest') { '--dev-difficulty', '1' })
    # Windows refuses `rpc-socket-dir`: its rendezvous directory is fixed.
    # Not named `$place`: PowerShell names are case-insensitive, so that is
    # the `[string] $Place` parameter, which turns an empty list into one
    # empty word, refused by the daemon as `config.cli.syntax`.
    $socketDir = @(if (-not $IsWindows) { '--rpc-socket-dir', $Place })
    return @('--network', $Network, '--clearnet', 'off', '--tor', 'off') + $lever + $socketDir + @(
        '--data-dir', $Data, '--log-file', $Log, '--log-level', 'warn') + $Extra
}

$running = [System.Collections.Generic.List[System.Diagnostics.Process]]::new()
$failure = $null
try {
    # 1. boot
    $firstPlace = New-OwnerPlace
    Write-Host "starting $Daemon (data dir $dataDir, owner rendezvous in $firstPlace)"
    $first = Start-Shekyld -Words (Get-DaemonWords -Network 'regtest' -Data $dataDir -Place $firstPlace -Log $logFile) -Label 'first'
    $running.Add($first.Proc)
    Wait-DaemonStatus -Proc $first.Proc -Place $firstPlace -TimeoutSeconds $StartTimeoutSeconds -Label 'first daemon'
    if (-not (Test-Path -LiteralPath $lockFile -PathType Leaf)) {
        throw "no lock at '$lockFile' while the daemon runs"
    }

    # 2. lock: a second daemon on the same data directory
    Assert-Refused -Words (Get-DaemonWords -Network 'regtest' -Data $dataDir -Place (New-OwnerPlace) -Log (Join-Path $work 'second.log')) `
        -Label 'second daemon on the same data directory' -Code 'config.data-dir.locked'
    if ($first.Proc.HasExited) {
        throw "the first daemon exited (status $($first.Proc.ExitCode)) while the second was refused"
    }

    # 3. stop, store, marker
    Stop-OverRpc -Proc $first.Proc -Place $firstPlace -Label 'first daemon'
    Assert-StoreKept -Data $dataDir -Network 'regtest' -Label 'first daemon'

    # 4. marker: another network on the same data directory
    Assert-Refused -Words (Get-DaemonWords -Network 'testnet' -Data $dataDir -Place (New-OwnerPlace) -Log (Join-Path $work 'testnet.log')) `
        -Label 'testnet daemon on the regtest data directory' -Code 'config.marker.network'

    # 5. configuration file permissions (Windows access lists)
    if ($IsWindows) {
        $cfgFile = Join-Path $cfgDir 'shekyld-regtest.toml'
        Set-Content -LiteralPath $cfgFile -Value 'log-level = "warn"' -NoNewline
        $cfgData = Join-Path $work 'cfgdata'
        New-Item -ItemType Directory -Path $cfgData | Out-Null
        $cfgPlace = New-OwnerPlace
        $cfgRun = Start-Shekyld -Words (Get-DaemonWords -Network 'regtest' -Data $cfgData -Place $cfgPlace -Log (Join-Path $cfgData 'shekyld.log') -Extra @('--config-file', $cfgFile)) -Label 'config-accepted'
        $running.Add($cfgRun.Proc)
        Wait-DaemonStatus -Proc $cfgRun.Proc -Place $cfgPlace -TimeoutSeconds $StartTimeoutSeconds -Label 'daemon with a config file in a private directory'
        Stop-OverRpc -Proc $cfgRun.Proc -Place $cfgPlace -Label 'daemon with a config file'
        # Grant BUILTIN\Users write on the directory (S-1-5-32-545, by SID so
        # the runner's locale cannot rename it away).
        $icacls = & icacls $cfgDir /grant '*S-1-5-32-545:(OI)(CI)W' 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "icacls could not grant Users write on '$cfgDir': $icacls"
        }
        Assert-Refused -Words (Get-DaemonWords -Network 'regtest' -Data (Join-Path $work 'cfgdata2') -Place (New-OwnerPlace) -Log (Join-Path $work 'cfg2.log') -Extra @('--config-file', $cfgFile)) `
            -Label 'daemon with a config file whose directory grants Users write' -Code 'config.file.permissions'
    } else {
        Write-Host 'configuration-file access-list case: not run (Windows access lists only)'
    }

    # 6. Ctrl-Break: the console event the one stop path takes (§5.2)
    if ($IsWindows) {
        if ($attached -lt 1) {
            throw 'the Ctrl-Break case needs a console on the runner, and this process has none attached'
        }
        $brkData = Join-Path $work 'brkdata'
        New-Item -ItemType Directory -Path $brkData | Out-Null
        $brkPlace = New-OwnerPlace
        $brkLog = Join-Path $brkData 'shekyld.log'
        $brkLabel = 'daemon in its own process group'
        $brk = Start-ShekyldInNewGroup -Words (Get-DaemonWords -Network 'regtest' -Data $brkData -Place $brkPlace -Log $brkLog)
        $running.Add($brk)
        Wait-DaemonStatus -Proc $brk -Place $brkPlace -TimeoutSeconds $StartTimeoutSeconds -Label $brkLabel
        Stop-ByCtrlBreak -Proc $brk -Data $brkData -Log $brkLog -Network 'regtest' -Label $brkLabel
    } else {
        Write-Host 'Ctrl-Break case: not run (a Windows console event)'
    }
} catch {
    $failure = $_
}

$teardownErrors = [System.Collections.Generic.List[string]]::new()
foreach ($p in $running) {
    try {
        if (-not $p.HasExited) {
            $p.Kill($true)
        }
        if (-not $p.WaitForExit(10000)) {
            $teardownErrors.Add("a daemon (pid $($p.Id)) was still running 10 s after it was killed")
        }
    } catch {
        if (-not $p.HasExited) {
            $teardownErrors.Add("could not stop a daemon (pid $($p.Id)): $($_.Exception.Message)")
        }
    }
}
if ($failure) {
    foreach ($f in Get-ChildItem -LiteralPath $work -Recurse -Include '*.log', '*.err' -File -ErrorAction SilentlyContinue) {
        Write-Host "--- last 40 lines of $($f.FullName) ---"
        Get-Content -LiteralPath $f.FullName -Tail 40 | Write-Host
    }
}
# Remove the work directory. Windows can hold a file handle briefly after a
# process exits, so a failed removal is retried before it counts.
$removeError = $null
for ($i = 0; $i -lt 10 -and (Test-Path -LiteralPath $work); $i++) {
    try {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction Stop
    } catch {
        $removeError = $_
        Start-Sleep -Milliseconds 500
    }
}
if (Test-Path -LiteralPath $work) {
    $teardownErrors.Add("could not remove the work directory '$work': $($removeError.Exception.Message)")
}
if ($failure) {
    foreach ($e in $teardownErrors) { Write-Warning "teardown: $e" }
    throw $failure
}
if ($teardownErrors.Count -gt 0) {
    throw ("teardown: " + ($teardownErrors -join '; '))
}
$cases = if ($IsWindows) { 'boot, lock, stop, store, marker, other-network refusal, config-file access list, Ctrl-Break stop' } else { 'boot, lock, stop, store, marker, other-network refusal' }
Write-Host "daemon smoke: $cases all asserted"
