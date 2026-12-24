# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
#
# The paced part of sndroom3.py over a Windows AF_UNIX stream pair (.NET UnixDomainSocketEndPoint).
# Run as: pwsh -NoProfile -File unix_room.ps1   (pwsh 7 on .NET; Windows PowerShell 5.1 cannot run it)
# The run recorded in room-unix-windows.txt named its socket directory outright; this copy takes
# the account's temporary directory. Nothing else differs.
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System; using System.Threading; using System.Diagnostics;
public static class Mono { static Stopwatch sw = Stopwatch.StartNew(); public static double Now() { return sw.Elapsed.TotalSeconds; } }
'@
$dir = Join-Path ([IO.Path]::GetTempPath()) 'unix-room'
New-Item -ItemType Directory -Force $dir | Out-Null
$path = Join-Path $dir 's'
if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force }
$AF = [System.Net.Sockets.AddressFamily]::Unix
$ST = [System.Net.Sockets.SocketType]::Stream
$PT = [System.Net.Sockets.ProtocolType]::Unspecified
$ep = [System.Net.Sockets.UnixDomainSocketEndPoint]::new($path)
"{0} {1} pwsh {2} .NET {3} AF_UNIX" -f [Environment]::OSVersion.VersionString, $env:PROCESSOR_ARCHITECTURE, $PSVersionTable.PSVersion, [Environment]::Version
"start {0:yyyy-MM-ddTHH:mm:ssZ}" -f [DateTime]::UtcNow
$lst = [System.Net.Sockets.Socket]::new($AF, $ST, $PT)
$lst.Bind($ep); $lst.Listen(1)
$cli = [System.Net.Sockets.Socket]::new($AF, $ST, $PT)
$cli.Connect($ep)
$srv = $lst.Accept()
try { $srv.SendBufferSize = 65536; $setNote = 'set ok' } catch { $setNote = "set FAILED: $($_.Exception.Message)" }
$srv.Blocking = $false
$lst.Close()
"unix, a peer reading at the slowest pace served:"
"  sender SO_SNDBUF=$($srv.SendBufferSize) ($setNote); peer SO_RCVBUF=$($cli.ReceiveBufferSize)"
$block = [byte[]]::new(65536); for ($i = 0; $i -lt $block.Length; $i++) { $block[$i] = 0x66 }
function Push-Room {
  $total = 0
  while ($true) {
    $err = [System.Net.Sockets.SocketError]::Success
    $n = $srv.Send($block, 0, $block.Length, [System.Net.Sockets.SocketFlags]::None, [ref]$err)
    if ($err -eq [System.Net.Sockets.SocketError]::WouldBlock) { return $total }
    if ($err -ne [System.Net.Sockets.SocketError]::Success) { throw "send error $err" }
    $total += $n
  }
}
# fill
$filled = 0; $quiet = [Mono]::Now()
while ([Mono]::Now() - $quiet -lt 0.2) { $n = Push-Room; if ($n) { $filled += $n; $quiet = [Mono]::Now() } else { Start-Sleep -Milliseconds 10 } }
"  fill accepted $filled"
$cli.ReceiveTimeout = 500
$buf = [byte[]]::new(500)
$seconds = 240
$start = $last = [Mono]::Now()
$longest = 0.0; $wakes = 0; $sent = 0; $read = 0; $nxt = $start
while ([Mono]::Now() - $start -lt $seconds) {
  $nxt += 0.1
  try { $read += $cli.Receive($buf) } catch [System.Net.Sockets.SocketException] { if ($_.Exception.SocketErrorCode -ne 'TimedOut') { throw } }
  $wait = [Math]::Max(0.0, $nxt - [Mono]::Now())
  if ($srv.Poll([int]($wait * 1e6), [System.Net.Sockets.SelectMode]::SelectWrite)) {
    $n = Push-Room
    if ($n) { $now = [Mono]::Now(); $longest = [Math]::Max($longest, $now - $last); $last = $now; $wakes++; $sent += $n }
  }
  $rest = $nxt - [Mono]::Now()
  if ($rest -gt 0) { Start-Sleep -Milliseconds ([int]($rest * 1000)) }
}
$longest = [Math]::Max($longest, [Mono]::Now() - $last)
"  {0} s at 5,000 B/s: the peer read {1}; the sender was given room {2} times and sent {3}; longest stretch with no room {4:N1} s (the stall bound is 30 s)" -f $seconds, $read, $wakes, $sent, $longest
$srv.Close(); $cli.Close()
Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
"end {0:yyyy-MM-ddTHH:mm:ssZ}" -f [DateTime]::UtcNow
