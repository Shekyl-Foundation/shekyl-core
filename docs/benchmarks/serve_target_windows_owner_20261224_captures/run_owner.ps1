# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
#
# Runs tcp_owner.py and plays the "process the listener did not launch": this PowerShell process
# (the listener's parent) connects to the listener's port and sends its own PID.
# Works in Windows PowerShell 5.1 and PowerShell 7.
param(
  [Parameter(Mandatory = $true)][string]$Out,
  [string]$Python = 'python.exe',
  [string]$Tor = ''
)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$portFile = Join-Path $here ("outside-port-" + $PID + ".txt")
if (Test-Path -LiteralPath $portFile) { Remove-Item -LiteralPath $portFile }
$list = @('-I', '-u', ('"' + (Join-Path $here 'tcp_owner.py') + '"'), '--out', ('"' + $Out + '"'), '--outside-port-file', ('"' + $portFile + '"'))
if ($Tor) { $list += @('--tor', ('"' + $Tor + '"')) }
$p = Start-Process -FilePath $Python -ArgumentList $list -PassThru -WindowStyle Hidden -WorkingDirectory $here
$deadline = (Get-Date).AddSeconds(300)
while (-not (Test-Path -LiteralPath $portFile) -and -not $p.HasExited -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 200 }
if (Test-Path -LiteralPath $portFile) {
  $port = [int](Get-Content -LiteralPath $portFile -Raw)
  $c = New-Object System.Net.Sockets.TcpClient
  $c.Connect('127.0.0.1', $port)
  $s = $c.GetStream()
  $b = [Text.Encoding]::ASCII.GetBytes("pid $PID`n")
  $s.Write($b, 0, $b.Length); $s.Flush()
  $s.ReadTimeout = 60000
  $buf = New-Object byte[] 16
  try { [void]$s.Read($buf, 0, 16) } catch { }
  $c.Close()
}
$p.WaitForExit()
Remove-Item -LiteralPath $portFile -ErrorAction SilentlyContinue
exit $p.ExitCode
