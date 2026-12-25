# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
#
# AF_UNIX stream listener for onion_unix_target_win.py: on each connection, read once (up to 4096 bytes),
# report what was read on stdout as "read <hex>", write BODY, close. Prints "ready" once listening.
param([Parameter(Mandatory)][string]$Path)
$ErrorActionPreference = 'Stop'
$body = [Text.Encoding]::ASCII.GetBytes(("served over the unix socket`n" * 40))
$AF = [System.Net.Sockets.AddressFamily]::Unix
$lst = [System.Net.Sockets.Socket]::new($AF, [System.Net.Sockets.SocketType]::Stream, [System.Net.Sockets.ProtocolType]::Unspecified)
$lst.Bind([System.Net.Sockets.UnixDomainSocketEndPoint]::new($Path))
$lst.Listen(8)
[Console]::Out.WriteLine("ready $($body.Length)"); [Console]::Out.Flush()
while ($true) {
  $c = $lst.Accept()
  try {
    $c.ReceiveTimeout = 10000; $c.SendTimeout = 10000
    $buf = [byte[]]::new(4096)
    $n = $c.Receive($buf)
    [Console]::Out.WriteLine("read " + [Convert]::ToHexString($buf, 0, $n)); [Console]::Out.Flush()
    [void]$c.Send($body)
    $c.Shutdown([System.Net.Sockets.SocketShutdown]::Send)
  } catch { [Console]::Out.WriteLine("conn error " + $_.Exception.Message); [Console]::Out.Flush() }
  finally { $c.Close() }
}
