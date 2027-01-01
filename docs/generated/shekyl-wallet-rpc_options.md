| Option | Kind | Default | Where | Runtime | Description |
|--------|------|---------|-------|---------|-------------|
| `help` | switch | — | command line | no | Print the options and exit. |
| `version` | switch | — | command line | no | Print the version and exit. |
| `config-verify` | switch | — | command line | no | Check the configuration as a start would, print the effective configuration, and exit. Creates nothing and binds nothing. |
| `network` | `mainnet` / `testnet` / `stagenet` / `regtest` | `mainnet` | command line | no | The network every wallet binds to: mainnet, testnet, stagenet or regtest. Chooses the configuration file. |
| `config-file` | absolute path | this account's root and shekyl-wallet-rpc-\<network>.toml | command line | no | The configuration file. A missing file at the default path means the defaults; a missing file at a named path is refused. |
| `wallet-dir` | absolute path | this account's root and wallets/\<network> | both | no | The directory of wallet files. |
| `wallet-file` | absolute path | — | both | no | The wallet to open at start, as the absolute path of its \<name>.wallet file. Its folder is the wallet directory. Set with wallet-password-file. A wallet or password file that is refused ends the start with status 4. |
| `wallet-password-file` | absolute path, or `stdin` | — | both | no | The password of wallet-file: a file only this account can read, or `stdin` for one line of standard input when it is not a terminal. Set with wallet-file. |
| `rpc-listen` | IP endpoint (`address:port`) | 127.0.0.1:29500, unless rpc-socket-file or rpc-pipe is set | both | no | A loopback IP address and port. For remote access, forward the local listener over your own encrypted transport. |
| `rpc-socket-file` | absolute path | — | both | no | A Unix socket to listen on in place of rpc-listen, in a directory only this account can enter. Not on Windows. |
| `rpc-pipe` | switch | — | both | no | Listen on this account's named pipe for the network, in place of rpc-listen. Only this account's sign-in session can open it, and one server per network can hold it. shekyl-cli reaches it with wallet-rpc-pipe. Windows only. |
| `rpc-username` | secret (file only, never shown) | — | file | no | The HTTP basic user clients must give. Set with rpc-password, or neither. |
| `rpc-password` | secret (file only, never shown) | — | file | no | The HTTP basic password clients must give. Set with rpc-username, or neither. |
| `daemon-bundle-file` | absolute path | — | both | no | The node's public bundle, the file the node's operator exports for this network. Required with daemon-endpoint. |
| `rpc-key-file` | absolute path | this account's root and rpc-client-\<network>.key | both | no | The owner-only account key, created on first channel use. |
| `daemon-endpoint` | IP endpoint or v3 onion with a port | — | both | no | The daemon on another computer: an IP address and a port, or an onion and a port (reached through daemon-socks). Unset is this computer's node. |
| `daemon-socks` | IP endpoint (`address:port`) | — | both | no | A SOCKS5 proxy to reach daemon-endpoint through; the proxy resolves its name. Required for an onion. |
| `log-file` | absolute path | — | both | no | A log file. Unset, the server logs to standard error and writes no file. |
| `log-level` | `error` / `warn` / `info` / `debug` / `trace` | `warn` | both | no | The log level: error, warn, info, debug or trace. |
| `log-category` | map to `error` / `warn` / `info` / `debug` / `trace` | `none` | both | no | A log level for one subsystem, as subsystem=level; `none` is no overrides. |
| `log-size-max` | bytes, such as `512MiB` (at least 1) | `1GiB` | both | no | The disk a named log file may use, live file and archives together. |
| `tor-file` | absolute path | — | both | no | The Tor binary a serving wallet runs. Unset, the bundled one is found; on FreeBSD, the system's /usr/local/bin/tor. Either way it must match the pinned build; on FreeBSD, which runs the system's tor, it is held to the system tor's check instead. |
<!-- development rows, live on the named networks only and not in --help: dev-settlement-epoch-blocks (regtest); dev-archival-reorg-depth (regtest) -->
