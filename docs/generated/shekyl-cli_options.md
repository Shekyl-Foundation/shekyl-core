| Option | Kind | Default | Where | Runtime | Description |
|--------|------|---------|-------|---------|-------------|
| `help` | switch | — | command line | no | Print the options and exit. |
| `version` | switch | — | command line | no | Print the version and exit. |
| `config-verify` | switch | — | command line | no | Check the configuration as a start would, print the effective configuration, and exit. Creates nothing and connects to nothing. |
| `network` | `mainnet` / `testnet` / `stagenet` / `regtest` | `mainnet` | command line | no | The network: mainnet, testnet, stagenet or regtest. Leave it out for the default. Chooses the configuration file. |
| `config-file` | absolute path | this account's root and shekyl-cli-\<network>.toml | command line | no | The configuration file. A missing file at the default path means the defaults; a missing file at a named path is refused. |
| `wallet-dir` | absolute path | this account's root and wallets/\<network> | both | no | The directory of wallet files, for the wallet server this program hosts. |
| `wallet-file` | absolute path | — | both | no | The wallet to open at start, as the absolute path of its \<name>.wallet file. Its folder is the wallet directory. Not with wallet-rpc-endpoint, wallet-rpc-socket-file or wallet-rpc-pipe: that server's wallets are on its computer, so open one there by its name. |
| `daemon-endpoint` | IP endpoint or v3 onion with a port | — | both | no | The daemon on another computer: an IP address and a port, or an onion and a port (reached through daemon-socks). Unset is this computer's node. |
| `daemon-bundle-file` | absolute path | — | both | no | The node's public bundle, the file the node's operator exports for this network. Set, the enrollment words reach the node at daemon-endpoint over the channel, and daemon-endpoint is required. |
| `rpc-key-file` | absolute path | this account's root and rpc-client-\<network>.key | both | no | This client's channel key, readable by this account alone. |
| `wallet-rpc-endpoint` | IP endpoint or v3 onion with a port | — | both | no | An external shekyl-wallet-rpc to use instead of hosting one: an IP address and a port, or an onion and a port (reached through daemon-socks). |
| `wallet-rpc-socket-file` | absolute path | — | both | no | An external shekyl-wallet-rpc's Unix socket, in place of wallet-rpc-endpoint. Not on Windows. |
| `wallet-rpc-pipe` | switch | — | both | no | Use this account's shekyl-wallet-rpc for the network, the one started with rpc-pipe, in place of wallet-rpc-endpoint. Windows only. |
| `daemon-socks` | IP endpoint (`address:port`) | — | both | no | A SOCKS5 proxy for the connections to another computer; the proxy resolves names. Required for an onion. |
| `debug` | switch | — | both | no | Print the machine detail of a failure. |
| `wallet-password-file` | absolute path, or `stdin` | — | both | no | The wallet password: a file only this account can read, or `stdin` for one line of standard input. Required when standard input is not a terminal. |
| `json` | switch | — | command line | no | Print one JSON object per command. Seeds and passwords are never included. |
| `script-file` | absolute path | — | command line | no | Run the commands in this file as one session. `#` starts a comment. The first failure stops the file. |
| `log-file` | absolute path | — | both | no | A log file. Unset, logs go to standard error and no file is written. |
| `log-level` | `error` / `warn` / `info` / `debug` / `trace` | `warn` | both | no | The log level: error, warn, info, debug or trace. |
| `log-category` | map to `error` / `warn` / `info` / `debug` / `trace` | `none` | both | no | A log level for one subsystem, as subsystem=level; `none` is no overrides. |
| `log-size-max` | bytes, such as `512MiB` (at least 1) | `1GiB` | both | no | The disk a named log file may use, live file and archives together. |
| `tor-file` | absolute path | — | both | no | The Tor binary the wallet server this program hosts runs when it serves. Unset, the bundled one is found; on FreeBSD, the system's /usr/local/bin/tor. Either way it must match the pinned build; on FreeBSD, which runs the system's tor, it is held to the system tor's check instead. Not with wallet-rpc-endpoint, wallet-rpc-socket-file or wallet-rpc-pipe. |
