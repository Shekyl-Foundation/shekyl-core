| Option | Kind | Default | Where | Runtime | Description |
|--------|------|---------|-------|---------|-------------|
| `help` | switch | — | command line | no | Print the options and exit. |
| `version` | switch | — | command line | no | Print the version and the operating system, and exit. |
| `rpc-key-create` | switch | — | command line | no | Make this tunnel's key at rpc-key-file, readable by this account alone, print its fingerprint for the node's operator to enroll, and exit. Refused if a key is there. |
| `rpc-key-show` | switch | — | command line | no | Print this tunnel's fingerprint and exit. |
| `config-verify` | switch | — | command line | no | Check the configuration and the key as a start would, print the effective configuration, and exit. Creates nothing, binds nothing and connects to nothing. Not with service, which checks them at each start. |
| `network` | `mainnet` / `testnet` / `stagenet` / `regtest` | `mainnet` | command line | no | The node's network: mainnet, testnet, stagenet or regtest. Chooses the configuration file. |
| `service` | switch | — | command line | no | Run as this computer's tunnel service: the key, the configuration and the log are in the service's own directory. Windows only, where the service manager alone starts it: the installed service's command line carries it. |
| `config-file` | absolute path | this account's root and shekyl-rpc-tunnel-\<network>.toml; with service, the service's directory | command line | no | The configuration file. A missing file at the default path means the defaults; a missing file at a named path is refused. |
| `daemon-endpoint` | IP endpoint or v3 onion with a port | — | both | no | The node's channel listener: an IP address and a port, or an onion and a port (reached through daemon-socks). Required. |
| `daemon-socks` | IP endpoint (`address:port`) | — | both | no | A SOCKS5 proxy to reach the node through; the proxy resolves its name. Required for an onion. |
| `daemon-bundle-file` | absolute path | — | both | no | The node's public bundle, the file the node's operator exports for this network. Required. |
| `rpc-key-file` | absolute path | this account's root and rpc-shekyl-rpc-tunnel-\<network>.key; with service, the service's directory | both | no | This tunnel's channel key, readable by this account alone (make it with rpc-key-create). |
| `rpc-grant` | list of `health` / `status` / `chain` / `pool` / `peers` / `submit` / `mining-work` / `mining-control` / `bans` / `node` / `config` / `enroll` / `view` / `wallet` / `miner` / `admin` (`none` for empty) | `view` | both | no | The grants the tunnel's sessions ask for, as grant and preset words, the option repeated. The node clamps it to this tunnel's ceiling; the tunnel reports what it received. |
| `listen` | IP endpoint (`address:port`) | — | both | no | The local listener consumers reach the node through: a loopback address and a port, never a wildcard (RT-14). One of listen, listen-socket-file and listen-pipe is required. |
| `listen-socket-file` | absolute path | — | both | no | A socket for local consumers, in a directory only this account can enter, in place of listen. Not on Windows. |
| `listen-pipe` | switch | — | both | no | A named pipe for the accounts listen-pipe-account lists, \\.\pipe\shekyl-rpc-tunnel-\<network>, in place of listen. Windows refuses any other account, and any other computer, when it opens the pipe. Windows only. |
| `listen-pipe-account` | list of Windows account (`COMPUTER\user`) (`none` for empty) | — | both | no | An account that may open the pipe, by its whole name: COMPUTER\user, DOMAIN\user or NT SERVICE\name; the option repeated. A group's name admits its members. Required with listen-pipe. |
| `log-file` | absolute path | this account's root, logs/shekyl-rpc-tunnel-\<network>.log; with service, shekyl-rpc-tunnel-\<network>.log in the service's directory | both | no | The log file. |
| `log-level` | `error` / `warn` / `info` / `debug` / `trace` | `warn` | both | no | The log level: error, warn, info, debug or trace. |
| `log-category` | map to `error` / `warn` / `info` / `debug` / `trace` | `none` | both | no | A log level for one subsystem, as subsystem=level; `none` is no overrides. |
| `log-size-max` | bytes, such as `512MiB` (at least 1) | `1GiB` | both | no | The disk the log may use, live file and archives together. |
