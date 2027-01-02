| Option | Kind | Default | Where | Runtime | Description |
|--------|------|---------|-------|---------|-------------|
| `help` | switch | — | command line | no | Print the options and exit. |
| `version` | switch | — | command line | no | Print the version and the operating system, and exit. |
| `network` | `mainnet` / `testnet` / `stagenet` / `regtest` | `mainnet` | command line | no | The network the staking service serves: mainnet, testnet, stagenet or regtest. Chooses the configuration file and the data directory. |
| `config-file` | absolute path | /etc/shekyl/shekyl-stakerd-\<network>.toml on Linux, FreeBSD and macOS; on Windows, shekyl-stakerd-\<network>.toml in the data directory | command line | no | The configuration file. A missing file at the default path means the defaults; a missing file at a named path is refused. |
| `config-verify` | switch | — | command line | no | Check the configuration and the data directory as a start would, print the effective configuration, and exit. Creates, binds and connects to nothing. |
| `rpc-key-file` | absolute path | rpc-shekyl-stakerd-\<network>.key in the data directory | both | no | The custody half's channel key, the one identity it dials with, readable by its account alone (make it with rpc-key-create). |
| `rpc-key-create` | switch | — | command line | no | Make the custody half's key at rpc-key-file, readable by this account alone, print its fingerprint, and exit. Refused if a key is there. |
| `rpc-key-show` | switch | — | command line | no | Print the custody half's fingerprint and exit. |
| `log-file` | absolute path | shekyl-stakerd-\<network>.log in the data directory | both | no | The log file. |
| `log-level` | `error` / `warn` / `info` / `debug` / `trace` | `warn` | both | no | The log level: error, warn, info, debug or trace. |
| `log-category` | map to `error` / `warn` / `info` / `debug` / `trace` | `none` | both | no | A log level for one subsystem, as subsystem=level; `none` is no overrides. |
| `log-size-max` | bytes, such as `512MiB` (at least 1) | `1GiB` | both | no | The disk the log may use, live file and archives together. |
