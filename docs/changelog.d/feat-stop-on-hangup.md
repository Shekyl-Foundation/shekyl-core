- **Cancelling a shard fetch stops it at the node.** A node now notices when
  a caller hangs up during a call. A `shard_show`, a `shard_fetch` or a
  `chain_coinbase_sum` whose caller has gone is dropped, and the fetch permit
  it held is free at once. Before, a cancelled fetch ran on at the node and
  every other client was refused `bound.shard` until it ended. Two callers
  fetching one shard still share the fetch, and it ends when the last of them
  leaves. Every other call finishes whether or not its caller stays: a
  submitted transaction or block is never half done. The wallet closes its
  same-machine connection when a call is cancelled, as it already did on a
  channel. A client that ends its sending side and then waits gets no answer
  from those three methods. `RPC_CHANNEL.md` §6.3.
- **A stopping node no longer waits for `dev_block_generate`.** The call
  answers `mine.stopping` when the node stops, where the stop used to wait for
  the height asked for.
