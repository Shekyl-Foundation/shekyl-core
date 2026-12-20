- **A wallet that asks its node for a discarded shard gets an answer before
  its connection closes.** The node tries two holders for a shard instead of
  three, and moves to the next when one stalls instead of dialling it again,
  so a `shard_show` ends inside 58 minutes. When no holder served the shard
  the wallet asks again later, and the node draws its holders anew.
- **A wallet's `shard_show` has a fetch slot of its own.** Shard views can
  no longer take both of the node's slots and turn it away. Views run one at
  a time.
