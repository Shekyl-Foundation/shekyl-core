- **Proposed, not built: the node tells a waiting caller that it is still
  there.** A caller cannot tell a node that is working on a long call from
  one that has died, so only the channel's one-hour idle ends such a wait.
  `RPC_CHANNEL.md` §10 `RT-O38` proposes a small fixed-size record the node
  sends while any call runs, with three questions open: how often, how the
  two sides agree on it, and whether it carries a count.
