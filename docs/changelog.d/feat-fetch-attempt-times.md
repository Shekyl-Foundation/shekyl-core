- **The log shows how long each shard fetch attempt took.** With
  `log-category = { archival = "info" }`, every attempt writes one line as it
  ends: the time to reach the holder, to its first answer, to the end of the
  body, and in all. An attempt that succeeds is logged too, and so are the
  failed ones before it; until now only a fetch that failed outright was
  logged, without times. Nothing on the wire changes.
  `SHARD_VIEW_FETCH.md` `SV-D5`.
