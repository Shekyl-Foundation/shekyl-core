- **An address's ek-binding tag is framed under the network's name.** The
  16-byte tag that ties an address's classical segment to its ML-KEM key is
  now `frame("shekyl/ek-bind-v2", name_id, [ml_kem_ek])`, so a segment moved
  under another network's prefixes fails its tag as well as its prefix.
  Every address string changes; addresses from an earlier build are refused.
  (`PQ_OUTPUT_KEY_CUSTODY.md` §12, OKC-Q1 slice 2.)
