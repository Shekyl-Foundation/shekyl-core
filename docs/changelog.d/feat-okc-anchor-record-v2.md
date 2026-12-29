- **An address's ek-binding tag is framed under the network's name.** The
  16-byte tag that ties an address's classical segment to its ML-KEM key is
  now `frame("shekyl/ek-bind-v2", name_id, [ml_kem_ek])`, so a segment moved
  under another network's prefixes fails its tag as well as its prefix.
  Every address string changes; addresses from an earlier build are refused.
  (`PQ_OUTPUT_KEY_CUSTODY.md` §12, OKC-Q1 slice 2.)
- **An address carries its account's claim anchor.** The classical segment
  gains a 32-byte `claim_anchor` after the message-signing key, in place at
  version `0x01` (145 bytes alone, 161 with the tag), and the multisig
  address's payload carries the group's anchor after `Y_group`, in place at
  version `0x02`. A member file whose address's group anchor is not the frame
  of its members' anchors is refused. An address in the layout before the
  anchor is refused as from an earlier Shekyl version, and one of another
  network as of the wrong network. (`PQ_OUTPUT_KEY_CUSTODY.md` §12.1, §12.3.)
- **A refused address says what to do about it.** Every refusal of an
  address string has one of eight classes: earlier version, another
  network, damaged, spliced, display-only, a later version, a prefix
  that is no Shekyl network's, or a whole address written in capitals
  (mixed case is damaged). The wallet RPC answers each with its own
  code, -29135 to -29142, on `build_pending_tx`, the transaction and
  reserve proofs and `verify_message`; `-29100 INVALID_RECIPIENT` stays
  for a request that cannot be paid for another reason. The wallet RPC
  contract is 0.63.0. (`INPUT_GRAMMAR.md` §16.15, IG-Q140.)
- **A persona's and a slot's exit destinations carry their claim anchors.**
  The persona's payment destination holds the persona destination's anchor
  and the exit destination holds the exit keys' anchor, so neither is made
  without the anchor an output paid to it binds. The wallet's open reads a
  slot's anchors from its cache, or derives them, before it derives that
  slot's persona bundle. The staking service's custody block carries both
  anchors under its seal, at layout version 3; a version-2 block is refused,
  and the wallet hands the persona over again. (`PQ_OUTPUT_KEY_CUSTODY.md`
  §12.4.)
- **An output's leaf record binds its recipient's claim anchor and its
  amount.** The record half of the published leaf entry is now
  `cSHAKE256("shekyl/pqc-leaf-record-v2", pk ‖ anchor ‖ amount ‖ r_h)`, the
  anchor being the one the paid address carries (a persona's or a slot's
  exit destination's for a staking payment, the group's for a group
  output). The leaf point, which a spend signs for, is unchanged. Every
  scanner derives the record over its key set's anchor, and a group member
  over the group's. The wallet's open derives, or reads from its cache, the
  exit anchor of every slot its release watch covers: a new wallet's first
  open pays about 830 ms a slot for this on the floor device, and later
  opens only for a slot newly reached. (`PQ_OUTPUT_KEY_CUSTODY.md` §12.4,
  §12.10; `FCMP_SPEND_LINKABILITY.md` §6.2.)
- **An output whose record alone is wrong is the wallet's, and marked to
  be moved.** The scan compares an output's published leaf point and its
  record apart. A missing entry or another point is kept and never spent,
  as before; another record beside the wallet's own point is now owned,
  spendable and counted in the balance, and its ledger row is marked to be
  moved, for every key set the wallet scans and for a group's coins. A
  slot's exit outputs carry the same mark in place of their own flag.
  Wallet and group ledger files written by an earlier build are refused
  and restored from their seed (`LEDGER_BLOCK_VERSION` 20,
  `WALLET_LEDGER_FORMAT_VERSION` 38, `GROUP_LEDGER_BLOCK_VERSION` 3,
  `GROUP_WALLET_LEDGER_FORMAT_VERSION` 3). (`PQ_OUTPUT_KEY_CUSTODY.md`
  §12.5.)
- **A persona's id is framed under the network's name.** The id is now
  `frame("shekyl/archival-p-id-v2", name_id, [hybrid_sign_pk])`, so one
  key gives a different id on every network. The validator checks a bond
  post's and an emission's id once the transaction is bound to its network,
  before anything is stored or counted under the id, and before pool
  admission or relay; a transaction wrong there and in a rule of its own
  bytes is named by the second. Every persona id moves. The wallet's staking
  block, persona scan state, pending-post block and staking endings file
  written by an earlier build are refused and rebuilt (`STAKING_BLOCK_VERSION`
  6, `PSCAN_STATE_VERSION` 15, `PENDING_POST_VERSION` 26,
  `STAKING_OUTCOMES_VERSION` 2). (`ARCHIVAL_FIREWALL_GATE6.md` §9.5,
  `CONSENSUS_RULE_CENSUS.md` CEN-J11, CEN-J20.)
- **Every network's genesis is made again on re-issued recipients.** Each
  recipient's address is re-derived from the seed its custodian holds, so
  it carries the account's claim anchor; the keys and the allocation are
  unchanged. `geblock rederive` re-derives a network's recipients file
  from its custody files, matching each file to the row it was issued for.
  Every genesis, network id and wire prefix moves, so testnet and stagenet
  start a new chain. Mainnet's genesis stays provisional until each
  custodian confirms their address at the ceremony.
  (`NETWORK_IDENTITY.md` NI-R11, `GENESIS_ALLOCATIONS.md`.)
