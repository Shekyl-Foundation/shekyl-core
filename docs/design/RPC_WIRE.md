# RPC wire — the daemon RPC's contract (RW)

**Status:** LIVING CONTRACT — the daemon RPC wire's contract of record, last verified 2026-11-12 at `34255a8945`, where the daemon serves it at `CORE_RPC_VERSION` 4.0 (*The wire at 4.0*). RW-Q2…RW-Q7 ruled 2026-10-17; RW-Q1, RW-Q8, RW-Q9 and RW-Q10 ruled 2026-10-18 (Rick); each question carries its ruling in its own line. It carries the KV cutover's decisions still in force, with their IDs (*Carried decisions*). The name census (RW-Q1, RW-Q6, RW-Q10) is `INPUT_GRAMMAR.md` Part C, ruled 2026-10-19, and Part F, ruled 2026-11-10. `daemon_status`'s typed parts and their rules stay in [`DAEMON_RPC_KV_GET_INFO.md`](DAEMON_RPC_KV_GET_INFO.md) until this document absorbs them. Family `RW-` (`RW-Q`, `RW-F`), registered in `IMPLEMENTATION_INDEX.md`.
**Origin:** the daemon RPC KV lane's retirement, ruled by Rick 2026-10-17:
1. Retire the KV lane as a migration program; restructure what nobody else owns.
2. RPC method names join the input-grammar glossary (`INPUT_GRAMMAR.md` §1 "brought in by ruling").
3. One call form; epee leaves the RPC wire with the rest of the C++.
4. Bans and `stop_daemon` fold into DRS-X PR 3b, so the flip deletes the C++ RPC server whole.
5. The console moves to `shekyl-cli` as an RPC-lane slice (R8).

**Ground of the findings:** `dev` `0be5ead54` (RW-F1…RW-F3); the contract is verified at the Status line's commit.

## RW-Q1 — What a method name is — RULED 2026-10-18

- **Problem.** Today's names are Monero's:
  - a `get_` verb on every read;
  - C++ handler names leaked onto the wire (`on_get_block_hash`);
  - 13 alias spellings: nine on JSON-RPC (`getblock`, `submitblock`, …) and four REST paths (`/getinfo`, `/getblocks_by_height.bin`, …), RW-F2;
  - four methods for one fact (block headers by height, by hash, last, range).

  The console word and the method behind it are two vocabularies (`chain height` vs `get_block_count`).
- **Ruling.** A method name is a command path under IG-3 as ruled (`INPUT_GRAMMAR.md`), `_`-joined on the wire (RW-Q9).
  - `get` is never a term. A state change ends in a verb.
  - A read ends in a view noun, which takes no selector, or in one of two read verbs: `show` (one item, by a typed selector) or `list` (a bounded list).
  - One method per reply type: `block header show`, with the selector `{"height": n}`, `{"hash": h}` or `"tip"`; `block header list`; `block show`; `block list` (bounded heights, replacing `get_blocks_by_height.bin` and its REST alias, RW-Q5).
  - Where a console word exists (`INPUT_GRAMMAR.md` §13), the method takes its path.

## RW-Q2 — The envelope — RULED 2026-10-17

- **Problem.**
  - The parser tolerates a missing `jsonrpc`, and decodes a missing `id` as `null` (`types.rs`, `JsonRpcRequest`).
  - Two methods take positional arrays (`on_get_block_hash`, `submit_block`).
  - REST paths answer with their own envelope and their own HTTP status.
  - Batches are already refused by the parse.
- **Ruling.** The envelope is strict JSON-RPC 2.0:
  - `"jsonrpc": "2.0"` required.
  - A non-null `id` required: no notifications, so every call is answered.
  - `params` is a named object only.
  - One request per message, on one path.
  - HTTP status describes the transport only.

  Every tolerance is a second way to say the same thing (IG-5, applied to the wire), and a notification is a call whose failure nobody hears.

## RW-Q3 — Errors — RULED 2026-10-17

- **Problem.** A failure reaches a client three ways:
  - a `status` string inside a successful reply. 20 reply fields carry one (RW-F3), and `shekyl-cli` matches free text such as `"Already mining"` (`rust/shekyl-cli/src/daemon.rs`);
  - JSON-RPC codes inherited from Monero (`-1` … `-25`);
  - REST error envelopes.

  Only `option_set`'s `-26` carries typed diagnostics (#1088).
- **Ruling.** A failure is only ever the JSON-RPC error object:
  - `status` leaves every reply.
  - A closed code registry lives in `shekyl-rpc-types`.
  - The numeric code is a class a client branches on: bad params, refused by the method, outside the grant, over a resource bound, not ready, store fault, internal.
  - `data` carries IG-11's typed diagnostic: a stable dotted code, its parameters, and one English renderer.

  A state a reply legitimately describes stays data (`offline` on `get_info`, 3.56); a method that cannot answer refuses. Grant refusal (RT-W10) and resource refusal (`RPC_CHANNEL.md` §6.3) are two classes in this registry, so §6.2's second refusal shape ("HTTP 403 on REST") retires.

## RW-Q4 — One encoding per value kind — RULED 2026-10-17

- **Problem.**
  - An amount is a JSON number in block headers (`reward`) but a decimal string on `get_info` (FOLLOWUPS row).
  - 61 `skip_serializing_if` sites inherit epee's omissions (RW-F3), including an empty list dropped from the document (RK-3b).
  - `#[serde(default)]` lets an omitted field read as zero (FOLLOWUPS row).
  - Whether a field is a count or a height still differs by field (`HEIGHT_SEMANTICS.md`).
- **Ruling.** Every wire value takes exactly one encoding per kind. Where a wire kind is also a grammar kind (`hash`, `bytes`), the syntax is IG-6's. The wire amount is its own kind: atomic units, where IG-6's `amount` is the decimal SKL an operator types.
  - amount → decimal atomic units (`AtomicUnitsString`);
  - 128-bit quantity → `HexU128`;
  - hash → `HashHex`;
  - height vs count named in the field, per `HEIGHT_SEMANTICS.md`;
  - RK-D23's three states everywhere: absent means withheld by grant, `null` means no answer, `0` is a value;
  - a field the request didn't select is not in the reply's shape; absence by grant is Hidden (amended by Rick, 2026-11-12, at 4.1: a switch such as `pow` or `prune` selects fields, and the schema marks them `Asked { switch }`);
  - an empty list is `[]`;
  - no `serde(default)` on any reply field.
- **Bodies — RULED 2026-10-18.** IG-6 gains `bytes` (base64, RFC 4648 §4, padded) for block and transaction bodies; hex remains the hash kind only. Bodies are what a wallet scanning a remote daemon over Tor pulls in bulk: hex doubles them, base64 costs 4/3. The glossary term `hex` is replaced by `body` ("a block's or transaction's serialized bytes, kind `bytes`"); `INPUT_GRAMMAR.md` §12.3 is `tx show <id> --body` and `tx decode <body>`, and §13's `print_tx` row follows.

## RW-Q5 — The two `.bin` methods — RULED 2026-10-17

- **Problem.** Epee leaves the RPC wire (ruled). Two methods still use it.
  - **`get_o_indexes.bin`.**
    - Its one consumer asks once per block, for the coinbase, to learn the block's first global output index (`block_fetch.rs:28–34`, `:494–519`).
    - The wallet avoids per-output asks because they leak which outputs it owns.
    - So a by-txid output-index method leaks by construction, and is kept alive to answer a fact every block carries.
  - **`get_blocks_by_height.bin`.** It has two consumers: the engine's timing rig (`daemon_observability.rs:21`, `:80`), and `shekyl-chain-ingest`'s fetch (`fetch.rs:45`), the corpus builder behind `shekyl-chain-replay` and the chain-ingest file source that `INPUT_GRAMMAR.md` IG-Q26 names as offline bootstrap's successor (RW-F1). It also answers a second REST spelling, `/getblocks_by_height.bin` (`server.rs:267`, RW-F2). The FOLLOWUPS attestation-witness sidecar row concerns this method.
- **Ruling.**
  - The first output index becomes a field of the block reply, and the by-txid method is deleted. The field is the same for every caller, so it says nothing about who is asking.
  - The block view takes a bounded list of heights (`block list`, RW-Q1; resource policy §6.3), replacing `get_blocks_by_height.bin` and its REST alias, with the sidecar row re-homed to the block reply's shape, and both consumers moved to it in the same PR.

  The safest query is the one that does not exist.

## RW-Q6 — The version read — RULED 2026-10-17

- **Problem.**
  - RK-D25 freezes `get_version`'s `version` field (the key, a JSON integer, `(major << 16) | minor`) so that a client can always report "this daemon is newer".
  - It freezes the field, not the method's name.
  - If the method is renamed at 4.0, an older client gets "method not found", which is exactly the undiagnosable skew RK-D25 exists to prevent.
- **Ruling.** The version read is named once, `version` (already a glossary subject), and the freeze extends to the method's name and its empty params from the ruling on. Every release before genesis wipes, so freezing from now costs one rename. Part C states that `version` is callable at every grant and that only its `version` field is frozen in the reply (RW-Q8).

## RW-Q7 — One method table — RULED 2026-10-17

- **Problem.** A method's facts live in several places:
  - the dispatch match (`native_method_for`, `json_rpc.rs:207`);
  - `RESTRICTED_METHODS` (`:49`) and its spec test;
  - `RPC_CHANNEL.md` §6.1's grant table, as prose;
  - the route list in `server.rs`;
  - each client's own constants. `shekyl-cli`'s daemon client used to post through ureq and decode its own reply types (`rust/shekyl-cli/src/daemon.rs`); that client now decodes `shekyl-rpc-types` (R8, 2026-11-03) and posts on the owner's leg or an enrolled channel (RT-W12). The wallet session's HTTP agent is the transport's `wallet_http`; ureq left the CLI with RT-W12 step 1.

  RK-D6 asked for one list, and the FOLLOWUPS dual-list row is still open.
- **Ruling.** There is one method table in `shekyl-rpc-types`.
  - Each row: the grammar path (the method name is the path joined with `_`, RW-Q9; the console word, if the method has one, is the same path), request type, reply type, grant (or host-only, or armed lever), resource bound.
  - `INPUT_GRAMMAR.md` §13's method rows are generated from the table, so each name has one home (IG-15); words with no method (`help`) stay in `shekyl-cli`'s own table (IG-9). The IG-3 walk covers method names; a new term is a glossary row ruled like any other.
  - Dispatch, the grant check, the generated docs and every client's call are built from it.
  - A gate checks that every served method is a row and every row is served (the IG-9 pattern).

  It carries RK-D6 (restricted-mode policy single-sourced in Rust: the table's grant column is the policy), closes the FOLLOWUPS dual-list row, gives RT-W10 its grant table as data, and makes the rename a one-table edit.

## RW-Q8 — Sequencing — RULED 2026-10-18

- **Problem.**
  - PR 3b writes about 15 new request and reply types soon.
  - RT-P5 has not run, and it derives RT-O6's padding classes from per-method HTTP message sizes (`RPC_CHANNEL.md:2042`).
  - RT-W10's grant table is keyed by method name.
- **Ruling.** The round lands in two halves.
  - **Conventions** (Q2–Q5, Q7), ruled 2026-10-17; PR 3b is built to them.
  - **The name table** (Q1, Q6, Q10) is drafted with a census of every served method, its parameters and its reply fields, as `INPUT_GRAMMAR.md` Part C: the glossary rows and the walk are the grammar's, and it is ruled before the rename. Part C also states that `version` is callable at every grant and that only its `version` field is frozen in the reply. It lands in one rename PR after the flip, at `CORE_RPC_VERSION` 4.0, with every in-tree client changed in the same PR and the GUI repository's change paired with it.
  - RT-P5 measures after the rename, and its registration names the wire it measured.

  Renaming after the flip keeps DX-Q8's two-binary comparison free of a name map; ruling conventions before PR 3b means no type is written twice.

## RW-Q9 — The wire rendering of a path — RULED 2026-10-18

- **Problem.** `INPUT_GRAMMAR.md` IG-1 joined a name's segments with hyphens only, while RT-O23 joined `option set`'s terms with `_` on the wire (`option_set`), so no gate could check a method name.
- **Ruling.** IG-1 states the renderings of one path: words at the prompt; `-`-joined in option names and TOML keys; `_`-joined on the wire for method, parameter and reply-field names. No other spelling.

## RW-Q10 — Parameter and reply-field names — RULED 2026-10-18

- **Problem.** The grammar's scope is every identifier a person types or a script depends on (`INPUT_GRAMMAR.md` §1). A script depends on a method's parameter names and its reply's field names as much as on the method name.
- **Ruling.** Parameter and reply-field names are glossary paths rendered with `_` (RW-Q9) and join Part C's census. A field's name never encodes its kind or unit; height versus count is named per RW-Q4.

## The wire at 4.0 — as built (verified 2026-11-12 at `34255a8945`)

What the daemon serves at `CORE_RPC_VERSION` 4.0, the rename RW-Q8 sequenced, with 4.1's two changes (Rick, 2026-11-12) and 4.2's Tor status in the items they touch. Each item names the ruling it carries out.

- **Request-selected fields** (RW-Q4 as amended, 4.1). A reply field a request switch selects is present exactly when the request turned the switch on, and absent otherwise; the schema marks it `Asked { switch }` and the generated schema writes "when asked by" the switch. `pow` selects a header's proof-of-work hash, a hash and never `null`; a header asked for it that the daemon cannot supply is refused (IG-Q56). `prune` selects a transaction's skeleton entry: the pruned body and the txid's operands `prunable_hash`, `pqc_auth_hash` and `archival_size`; without it the entry is `{id, body}` with the whole body (IG-Q55). A client reads the switches its request turned on and refuses a reply that carries a field they did not select, or lacks one they did ([`schema/mod.rs`](../../rust/shekyl-rpc-types/src/schema/mod.rs) `conforms_presence`).

- **One route** (RW-Q1, RW-Q2). `POST /json_rpc` on both listeners; every other path is the shared 404 ([`server.rs`](../../rust/shekyl-daemon-rpc/src/server.rs)). There is no REST path, no alias and no `.bin` method (RW-Q5). Every answer is HTTP 200 carrying a `result` or an `error` ([`handlers/rpc.rs`](../../rust/shekyl-daemon-rpc/src/handlers/rpc.rs)).
- **The envelope** (RW-Q2). Strict JSON-RPC 2.0: `"jsonrpc": "2.0"`, a non-null `id`, a `method`, and `params` a named object or left out. A message that is not one such request (not JSON, a batch, not an object, a missing or `null` id, a wrong `jsonrpc`, positional params, an extra member) is class bad-params with the diagnostic `rpc.envelope`. Params that are not the method's request type, an unknown member included, are bad-params with `rpc.params`. A name with no row is JSON-RPC's method-not-found with `rpc.method`; it is not a class, because the call reached no method.
- **The method table** (RW-Q7). `wire::TABLE` in [`wire/mod.rs`](../../rust/shekyl-rpc-types/src/wire/mod.rs): 42 rows, each a type carrying its name (written once), its request, its reply, its policy (a grant, `authenticated`, host-only, or armed) and, off the wire, what a hang-up does to it (`RPC_CHANNEL.md` §6.3). Dispatch matches the row's `wire::Id` with no wildcard arm, so a row nothing serves does not compile; a client calls a method by its type (`Rpc::call::<M>`), so no method name is a string literal in a client. The table renders to [`docs/generated/rpc_wire_schema.tsv`](../generated/rpc_wire_schema.tsv) (`schema::render`), which a test holds equal to the table and the `INPUT_GRAMMAR.md` walk gate reads.
- **Errors** (RW-Q3). A failure is only the error object. Its `code` is one of seven classes ([`errors.rs`](../../rust/shekyl-rpc-types/src/errors.rs)): bad params `-32602`, refused by the method `-32001`, outside the grant `-32002`, over a resource bound `-32003`, not ready `-32004`, store fault `-32005`, internal `-32603`. Its `data` is one diagnostic: a dotted `code` whose first segment names what refused (`INPUT_GRAMMAR.md` IG-Q86), its named `parameter`s, and one English `message`. A diagnostic is never wider on the wire than its stated maximums (4.27; Rick, 2026-12-26): its code 64 bytes, its message 2048 (the error object's own `message` too), sixteen parameters, each name 64 bytes and each value 1024; past one, a text is cut on a character boundary and ends in `…`, and the map keeps its first entries by name. `DIAGNOSTIC_JSON_MAX` and `ERROR_OBJECT_JSON_MAX` in `errors.rs` are the widest a diagnostic and an error object are as JSON, for a reader that bounds a reply. `daemon_status`'s `revision` is at most 64 bytes (`REVISION_MAX`); the daemon refuses to build with a longer version. A configuration refusal's `data` is the list of its diagnostics (RT-O25). Each resource bound has its own code (IG-Q79's table, with `bound.shard` for IG-Q90). No reply carries `status`.
- **Kinds** (RW-Q4; [`kinds.rs`](../../rust/shekyl-rpc-types/src/kinds.rs)). An amount is decimal atomic units, a 128-bit quantity `HexU128`, a hash `HashHex`, and a block's or transaction's bytes base64 (padded). A height is the tip's ordinal, never a count (`INPUT_GRAMMAR.md` IG-Q45); a client that needs the count computes it. The three states hold everywhere: a field the caller's grant withholds is absent, `null` is no answer, `0` is a value; an empty list is `[]`; no reply field defaults.
- **Lists, shows and selectors.** A `list` reply has one slot per asked item, in the order asked (IG-Q53, IG-Q73): the item, `{"missing": null}`, `{"archived": {...}}` for a body discarded with its shard, or `null` where the item's source could not be asked. A `show` of a body answers the item or the archived state. A block selector is exactly one of `{"height": h}`, `{"hash": x}` or `{"tip": null}` (IG-Q94), beside the request's switches. A state with a payload is one key (IG-Q70).
- **The version read** (RW-Q6, RK-D25). `version` takes no params and is callable by every authenticated caller. Its `version` field is `(major << 16) | minor`: 262146 at 4.2. A client reads that field through [`identity.rs`](../../rust/shekyl-rpc-types/src/identity.rs) `daemon_rpc_version` before it decodes anything else, and refuses a daemon of another version.
- **Submission.** `tx_submit` takes `{"body": <bytes>}` and answers a verdict tagged by `verdict` (`INPUT_GRAMMAR.md` IG-Q86) whose rejection cause is one key (IG-Q76); the skew rules are `DAEMON_SUBMIT_VERDICT.md` §2.3's.
- **Grants** (`RPC_CHANNEL.md` §6.1, RK-D6). The table's policy column is the grant table as data. The owner's leg holds every grant and is the host's administrator; the view listener holds `chain`, `pool` and `health` (the `view` preset, RT-O33) and is not the host. `shard_fetch` is in `chain` (IG-Q91) under §6.3's shard-fetch permit. `daemon_status` follows §6.1 at 4.1: its base fields are `health`'s, liveness only; the chain's facts are a part shown to `chain` and `txpool_count` a part shown to `pool`. At 4.2 it carries the Tor status (`INPUT_GRAMMAR.md` §23): `hiding` is a base field, and `posture`, `origination`, `sync_connector`, `tor_quiet` and `tor` are a part shown to `status`, asked of the daemon's Tor supervisor only for a caller shown it.

## Findings at the ground

- **RW-F1 — a second consumer of `get_blocks_by_height.bin`.** `shekyl-chain-ingest`'s fetch (`fetch.rs:45`, `ROUTE`) builds corpora from it for `shekyl-chain-replay`; it is the chain-ingest file source IG-Q26 names as offline bootstrap's successor. RW-Q5's replacement serves it.
- **RW-F2 — the REST alias the first count left out.** `/getblocks_by_height.bin` (`server.rs:267`) answers beside `/get_blocks_by_height.bin`. With it the alias spellings are 13: nine on JSON-RPC (`getblockcount`, `on_getblockhash`, `getblockheaderbyheight`, `getblockheaderbyhash`, `getlastblockheader`, `getblockheadersrange`, `getblock`, `getblocktemplate`, `submitblock`) and four REST paths (`/getheight`, `/gettransactions`, `/getinfo`, `/getblocks_by_height.bin`). `on_get_block_hash` is not an alias: it is a C++ handler name leaked onto the wire, which RW-Q1's problem lists separately.
- **RW-F3 — the counts, measured.** At `0be5ead54`, `git grep -n 'pub status:' rust/shekyl-rpc-types rust/shekyl-daemon-rpc` finds 20 fields, and `git grep -c skip_serializing_if` over the same two crates finds 61 sites.

## Carried decisions

The KV cutover is retired (record: [`DAEMON_RPC_KV_CUTOVER.md`](../completed/DAEMON_RPC_KV_CUTOVER.md)). These of its decisions stay in force on the wire, with their IDs.

- **RK-D1 — Rust owns the wire types, once.** `shekyl-rpc-types` is the single definition of every daemon method's request and reply, consumed by `shekyl-daemon-rpc` (the server), `shekyl-rpc-client` (the wallet), `shekyl-cli` and the GUI. A client's own reply types are a duplicate: delete them, never synchronize them. `shekyl-cli`'s private daemon HTTP client and its reply types went with R8 (`RPC_CHANNEL.md` RT-W15, 2026-11-03): the daemon client decodes these types. One definition is the only one that cannot drift.
- **RK-D6 — restricted-mode policy is single-sourced in Rust.** Carried by RW-Q7's method table, whose grant column is the policy, and by RT-W10's grant table, which reads it.
- **RK-D7 — store-agnostic handlers.** Each family's facts arrive through a trait (`ChainFacts`, `InfoFacts`, `P2pFacts`, `ChainReadFacts`, …), so a handler and its tests do not know which store answers. The chain and info facts are `StoreFacts` over the Rust chain store (`rust/shekyl-daemon-rpc/src/store_facts.rs`). The FFI shims `FfiChainFacts` and `FfiInfoFacts` are deleted. `FfiP2pFacts` remains the sync half — connections, sync spans, and net stats — until CS-5. Handlers and tests do not change.
- **RK-D10 — a hash on this wire is `HashHex`.** 32 bytes, 64 lowercase hex characters: one wire-level type that validates the hex once, in the deserializer. It wraps raw bytes, not a domain newtype, because one block header carries hashes of four kinds; consumers name the kind at their edge (rule 118). A hash with no answer is `null` (RW-Q4's three states). A header's `pow` is a field its request selects: present exactly when the request asked for it with `pow`, and then a hash, never `null` (IG-Q56, 4.1).
- **RK-D23 — `0` is a value; no answer is `null`.** In Rust an absence is `Option`; on the wire it is `null`. With grants, a field the caller may not see is absent (RW-Q4's three states). A refused computation is a fault, not an absence: it is an error (RW-Q3).
- **RK-D25 — the version read is the one permanent part of the wire.** Frozen across every shape change, `CORE_RPC_VERSION` 4.0 included: the reply's key is `version`, and its value is the JSON integer `(major << 16) | minor`. RW-Q6 extends the freeze to the method's name (`version`) and its empty params. A client reads this one field through one function in `shekyl-rpc-types` before it decodes anything else, the only lenient reader of a daemon reply in the tree, because the check that diagnoses version skew has to survive the skew. A test pins that `{"version": N}` alone reads through the function.
- **The per-lock-domain rule.** A reply that reads the chain and the pool reads the store's MVCC snapshot and the pool's lock in turn, and never holds the pool lock across a store read. The race between the passes is named in the method's contract, not closed by nesting the locks. The rule is per lock-domain, not per reply. The C++ pool's nested lock is gone with `tx_memory_pool`.
