# Shekyl Staker-Operator Guide

This guide is for operators who run an **archival staker** -- a bonded
participant (`P`) that posts collateral, holds shards, and answers
retention/liveness challenges in exchange for archival rewards. It is **not**
the ordinary-wallet guide; if you only send, receive, and hold, see the
[CLI User Guide](USER_GUIDE.md) (the [Staking](USER_GUIDE.md#staking) section
covers ordinary staking). This guide covers the parts of running a `P` that
the protocol **cannot** enforce for you -- the places where a normal,
set-and-forget operator can still strand capital or weaken their own privacy by
doing something that looks reasonable.

The design goal is dependability for everyone, not optimization for experts.
You should not need to think like a "financial wizard" to run a `P` safely. The
defaults are chosen to be safe; this guide explains the small number of actions
that are *footguns the protocol will not stop you from pulling*, and why.

> **Status (V3.0).** Some of the protections described here as "the wallet
> should warn you" are **wallet-side and not yet implemented** (tracked as V3.1
> wallet-conformance guards). Until they ship, the operator is the last line of
> defense, which is exactly why this guide exists. Each such item is marked
> **[operator-enforced until V3.1]**.

---

## Table of Contents

1. [Who this is for](#who-this-is-for)
2. [The three things to know before you bond](#the-three-things-to-know-before-you-bond)
3. [Footgun 1: the release-to-reallocate capital strand](#footgun-1-the-release-to-reallocate-capital-strand)
4. [Footgun 2: the shared-anchor funding tell](#footgun-2-the-shared-anchor-funding-tell)
5. [Operational security (opsec)](#operational-security-opsec)
6. [What "Reachable by challengers" tells you](#what-reachable-by-challengers-tells-you)
7. [Cold-start: the earliest operators carry the thinnest cover](#cold-start-the-earliest-operators-carry-the-thinnest-cover)
8. [What the protocol enforces vs. what you enforce](#what-the-protocol-enforces-vs-what-you-enforce)
9. [Further reading](#further-reading)

---

## Who this is for

You are running an archival `P` if you have posted (or intend to post) an
archival bond, hold shards, and expect to answer challenges over time. A `P` is
a **long-lived** participant by design: the bond commitment and release
cooldown all assume you set it up and keep it running, rather than
churning in and out. The safest way to run a `P` is the way most people will
naturally run one -- **set it up correctly once and leave it alone.** Low churn
is the safest operating regime; almost every way to hurt yourself below requires
*active, frequent* rebalancing that a set-and-forget operator never does.

---

## The three things to know before you bond

1. **Collateral is locked until you can Release, and a bond's shard set is
   fixed for its life.** Each shard you hold is backed by a flat
   `ARCHIVAL_BOND_FLOOR` of collateral, and **a bond never changes which
   shards it holds** — there is no add, no drop, no partial release. To hold
   a different set you post a **new** bond under a new persona and `Release`
   the old one. You cannot `Release` until the bond has gone
   **`RELEASE_COOLDOWN_EPOCHS = 2` settlement epochs (20,000 blocks)** without
   serving, and any slash for that last period of service has been settled.
   A bond that never served can be released without that wait. Until the wait
   is over, the collateral stays in the bond. When the `Release` is accepted,
   the collateral comes back in that same transaction. It is not locked again
   afterwards. The wait is deliberate: it stops an operator from dropping an
   obligation and walking away with the collateral before a missed challenge
   can be settled. Plan around it
   (see [Footgun 1](#footgun-1-the-release-to-reallocate-capital-strand)).

2. **Your bond-post timing is a privacy surface, and the wallet handles it for
   you.** When you join, the wallet draws a randomized delay before your bond
   posts on-chain so the posting time does not become a deterministic tell that
   links your funding source to your `P`. **Let the wallet do this.** Do not try
   to time your own bond-posts (see [Footgun 2](#footgun-2-the-shared-anchor-funding-tell)).

3. **Your `P` talks to the network over an anonymity transport, not clearnet.**
   A `P` hosts an onion service and answers challenges over it. The challenge
   traffic is exactly the traffic the archival firewall exists to protect, so a
   `P` **refuses** to answer a challenge that did not arrive over the anonymity
   transport rather than falling back to clearnet (see
   [Opsec](#operational-security-opsec)).

---

## Footgun 1: the release-to-reallocate capital strand

**The mistake:** you stop the bond you are holding and expect its collateral
to fund a *different* bond — a new shard set, or the same set plus one — as
soon as you decide to leave.

**Why it hurts you:** a bond's shard set cannot be edited, so the only way to
change what you hold is a new bond under a new persona. The old collateral
cannot fund that persona until you `Release`, and you cannot `Release` until
the old bond has gone **2 epochs (20,000 blocks)** without serving. If you
keep serving, the wait does not start. During the wait the collateral is
still locked in the old bond. If that collateral is the only money you have,
the new bond cannot be posted yet, and the coverage you were trying to move
is *stranded*: the old bond is no longer serving, and the new one is not
funded. In the normal "lean" operating regime, other operators are too pinned
by their own locked collateral to quickly backfill the gap you just created,
so the network briefly loses the coverage and **you** carry the
self-inflicted hole. The same applies to a pure shrink: holding *less* still
means stopping, waiting, and only then taking the collateral back. That is
intended — it prices deliberate sizing. Once the `Release` is accepted, the
collateral is back in that transaction and can fund the new bond immediately.
The wait is before the `Release`, not a freeze after the money returns.

This is the single most common way an attentive operator can hurt themselves and
the network at once, and it is entirely self-inflicted: a set-and-forget operator
never does it.

**What to do instead:**

- **Post the new bond first, from other capital, and leave the old one
  serving.** The two personas may be bonded at once. Then stop the old one
  and `Release` it after the wait. Do not fund the new bond with collateral
  that is still locked in the old one.
- **If you cannot fund an overlap**, stop serving, **wait out the 2 epochs**,
  `Release`, and only then treat the returned collateral as funding for the
  new position — and know the shards go uncovered by you for that long.
- **Prefer not to rebalance at all.** A `P` is long-lived; churning your shard
  set chases marginal optimization at the cost of exactly this stranding risk
  and a full wait each time. The shards you hold are already covered;
  leaving them alone is the dependable choice.

> The wallet does not yet warn you before a `Release` that would leave you
> waiting on the only collateral you could use for the next bond. Until it
> does, the wait is yours to plan.

*(Re-derived 2026-10-05. This section was written for a per-shard
`HoldingsUpdate` drop (**REJECTED 2026-09-20**), and a 2026-10-04 pass widened that drop's post-release
freeze to the whole bond. Holdings
change by persona rotation
([`PRINCIPAL_STAKE_LIFECYCLE.md`](design/PRINCIPAL_STAKE_LIFECYCLE.md) §5.3) —
and the wait is a precondition of `Release`, not a freeze after the collateral
returns. The footgun's subject is the whole bond.)*

---

## Footgun 2: the shared-anchor funding tell

**The mistake:** you cause several funding/bond events to happen around a
**common time anchor** -- for example, batch-funding several `P`s at the same
moment, scripting your bond-post to fire on a fixed schedule or an external
trigger, or funding and posting in a tight, repeatable rhythm.

**Why it hurts you:** the wallet protects your join by drawing a **uniform,
independent** random gap (`s ~ U[0, 600]` blocks) between the funding event and
the bond-post, so the on-chain timing does not reveal which funding source is
yours. That protection assumes the gaps are **independent across your events.**
If you anchor multiple events to a common trigger, their on-chain times cluster
together -- and a clustered set of bond-posts is a fingerprint that links them to
each other and back to the shared source, *even though each individual gap still
looks random.* A marginal "is this one delay random?" check cannot see the
clustering; the linkage lives in the *correlation across events*, which only you
control.

**What to do instead:**

- **Let the wallet draw the gap, every time, independently.** Do not override it,
  do not batch, do not schedule your bond-posts to a clock or an external event.
- **Fund and join one `P` at a time, on its own independent schedule.** If you
  run several `P`s, do not spin them up in a synchronized burst.
- **Do not reconstruct the delay yourself.** In particular, never approximate the
  gap by jittering two event-times around a common anchor -- that produces a
  *clustered* separation that passes a naive "within 600 blocks" check while
  defeating the entire point of the standoff.

The reference wallet can **self-certify** its own draw (it ships a conformance
harness that grades the realized distribution against uniformity, order-balance,
and serial-independence). That tool checks that the *wallet's randomness* is
sound; it cannot check that *you* are not anchoring your events to a common
trigger. That part is operator behavior.

> **[operator-enforced until V3.1]** The wallet's uniform-independent draw is a
> conformance requirement with a published test vector, but it is **wallet-side
> and not consensus-enforced** -- the funding anchor is hidden on-chain, so
> nothing in consensus can police it. A conforming wallet protects you; a
> misbehaving or hand-rolled one does not.

---

## Operational security (opsec)

Running a `P` exposes a small number of correlation channels that the protocol
narrows but cannot fully close. The defaults are conservative; the rules below
keep them that way.

- **Never run challenge traffic over clearnet.** A `P` hosts an onion service
  and answers retention/liveness challenges over the anonymity transport. The
  correct behavior -- and the wallet/node default -- is a **loud refusal** to
  answer a challenge that did not arrive over the anonymity transport, *not* a
  clearnet fallback. If you see your `P` attempting clearnet challenge responses,
  stop and fix the transport configuration; a single clearnet exchange links your
  `P`'s IP to the exact traffic the firewall exists to hide.

- **Keep your `P` and your principal wallet isolated.** Your `P`'s network
  identity must not share a circuit, guard, or stream with your ordinary
  (principal) wallet traffic. Stream or guard reuse links the two at the network
  layer, which can connect your archival identity to your spending identity.
  Use separate transport state for the `P`.

- **Do not put principal-identifying metadata in `P` traffic.** The pre-join
  backing presentation and announce are your `P`'s first network appearance; they
  travel over the anonymity transport on a fresh circuit and carry no
  principal-correlated data. Do not add any.

- **Let timing be the wallet's job.** Beyond the funding gap (Footgun 2), avoid
  introducing any deterministic timing relationship between your `P`'s on-chain
  events and anything externally observable. This includes wallet *open*: the
  wallet waits a randomized standoff before publishing your `P`'s onion, so that
  the moment your principal wallet starts syncing does not predict the moment
  your `P` reappears. Do not defeat it by scripting the two together.

- **Run one staking wallet per machine.** This is a recommendation, not
  something the software forces, and it is the one opsec rule you can break
  without the wallet noticing.

  Each staking wallet derives its own Tor data directory (`<wallet>.tor/`), so
  each gets its own entry guards and its own tor process — the isolation is
  correct *per wallet*. What no wallet can see is the machine: two staking
  wallets open at once are two personas active from **one IP at the same time**,
  which is co-activation at a level no per-wallet mechanism can observe, let
  alone prevent.

  If you want to serve several `P`s, serve them from **separate machines or
  VMs**. Sharing a host is not forbidden and the software will not stop you; it
  is simply not a posture that preserves the separation the rest of this guide
  is about.

  A corollary: never point two wallets at one Tor data directory to save disk.
  A shared directory is a shared entry-guard set, which links every persona
  served through it — the wallet derives the path precisely so this is not
  something you can configure your way into.

---

## What "Reachable by challengers" tells you

The staking wallet's status has a row named **Reachable by challengers**. It
is the wallet's own check that the checks of your stake can get to it.

The row is clear only when all of this is true:

- the wallet's own test connection came back through your `P`'s staking
  address over Tor;
- the Tor directories the wallet asked listed that address;
- that check is recent. The wallet repeats it whenever Tor publishes the
  address again, and when nothing has reached the address for 15 minutes. A
  check older than a little over three hours no longer counts.

What it does not tell you:

- **It is this wallet's own evidence.** A challenger on a poor connection can
  still fail to reach you for some minutes after a good check.
- **A lost connection takes up to about 23 minutes to show.** If this
  computer loses its internet connection, the row changes when Tor reports
  that it cannot reach its network, or when the wallet's own check fails,
  whichever comes first. Tor decides when to report, and sometimes it never
  does. So the wallet runs its check whenever nothing has reached your
  staking address for 15 minutes: a challenger's request or the wallet's own
  test connection each count. A check on a lost connection fails within about
  eight minutes. Until then the row shows the last check's result.
- **After the connection returns, the row waits for a new check.** The wallet
  runs its check again, and the row clears only when that check comes back.

So the row is not a monitor of your internet connection. A machine whose
connection drops for a few minutes at a time, shorter than the wallet's own
check, can miss checks of its stake with this row clear throughout. Run your `P` on a connection you trust, and watch
that connection by your own means.

---

## Cold-start: the earliest operators carry the thinnest cover

At genesis the network has the **thinnest funding traffic** and the
**longest-lived foundational `P`s** at the same time. The entry-seam cover (the
crowd your funding event hides in) is at its structural weakest right at the
start, and it **strengthens on its own** as organic funding traffic accrues. This
is a known, bounded, self-resolving residual -- it is *not* a permanent property
-- but it has a direct operator consequence:

> **If you are one of the earliest operators, you carry the thinnest cover. Be
> the most opsec-conservative.** Apply every rule above with extra care:
> strict transport isolation, no synchronized funding, no correlatable timing,
> no clearnet anything. The cover that protects later operators by default is
> not yet there for you; your discipline substitutes for it until the network
> fills in.

Shekyl deliberately does **not** inject decoy funding to paper over this. Decoys
sourced by the foundation would be attributable, so a sophisticated adversary
would simply discount them -- buying a centralization/trust cost for cover that
does not actually fool the adversary it targets. The honest answer is operator
discipline during the cold-start window, which this section is.

---

## What the protocol enforces vs. what you enforce

| Concern | Enforced by | Your responsibility |
| --- | --- | --- |
| Collateral lock + 2-epoch release cooldown | **Consensus** (hard rule) | Plan around it; do not drop-to-reallocate within it |
| Bond-post randomized delay (entry standoff) | **Wallet** (conformance, self-certifiable) | Use a conforming wallet; do not override, batch, or schedule it |
| Independence *across* your funding events | **You** | Do not anchor multiple events to a common trigger |
| Challenge traffic over anonymity transport | **Wallet/node** (loud refusal default) | Do not reconfigure it to allow clearnet |
| `P` ↔ principal network isolation | **You** (transport config) | Keep separate circuits/guards/streams |
| Fresh persona per bond, never reused | **Wallet** (automatic, monotone) | Nothing — you do not pick or manage personas; do not try to "reset" or reuse one |
| Cold-start thin cover | **Time** (self-resolves) | Extra opsec discipline while early |

The pattern: **the protocol protects what it can see and police; the residuals
that live in operator behavior are routed here, to you, because consensus cannot
reach them.** The good news is that all of them are avoided by the same posture
-- set it up correctly and leave it alone.

**On personas: the wallet never reuses one, and this is a refusal, not a
setting.** Each time you bond, the wallet stands up a *fresh* persona and moves
forward; it will not hand back a persona it has already retired. That refusal is
deliberate. Reusing a retired persona would tie its new activity to its old
activity, and -- because every one of your personas derives from your single
wallet seed -- a linked pair of personas is a thread back to *you*, the same
clustering fingerprint [Footgun 2](#footgun-2-the-shared-anchor-funding-tell)
warns about, but self-inflicted. You do not manage this, cannot see a "slot
number", and never need to: keep one wallet as the source of truth for your
staking and back up its seed. Treat that wallet as the record of which personas
you have used -- the same care you already give a wallet that holds funds.

If you ever restore that wallet from its seed, a **full rescan** rediscovers
your staking history along with your funds -- your bonds become reachable
again and the no-reuse guarantee re-establishes itself automatically, with no
staking-specific recovery step. One caveat, the same one your funds have: a
rescan only sees what it scans. If you restored with a start height *later*
than your staking activity, rescan again from an earlier height (or from the
wallet's creation date) so the history is inside the scanned range.

---

## Further reading

- [CLI User Guide](USER_GUIDE.md) -- general wallet/node operation, including the
  [Staking](USER_GUIDE.md#staking) section.
- [Installation Guide](INSTALLATION_GUIDE.md) -- node and wallet setup.
- [Wallet Threat Model](THREAT_MODEL_WALLET.md) -- the adversary model the wallet
  is built against.
- [Anonymity Networks](ANONYMITY_NETWORKS.md) -- Tor/I2P transport details and the
  stream-reuse hazards referenced above.
