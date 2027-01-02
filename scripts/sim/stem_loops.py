#!/usr/bin/env python3
# Copyright (c) 2027, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause
"""Stem loops under pinned routes (DAEMON_RELAY_PRIVACY.md sections 10.7
and 103.3).

The model is Rick's of 2027-01-02. Each node has two stem successors,
distinct and drawn uniformly from the other nodes, and pins one of them
to each predecessor, its own sends included. A node is in a broadcasting
epoch with probability 0.2. A sender always stems its own send. A stem
walks from the sender until it ends.

Two relays are compared:

- ``drop``: a node that already holds the stem drops it. The stem dies
  there and waits for an embargo to fire.
- ``route``: a node that already holds the stem routes it as on a first
  receipt, by its epoch and the pin for that predecessor. A second stem
  from the same predecessor closes the loop and is broadcast. The sender
  is routed by its own epoch when its stem comes back.

Successors, pins and epochs are drawn lazily: a trial reads only the
nodes the stem reaches. The seed is fixed, so a run is repeatable.

Usage: stem_loops.py [--trials N]
"""

import argparse
import random

FLUFF = 0.2
SIZES = (8, 16, 30, 100, 1000)


class Net:
    """One trial's lazily drawn network."""

    def __init__(self, n, rng):
        self.n = n
        self.rng = rng
        self.succ = {}
        self.pin = {}
        self.bcast = {}

    def route(self, node, prev):
        """The successor `node` pins for stems from `prev`."""
        if node not in self.succ:
            a = self.rng.randrange(self.n - 1)
            a += a >= node
            while True:
                b = self.rng.randrange(self.n - 1)
                b += b >= node
                if b != a:
                    break
            self.succ[node] = (a, b)
        key = (node, prev)
        if key not in self.pin:
            self.pin[key] = self.rng.choice(self.succ[node])
        return self.pin[key]

    def broadcasting(self, node):
        """Whether `node` is in a broadcasting epoch."""
        if node not in self.bcast:
            self.bcast[node] = self.rng.random() < FLUFF
        return self.bcast[node]


def walk_drop(net):
    """(died, came back to the sender, hops) under the dropping relay."""
    seen = {0}
    prev, node = None, 0
    nxt = net.route(0, None)
    hops = 0
    while True:
        prev, node = node, nxt
        hops += 1
        if node in seen:
            return True, node == 0, hops
        seen.add(node)
        if net.broadcasting(node):
            return False, False, hops
        nxt = net.route(node, prev)


def walk_route(net):
    """(closed by a second stem, hops) under the routing relay."""
    came = set()
    prev, node = None, 0
    nxt = net.route(0, None)
    hops = 0
    while True:
        prev, node = node, nxt
        hops += 1
        if (node, prev) in came:
            return True, hops
        came.add((node, prev))
        if net.broadcasting(node):
            return False, hops
        nxt = net.route(node, prev)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--trials", type=int, default=400_000)
    trials = parser.parse_args().trials
    print("nodes | drop: died | drop: back to sender | route: died | route: closed by a second stem | route: mean hops")
    for n in SIZES:
        rng = random.Random(1)
        died = back = 0
        for _ in range(trials):
            d, b, _ = walk_drop(Net(n, rng))
            died += d
            back += b
        rng = random.Random(1)
        closed = hops = 0
        for _ in range(trials):
            c, h = walk_route(Net(n, rng))
            closed += c
            hops += h
        print(
            f"{n} | {died / trials:.1%} | {back / trials:.1%} | 0 | "
            f"{closed / trials:.1%} | {hops / trials:.2f}"
        )


if __name__ == "__main__":
    main()
