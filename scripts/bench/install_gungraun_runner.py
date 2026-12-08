#!/usr/bin/env python3
# Copyright (c) 2026, The Shekyl Foundation
#
# All rights reserved.
# BSD-3-Clause

"""Install the `gungraun-runner` that matches `rust/Cargo.lock`'s `gungraun`.

gungraun refuses to run when the runner and the library differ ("runner X
is older than gungraun Y", or newer), and `^0.19` installs drift ahead the
moment a patch publishes. Every bench job used to pin the runner by hand,
in lockstep with the lock. One file held the pin for both branches' trees:
the scheduled nightly runs `main`'s workflow file against `dev`'s tree, so
when `dev`'s lock moved to 0.19.4 the nightly kept installing 0.19.3, and
its dev leg failed for the rest of the release cycle (#1523).

The version now comes from the lock in the checked-out tree, so the runner
always matches the library that tree builds.

    python3 scripts/bench/install_gungraun_runner.py          # install it
    python3 scripts/bench/install_gungraun_runner.py --print  # name it

The lock must hold exactly one `gungraun` and one `gungraun-runner` at the
same version; anything else is refused by name rather than guessed at.
"""

import os
import subprocess
import sys
import tomllib

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
LOCK = os.path.join(ROOT, "rust", "Cargo.lock")


def locked_version(lock_path: str) -> str:
    """The single `gungraun` version in the lock, equal to its runner's."""
    with open(lock_path, "rb") as f:
        packages = tomllib.load(f).get("package", [])
    versions = {
        name: sorted({p["version"] for p in packages if p.get("name") == name})
        for name in ("gungraun", "gungraun-runner")
    }
    for name, found in versions.items():
        if len(found) != 1:
            sys.exit(
                f"install_gungraun_runner: {lock_path} locks {len(found)} versions "
                f"of {name} ({', '.join(found) or 'none'}); exactly one is required"
            )
    library, runner = versions["gungraun"][0], versions["gungraun-runner"][0]
    if library != runner:
        sys.exit(
            f"install_gungraun_runner: {lock_path} locks gungraun {library} "
            f"but gungraun-runner {runner}; gungraun runs only with its own version"
        )
    return library


def main(argv: list[str]) -> int:
    if argv not in ([], ["--print"]):
        sys.exit("usage: install_gungraun_runner.py [--print]")
    version = locked_version(LOCK)
    if argv == ["--print"]:
        print(version)
        return 0
    print(f"install_gungraun_runner: gungraun-runner {version}, from {LOCK}", flush=True)
    return subprocess.run(
        ["cargo", "install", "gungraun-runner", "--version", f"={version}", "--locked"],
        check=False,
    ).returncode


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
