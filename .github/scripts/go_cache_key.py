#!/usr/bin/env python3
"""Build the exact, toolchain-isolated Go build-cache key."""

import hashlib
import sys
from pathlib import Path


def go_toolchain(go_mod: Path) -> str:
    for line in go_mod.read_text(encoding="utf-8").splitlines():
        if line.startswith("toolchain "):
            return line.split(None, 1)[1].strip()
    raise SystemExit(f"{go_mod}: missing toolchain line")


def module_graph(module_files: list[Path]) -> str:
    digest = hashlib.sha256()
    for path in sorted(module_files):
        digest.update(path.as_posix().encode("utf-8"))
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


def cache_key(runner_os: str, go_mod: Path, module_files: list[Path]) -> str:
    return (
        f"soroauth-go-build-{runner_os}-{go_toolchain(go_mod)}-"
        f"{module_graph(module_files)}"
    )


if __name__ == "__main__":
    if len(sys.argv) < 3:
        raise SystemExit("usage: go_cache_key.py <runner-os> <go.mod> [go.sum ...]")
    print(cache_key(sys.argv[1], Path(sys.argv[2]), [Path(p) for p in sys.argv[3:]]))
