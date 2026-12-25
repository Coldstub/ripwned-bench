#!/usr/bin/env python3
# RIPwned - https://t.me/ripwned
# @imwfso
# -*- coding: utf-8 -*-
"""
etw_syscall_report.py — turn etw_syscall_capture.py JSONL into a bench table.

Purpose
    Summarise one or more syscall captures the same way for every run, so a
    bypass-ladder contrast is a table rather than a pile of JSONL: leaf-module
    histogram, events whose leaf frame is unbacked (the direct-syscall tell),
    the syscalls those events carry, and the unbacked addresses themselves.

Usage
    python etw_syscall_report.py C:\\lab\\ll_none.jsonl C:\\lab\\ll_direct.jsonl C:\\lab\\ll_indirect.jsonl
    python etw_syscall_report.py --json C:\\lab\\contrast.json C:\\lab\\ll_*.jsonl

Inputs
    JSONL files written by etw_syscall_capture.py (enriched records).

Outputs
    A per-capture block plus a comparison table on stdout; optional JSON.

Exit codes
    0 ok · 1 bad input · 2 analysis error

Bench
    labs/loveletter (see wiki/techniques/loveletter-chain.md, "Kernel ETW
    syscall witness").
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import sys
from pathlib import Path
from typing import Dict, List


def load(path: Path) -> List[dict]:
    records: List[dict] = []
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                records.append(json.loads(line))
    return records


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def summarise(path: Path, records: List[dict]) -> Dict[str, object]:
    leaf = collections.Counter(record.get("leaf", "none") for record in records)
    unbacked_events = [record for record in records if record.get("unbacked_frames")]
    unbacked_addresses = collections.Counter(
        frame
        for record in records
        for frame in record.get("user_stack", [])
        if frame.startswith("unbacked:")
    )
    unbacked_syscalls = collections.Counter(
        record.get("syscall") or record.get("syscall_kva") for record in unbacked_events
    )
    syscalls = collections.Counter(
        record.get("syscall") or record.get("syscall_kva") for record in records
    )
    depths = collections.Counter(len(record.get("user_stack", [])) for record in records)

    return {
        "capture": str(path),
        "sha256": file_sha256(path),
        "bytes": path.stat().st_size,
        "events": len(records),
        "leaf_histogram": dict(leaf.most_common(12)),
        "non_ntdll_leaf": sum(
            count for name, count in leaf.items() if name not in ("ntdll.dll", "none")
        ),
        "unbacked_leaf_events": len(unbacked_events),
        "unbacked_leaf_syscalls": dict(unbacked_syscalls.most_common(16)),
        "unbacked_addresses": dict(unbacked_addresses.most_common(16)),
        "top_syscalls": dict(syscalls.most_common(16)),
        "user_stack_depth": dict(depths.most_common(8)),
        "single_frame_events": sum(1 for record in records if len(record.get("user_stack", [])) == 1),
    }


def render(summaries: List[Dict[str, object]]) -> None:
    for summary in summaries:
        print(f"== {summary['capture']}")
        print(f"   sha256                : {summary['sha256']} ({summary['bytes']} B)")
        print(f"   events                : {summary['events']}")
        print(f"   leaf modules          : {summary['leaf_histogram']}")
        print(f"   non-ntdll leaf events : {summary['non_ntdll_leaf']}")
        print(f"   unbacked-leaf events  : {summary['unbacked_leaf_events']}")
        print(f"   unbacked-leaf syscalls: {summary['unbacked_leaf_syscalls']}")
        print(f"   unbacked addresses    : {summary['unbacked_addresses']}")
        print(f"   single-frame events   : {summary['single_frame_events']}")
        print(f"   top syscalls          : {summary['top_syscalls']}")
        print()

    print("== comparison")
    header = f"{'capture':<34}{'events':>8}{'non-ntdll':>12}{'unbacked':>10}{'1-frame':>9}"
    print(header)
    print("-" * len(header))
    for summary in summaries:
        name = Path(str(summary["capture"])).name
        print(
            f"{name:<34}{summary['events']:>8}{summary['non_ntdll_leaf']:>12}"
            f"{summary['unbacked_leaf_events']:>10}{summary['single_frame_events']:>9}"
        )


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Summarise etw_syscall_capture JSONL captures")
    parser.add_argument("captures", nargs="+", type=Path)
    parser.add_argument("--json", type=Path, default=None)
    args = parser.parse_args(argv)

    summaries: List[Dict[str, object]] = []
    for path in args.captures:
        if not path.is_file():
            print(f"[-] missing capture: {path}", file=sys.stderr)
            return 1
        try:
            summaries.append(summarise(path, load(path)))
        except Exception as exc:  # malformed capture
            print(f"[-] {path}: {exc}", file=sys.stderr)
            return 2

    render(summaries)
    if args.json:
        args.json.write_text(json.dumps(summaries, indent=2), encoding="utf-8")
        print(f"[+] wrote {args.json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
