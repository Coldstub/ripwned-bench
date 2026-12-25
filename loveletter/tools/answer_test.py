#!/usr/bin/env python3
# RIPwned - https://t.me/ripwned
# @imwfso
"""answer_test.py - drive the keygen question window and check the answer path.

Usage   : python tools/answer_test.py <exe>
Purpose : the keygen window is the lab's decision point (kg::ask() -> true means
          [No]). This clicks the real child buttons and reads the harness
          stdout, so the WM_COMMAND wiring is verified end to end instead of by
          inspection.
Tool    : python 3.14, ctypes (user32), stdlib only
Case ID : lab/loveletter (UI verification)
Exit    : 0 = both answers behaved as specified, 1 = mismatch.
"""
from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import os
import re
import subprocess
import sys
import time

user32 = ctypes.WinDLL("user32", use_last_error=True)

BM_CLICK = 0x00F5
BM_GETCHECK = 0x00F0


def find_windows(pattern: str) -> list[int]:
    rx = re.compile(pattern, re.I)
    found: list[int] = []

    @ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)
    def cb(hwnd, _l):
        buf = ctypes.create_unicode_buffer(256)
        user32.GetWindowTextW(hwnd, buf, 256)
        if rx.search(buf.value):
            found.append(hwnd)
        return True

    user32.EnumWindows(cb, 0)
    return found


def child_by_text(parent: int, text: str) -> int:
    hits: list[int] = []

    @ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)
    def cb(hwnd, _l):
        buf = ctypes.create_unicode_buffer(64)
        user32.GetWindowTextW(hwnd, buf, 64)
        if buf.value == text:
            hits.append(hwnd)
        return True

    user32.EnumChildWindows(parent, cb, 0)
    return hits[0] if hits else 0


def run_case(exe: str, button: str, expect: str) -> tuple[bool, str]:
    exe_path = os.path.abspath(exe)
    proc = subprocess.Popen([exe_path], cwd=os.path.dirname(exe_path),
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        hwnd = 0
        deadline = time.time() + 6.0
        while time.time() < deadline and not hwnd:
            hits = find_windows(r"^loveletter v1\.0$")
            hwnd = hits[0] if hits else 0
            time.sleep(0.15)
        if not hwnd:
            return False, "window never appeared"

        btn = child_by_text(hwnd, button)
        if not btn:
            return False, "button %r not found" % button
        user32.SendMessageW(btn, BM_CLICK, 0, 0)
        proc.wait(timeout=8)
        out = proc.stdout.read().strip() if proc.stdout else ""
        return expect in out, "stdout=%r (expected %r)" % (out, expect)
    finally:
        if proc.poll() is None:
            proc.kill()


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__)
        return 1
    exe = argv[1]
    ok = True
    for button, expect, why in (("Yes", "choice: yes", "Yes must resolve to false (kg::ask)"),
                                 ("No", "choice: no", "No must resolve to true (kg::ask)")):
        passed, detail = run_case(exe, button, expect)
        print("%-4s %-8s %s" % ("PASS" if passed else "FAIL", button, detail))
        if not passed:
            print("     expected %s" % why)
            ok = False
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
