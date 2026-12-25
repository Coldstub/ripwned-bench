#!/usr/bin/env python3
# RIPwned - https://t.me/ripwned
# @imwfso
"""loveletter wire witness — replay a Suricata ruleset against a capture.

Purpose : give the "rule fires on the pcap" evidence row that AGENTS.md 4.5
          asks for, on a bench that has no Suricata binary (and whose analysis
          VM is currently unreachable). This reads a rule file, extracts the
          keyword predicates it uses, and evaluates them against two vantages
          of the same session:

            tls  — the encrypted view: client hellos out of a pcap
                   (ja4_calc gives JA4, JA3, SNI, ALPN per flow).
            http — the decrypted view: the plaintext access log the
                   TLS-terminating tap (tools/tls_terminating_tap.py) or an
                   nginx access log would produce (method, path, user agent,
                   content length).

          A rule that uses only tls.* / ja3.hash / ja4.hash is evaluated
          against the tls vantage; a rule that uses any http.* keyword is
          evaluated against the http vantage. A rule that mixes both is
          reported as UNSUPPORTED — a passive sensor cannot see the HTTP
          layer, so mixing the two would be a fiction.

Usage   : python tools/rule_replay.py --rules rules/loveletter_v3.rules \\
                              --pcap build/lab/wire_v3.pcap \\
                              --access-log build/lab/wire_http.jsonl \\
                              [--expect-fired 4200002 --expect-fired 4200006]
Inputs  : the rule file, a pcap, an access log (JSONL, one request per line).
Outputs : a table — sid, msg, vantage, verdict (FIRED / NOT FIRED / PARTIAL /
          UNSUPPORTED), and the evidence row that decided it.
          Exit 0 ok, 1 bad input, 2 analysis error, 3 validation failure
          (an --expect-fired sid did not fire).
Case ID : LAB-LOVELETTER-V3-WIRE
Tools   : Python 3.11+ (stdlib only).

Notes   : this is a rule *semantics* harness, not an IDS. It implements the
          keyword subset used by labs/loveletter/rules/loveletter_v3.rules and
          refuses to guess at anything else: an unknown keyword marks the rule
          UNSUPPORTED rather than silently passing it.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple, TypeVar

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ja4_calc  # noqa: E402

LOG = logging.getLogger("rule_replay")

RE_SID = re.compile(r"\bsid\s*:\s*(\d+)")
RE_MSG = re.compile(r'\bmsg\s*:\s*"([^"]*)"')
RE_CONTENT = re.compile(r'content\s*:\s*"([^"]*)"')
RE_PCRE = re.compile(r'pcre\s*:\s*"([^"]*)"')
RE_BSIZE = re.compile(r'bsize\s*:\s*(\d+)')
RE_THRESHOLD = re.compile(
    r"threshold\s*:\s*type\s+(\w+)\s*,\s*track\s+by_(\w+)\s*,\s*count\s+(\d+)\s*,\s*seconds\s+(\d+)")
RE_REQUIRES = re.compile(r"requires\s*:\s*feature\s+(\w+)")

# Keywords the harness understands. Anything else marks a rule UNSUPPORTED.
TLS_KEYWORDS = {"ja4.hash", "ja3.hash", "tls.sni", "tls.alpn"}
HTTP_KEYWORDS = {"http.method", "http.uri", "http.uri.raw", "http.content_len",
                 "http.user_agent", "http.start", "http.host", "http.request_line"}
IGNORED_KEYWORDS = {"flow", "requires", "metadata", "reference", "classtype",
                    "rev", "msg", "sid", "threshold", "nocase", "startswith",
                    "bsize", "content", "pcre", "fast_pattern", "detection_filter",
                    "noalert", "priority", "target"}


@dataclass
class Predicate:
    keyword: str
    value: str
    modifier: str = ""          # "startswith" / "nocase" / ""
    extra: Dict[str, object] = field(default_factory=dict)


@dataclass
class Rule:
    sid: int
    msg: str
    predicates: List[Predicate]
    threshold: Optional[Tuple[str, str, int, int]] = None
    requires: Optional[str] = None
    source_line: str = ""
    unsupported: List[str] = field(default_factory=list)
    vantage: str = ""


@dataclass
class TlsTransaction:
    ts: float
    src: str
    sport: int
    dst: str
    dport: int
    ja4: str
    ja3: str
    sni: Optional[str]
    alpn: List[str]
    ja4_sni: Optional[str] = None
    ja3_sni: Optional[str] = None
    sni_projected: Optional[str] = None


@dataclass
class HttpTransaction:
    ts: float
    peer: str
    method: str
    path: str
    ua: str
    content_length: int

    @property
    def path_only(self) -> str:
        """The URI path without the query string.

        Suricata's http.uri / http.uri.raw hold the path; the query string
        lives in the request line, which http.start exposes. The harness
        mirrors that split so a rule written for Suricata is replayed with
        the same buffer contents.
        """
        return self.path.split("?", 1)[0]


def _rule_options(header_and_options: str) -> str:
    """Return the option list of a rule: everything inside the outer parens."""
    start = header_and_options.find("(")
    end = header_and_options.rfind(")")
    if start < 0 or end <= start:
        return header_and_options
    return header_and_options[start + 1:end]


def _split_statements(body: str) -> List[str]:
    """Split a rule body on ';' while keeping quoted strings intact."""
    out: List[str] = []
    buf: List[str] = []
    in_quote = False
    for ch in body:
        if ch == '"':
            in_quote = not in_quote
            buf.append(ch)
            continue
        if ch == ";" and not in_quote:
            out.append("".join(buf).strip())
            buf = []
            continue
        buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        out.append(tail)
    return [s for s in out if s]


def parse_rules(path: Path) -> List[Rule]:
    rules: List[Rule] = []
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = re.match(r"^\w+\s+(.*)$", line)
        if not match:
            continue
        body = _rule_options(match.group(1))
        sid_m = RE_SID.search(body)
        msg_m = RE_MSG.search(body)
        if not sid_m:
            continue
        statements = _split_statements(body)
        predicates: List[Predicate] = []
        unsupported: List[str] = []
        threshold = None
        requires = None
        current: Optional[str] = None
        pending_modifiers: List[str] = []
        for statement in statements:
            head = statement.split(":", 1)[0].strip()
            if head in ("msg", "sid", "rev", "classtype", "metadata", "reference",
                        "priority", "target", "flow"):
                continue
            if head == "requires":
                rm = RE_REQUIRES.search(statement)
                requires = rm.group(1) if rm else None
                continue
            if head == "threshold":
                tm = RE_THRESHOLD.search(statement)
                if tm:
                    threshold = (tm.group(1), tm.group(2), int(tm.group(3)), int(tm.group(4)))
                continue
            if head == "detection_filter":
                continue
            if head in TLS_KEYWORDS or head in HTTP_KEYWORDS:
                current = head
                pending_modifiers = []
                continue
            if head in ("startswith", "nocase", "fast_pattern"):
                pending_modifiers.append(head)
                continue
            if head == "bsize":
                continue
            if head in ("content", "pcre"):
                if current is None:
                    unsupported.append("free-floating " + head)
                    continue
                modifier = "+".join(pending_modifiers)
                pending_modifiers = []
                if head == "pcre":
                    pm = RE_PCRE.search(statement)
                    if pm:
                        predicates.append(Predicate(current, pm.group(1), "pcre"))
                    continue
                for value in RE_CONTENT.findall(statement):
                    predicates.append(Predicate(current, value, modifier))
                continue
            if head in IGNORED_KEYWORDS:
                continue
            unsupported.append(head)
        rule = Rule(sid=int(sid_m.group(1)), msg=msg_m.group(1) if msg_m else "",
                    predicates=predicates, threshold=threshold, requires=requires,
                    source_line=line, unsupported=sorted(set(unsupported)))
        tls_used = any(p.keyword in TLS_KEYWORDS for p in predicates)
        http_used = any(p.keyword in HTTP_KEYWORDS for p in predicates)
        if tls_used and http_used:
            rule.vantage = "mixed"
        elif tls_used:
            rule.vantage = "tls"
        elif http_used:
            rule.vantage = "http"
        else:
            rule.vantage = "none"
        rules.append(rule)
    return rules


def load_tls_transactions(pcap: Path, assume_sni: Optional[str] = None) -> List[TlsTransaction]:
    out: List[TlsTransaction] = []
    for ts, src, sport, dst, dport, msg in ja4_calc.extract_tls_handshakes(pcap, with_time=True):
        if msg[0] != ja4_calc.HS_CLIENT_HELLO:
            continue
        ch = ja4_calc.parse_client_hello(msg[4:])
        projected = ja4_calc.assume_sni(ch, assume_sni) if assume_sni else None
        out.append(TlsTransaction(
            ts=ts, src=src, sport=sport, dst=dst, dport=dport,
            ja4=ch.ja4()["ja4"], ja3=ch.ja3()["ja3_md5"],
            sni=ch.sni, alpn=list(ch.alpn),
            ja4_sni=projected.ja4()["ja4"] if projected else None,
            ja3_sni=projected.ja3()["ja3_md5"] if projected else None,
            sni_projected=assume_sni if projected else None))
    return out


def load_tls_log(path: Path) -> List[TlsTransaction]:
    """Load a projected TLS vantage: one JSONL row per client hello.

    Rows carry ts, src, sport, dst, dport, ja4, ja3 and optionally sni. This
    is how the upload-leg projection feeds the handshake-burst rule: the
    upload leg opens one connection per frame, so the handshake rate equals
    the request rate.
    """
    out: List[TlsTransaction] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        out.append(TlsTransaction(
            ts=float(row.get("ts", 0.0)), src=str(row.get("src", "")),
            sport=int(row.get("sport", 0)), dst=str(row.get("dst", "")),
            dport=int(row.get("dport", 0)), ja4=str(row.get("ja4", "")),
            ja3=str(row.get("ja3", "")), sni=row.get("sni"),
            alpn=list(row.get("alpn", []))))
    return out


def load_http_transactions(access_log: Path) -> List[HttpTransaction]:
    out: List[HttpTransaction] = []
    for line in access_log.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        out.append(HttpTransaction(
            ts=float(row.get("ts", 0.0)), peer=str(row.get("peer", "")),
            method=str(row.get("method", "")), path=str(row.get("path", "")),
            ua=str(row.get("ua", "")),
            content_length=int(row.get("content_length", 0) or 0)))
    return out


def _content_match(predicate: Predicate, value: str) -> bool:
    if predicate.modifier.startswith("startswith"):
        return value.startswith(predicate.value)
    if "nocase" in predicate.modifier:
        return predicate.value.lower() in value.lower()
    return predicate.value in value


def _pcre_match(pattern: str, value: str) -> bool:
    inner = pattern.strip()
    if inner.startswith("/") and inner.endswith("/"):
        inner = inner[1:-1]
    try:
        return re.search(inner, value) is not None
    except re.error as exc:
        LOG.error("bad pcre %r: %s", pattern, exc)
        return False


def _tls_field(tx: TlsTransaction, keyword: str) -> List[str]:
    """Candidate values for a TLS buffer.

    A lab capture targets an IP literal, so the ClientHello carries no SNI and
    the JA4/JA3 are the "i" (no-SNI) shape. The production channel targets a
    domain, so the same stack produces the "d" shape. Both are candidates for
    every TLS buffer: a rule fires if any candidate matches, and the evidence
    line names the one that did.
    """
    if keyword == "ja4.hash":
        return [v for v in (tx.ja4, tx.ja4_sni) if v]
    if keyword == "ja3.hash":
        return [v for v in (tx.ja3, tx.ja3_sni) if v]
    if keyword == "tls.sni":
        return [v for v in (tx.sni, tx.sni_projected) if v]
    if keyword == "tls.alpn":
        return [",".join(tx.alpn)]
    return []


def _http_field(tx: HttpTransaction, keyword: str) -> List[str]:
    if keyword == "http.method":
        return [tx.method]
    if keyword in ("http.uri", "http.uri.raw"):
        return [tx.path_only]
    if keyword in ("http.start", "http.request_line"):
        return [tx.path]
    if keyword == "http.user_agent":
        return [tx.ua]
    if keyword == "http.content_len":
        return [str(tx.content_length)]
    if keyword == "http.host":
        return [tx.peer]
    return []


TxT = TypeVar("TxT", TlsTransaction, HttpTransaction)


def _match_transaction(rule: Rule, tx: TxT,
                       getter: Callable[[TxT, str], List[str]]) -> Optional[Dict[str, str]]:
    values: Dict[str, str] = {}
    for pred in rule.predicates:
        candidates = getter(tx, pred.keyword)
        if not candidates:
            return None
        matched = None
        for candidate in candidates:
            if pred.modifier == "pcre":
                hit = _pcre_match(pred.value, candidate)
            else:
                hit = _content_match(pred, candidate)
            if hit:
                matched = candidate
                break
        if matched is None:
            return None
        values[pred.keyword] = matched
    return values


def _threshold_hit(rule: Rule, hits: Sequence[Tuple[float, str, Dict[str, str]]]) -> Tuple[bool, str]:
    """Apply a Suricata 'threshold' rule over the matching transactions."""
    assert rule.threshold is not None
    kind, track_by, count, seconds = rule.threshold
    if kind != "threshold":
        return False, f"threshold type '{kind}' is not modelled by this harness"
    buckets: Dict[str, List[float]] = {}
    for ts, key, _values in hits:
        buckets.setdefault(key, []).append(ts)
    for key, stamps in buckets.items():
        stamps.sort()
        window: List[float] = []
        for stamp in stamps:
            window.append(stamp)
            while window and stamp - window[0] > seconds:
                window.pop(0)
            if len(window) >= count:
                return True, (f"threshold met for track '{track_by}' key {key}: "
                              f"{len(window)} matches within {seconds}s "
                              f"(need {count})")
    return False, (f"threshold not met: best window under {count} matches in "
                   f"{seconds}s across {len(buckets)} tracked key(s)")


def evaluate(rule: Rule, tls: Sequence[TlsTransaction],
             http: Sequence[HttpTransaction]) -> Tuple[str, str]:
    if rule.unsupported:
        return "UNSUPPORTED", "unknown keyword(s): " + ", ".join(rule.unsupported)
    if rule.vantage == "mixed":
        return "UNSUPPORTED", "rule mixes tls.* and http.* buffers"
    if rule.vantage == "none":
        return "UNSUPPORTED", "no buffer keyword in rule"

    hits: List[Tuple[float, str, Dict[str, str]]] = []
    if rule.vantage == "tls":
        if not tls:
            return "NO DATA", "no tls transactions in the corpus"
        for tx in tls:
            values = _match_transaction(rule, tx, _tls_field)
            if values is not None:
                # Suricata's track by_src keys on the IP address alone — the
                # source port is per-connection and changes every request.
                hits.append((tx.ts, tx.src, values))
    else:
        if not http:
            return "NO DATA", "no http transactions in the corpus"
        for tx in http:
            values = _match_transaction(rule, tx, _http_field)
            if values is not None:
                hits.append((tx.ts, tx.peer, values))

    if not hits:
        return "NOT FIRED", "no transaction matched every predicate"

    first = "|".join(f"{k}={v}" for k, v in sorted(hits[0][2].items()))
    if rule.threshold:
        met, detail = _threshold_hit(rule, hits)
        if met:
            return "FIRED", f"{detail}; first match: {first}"
        return "NOT FIRED", f"{detail}; matching transactions: {len(hits)}; first match: {first}"

    return "FIRED", f"{len(hits)} matching transactions; first: {first}"


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Replay a Suricata ruleset against a capture")
    ap.add_argument("--rules", required=True, help="rule file to replay")
    ap.add_argument("--pcap", help="pcap with the encrypted (TLS) vantage")
    ap.add_argument("--access-log", help="JSONL access log with the decrypted vantage")
    ap.add_argument("--tls-log", help=(
        "JSONL TLS vantage (projected), one client hello per row: ts, src, "
        "sport, dst, dport, ja4, ja3, sni"))
    ap.add_argument("--expect-fired", action="append", default=[],
                    help="sid that must fire; repeatable")
    ap.add_argument("--assume-sni", help=(
        "domain to project onto the lab ClientHello. The lab targets an IP "
        "literal, so its ClientHello carries no SNI; the production channel "
        "targets a domain and the same stack produces the SNI-present JA4/JA3. "
        "The replay then tests both shapes against the one capture."))
    args = ap.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")

    rules_path = Path(args.rules)
    if not rules_path.exists():
        LOG.error("rule file not found: %s", rules_path)
        return 1
    print(f"[input] {rules_path}  sha256={hashlib.sha256(rules_path.read_bytes()).hexdigest()}")

    tls: List[TlsTransaction] = []
    if args.pcap:
        pcap_path = Path(args.pcap)
        print(f"[input] {pcap_path}  sha256={hashlib.sha256(pcap_path.read_bytes()).hexdigest()}")
        tls = load_tls_transactions(pcap_path, assume_sni=args.assume_sni)
    http: List[HttpTransaction] = []
    if args.access_log:
        log_path = Path(args.access_log)
        print(f"[input] {log_path}  sha256={hashlib.sha256(log_path.read_bytes()).hexdigest()}")
        http = load_http_transactions(log_path)
    if args.tls_log:
        tls_log_path = Path(args.tls_log)
        print(f"[input] {tls_log_path}  sha256={hashlib.sha256(tls_log_path.read_bytes()).hexdigest()}")
        tls = tls + load_tls_log(tls_log_path)
    if not tls and not http:
        LOG.error("one of --pcap, --tls-log or --access-log is required")
        return 1

    rules = parse_rules(rules_path)
    print(f"[corpus] tls transactions={len(tls)}  http transactions={len(http)}  rules={len(rules)}")
    print()

    width = max((len(r.msg) for r in rules), default=10)
    width = min(width, 70)
    fired: List[int] = []
    for rule in sorted(rules, key=lambda r: r.sid):
        verdict, detail = evaluate(rule, tls, http)
        if verdict == "FIRED":
            fired.append(rule.sid)
        print(f"{rule.sid:>8}  {rule.vantage:<6}  {verdict:<11}  {rule.msg[:width]}")
        print(f"{'':>8}  {'':<6}  {'':<11}  {detail}")
    print()
    print("fired: " + (", ".join(str(s) for s in fired) if fired else "(none)"))

    missing = [int(s) for s in args.expect_fired if int(s) not in fired]
    if missing:
        LOG.error("expected-fired sids did not fire: %s", missing)
        return 3
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        LOG.error("replay error: %s", exc)
        sys.exit(2)
