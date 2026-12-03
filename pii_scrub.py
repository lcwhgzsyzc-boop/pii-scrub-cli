#!/usr/bin/env python3
"""pii-scrub-cli (free / MIT) — 100% offline PII redactor for CSV / JSON / JSONL / SQL.

Scrub PII out of exported data *before* you send it to an AI, a test team, or a
contractor. Pure Python 3 standard library. Zero dependencies. Zero network.

Usage:
    python pii_scrub.py --input customers.csv
    python pii_scrub.py --input orders.json --mode pseudonymize
    python pii_scrub.py --demo          # self-test, exit code 0 on success
"""

from __future__ import annotations

import argparse
import collections
import csv
import hashlib
import hmac
import io
import ipaddress
import json
import re
import secrets
import sys
from pathlib import Path

VERSION = "1.0.0"

SUPPORTED_EXTS = {".csv", ".json", ".jsonl", ".sql"}

# --------------------------------------------------------------------------- #
# Detectors (precision-first: regex + checksums where applicable)
# --------------------------------------------------------------------------- #

EMAIL_RE = re.compile(r"(?i)\b[A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,}\b")
SSN_RE = re.compile(r"(?<!\d)(?:\d{3}-\d{2}-\d{4}|\d{3} \d{2} \d{4})(?!\d)")

PHONE_PATTERNS = [
    # E.164 / international, e.g. +1-555-010-2345, +44 20 7946 0958
    re.compile(r"(?<![\w+])\+\d{1,3}(?:[\s.\-]?\(\d{1,4}\)|[\s.\-]?\d{1,4})(?:[\s.\-]\d{2,4}){2,3}(?!\w)"),
    # 00-prefixed international, e.g. 0049 30 1234 5678
    re.compile(r"(?<!\w)00\d{1,3}[\s.\-]\d{2,4}(?:[\s.\-]\d{2,4}){1,3}(?!\w)"),
    # North America, e.g. (555) 123-4567, 555-123-4567
    re.compile(r"(?<!\w)\(?\d{3}\)?[\s.\-]\d{3}[\s.\-]\d{4}(?!\w)"),
]

# Candidate card number runs -> then Luhn-validated (avoids ordinary numbers).
CARD_CAND_RE = re.compile(r"(?<![\d])(?:\d[\s\-]?){13,25}(?![\d])")

IBAN_RE = re.compile(r"(?i)\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")
IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
IPV6_CAND_RE = re.compile(r"(?i)(?<![0-9a-f:])([0-9a-f:]{3,})(?![0-9a-f:])")

API_TOKEN_PATTERNS = [
    ("openai", re.compile(r"(?i)\bsk-[A-Z0-9_-]{16,}\b")),
    ("github", re.compile(r"\bghp_[A-Za-z0-9]{20,}\b")),
    ("aws", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("google", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
    ("huggingface", re.compile(r"(?i)\bhf_[A-Za-z0-9]{20,}\b")),
    ("slack", re.compile(r"\bxox[bpoar]-[A-Za-z0-9-]{10,}\b")),
]


def luhn_valid(num: str) -> bool:
    if not num or not num.isdigit():
        return False
    total = 0
    double = False
    for ch in reversed(num):
        d = int(ch)
        if double:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        double = not double
    return total % 10 == 0


def iban_valid(value: str) -> bool:
    s = re.sub(r"[\s\-]", "", value).upper()
    if not (15 <= len(s) <= 34) or not s[:4].isalnum():
        return False
    rearranged = s[4:] + s[:4]
    try:
        digits = "".join(str(int(c, 36)) for c in rearranged)
        return int(digits) % 97 == 1
    except ValueError:
        return False


def ipv4_valid(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value)
        return True
    except ValueError:
        return False


def _find_ipv6(text: str):
    out = []
    for m in IPV6_CAND_RE.finditer(text):
        cand = m.group(1)
        if ":" not in cand:
            continue
        # A MAC address "00:11:22:33:44:55" is all 2-digit groups -> skip.
        if "::" not in cand and not any(len(g) >= 3 for g in cand.split(":")):
            continue
        try:
            ipaddress.IPv6Address(cand)
        except ValueError:
            continue
        out.append((m.start(1), m.end(1), "ipv6"))
    return out


def detect(text: str) -> list[tuple[int, int, str]]:
    """Return non-overlapping (start, end, type) PII matches, left to right."""
    if not text:
        return []
    matches: list[tuple[int, int, str]] = []

    for m in EMAIL_RE.finditer(text):
        if "redacted" in m.group(0).lower():
            continue
        matches.append((m.start(), m.end(), "email"))
    for m in SSN_RE.finditer(text):
        matches.append((m.start(), m.end(), "ssn"))
    for rx in PHONE_PATTERNS:
        for m in rx.finditer(text):
            matches.append((m.start(), m.end(), "phone"))
    for m in CARD_CAND_RE.finditer(text):
        digits = re.sub(r"[\s\-]", "", m.group(0))
        if 13 <= len(digits) <= 19 and luhn_valid(digits):
            matches.append((m.start(), m.end(), "card"))
    for m in IBAN_RE.finditer(text):
        if iban_valid(m.group(0)):
            matches.append((m.start(), m.end(), "iban"))
    for m in IPV4_RE.finditer(text):
        if ipv4_valid(m.group(0)):
            matches.append((m.start(), m.end(), "ipv4"))
    matches.extend(_find_ipv6(text))
    for _name, rx in API_TOKEN_PATTERNS:
        for m in rx.finditer(text):
            matches.append((m.start(), m.end(), "api_token"))

    # Resolve overlaps: earlier start wins; for ties, the longer match wins.
    matches.sort(key=lambda t: (t[0], -(t[1] - t[0])))
    kept: list[tuple[int, int, str]] = []
    last_end = -1
    for s, e, t in matches:
        if s >= last_end:
            kept.append((s, e, t))
            last_end = e
    return kept


# --------------------------------------------------------------------------- #
# Scrubber
# --------------------------------------------------------------------------- #

PSEUDO_PREFIX = {
    "email": "user_{h}@redacted.local",
    "phone": "tel_{h}",
    "card": "cc_{h}",
    "ssn": "ssn_{h}",
    "iban": "iban_{h}",
    "ipv4": "ip4_{h}",
    "ipv6": "ip6_{h}",
    "api_token": "token_{h}",
}


class Scrubber:
    """Applies redact / mask / pseudonymize to any text, with per-type stats."""

    def __init__(self, mode: str = "redact", salt: str | None = None):
        self.mode = mode
        self.salt = salt or secrets.token_hex(8)
        self._cache: dict[tuple[str, str], str] = {}
        self.counts: collections.Counter = collections.Counter()
        self.total = 0

    # -- pseudonym helpers (overridden by the Pro vault) --------------------
    def _pseudonym_for(self, ptype: str, original: str) -> str:
        key = (ptype, original)
        if key in self._cache:
            return self._cache[key]
        h = hmac.new(self.salt.encode(), f"{ptype}:{original}".encode(),
                     hashlib.sha256).hexdigest()[:8]
        template = PSEUDO_PREFIX.get(ptype, "{ptype}_{h}")
        rep = template.format(h=h, ptype=ptype)
        self._cache[key] = rep
        return rep

    def _replacement(self, ptype: str, original: str) -> str:
        if self.mode == "redact":
            return f"[{ptype.upper()}_REDACTED]"
        if self.mode == "mask":
            return self._mask(original)
        return self._pseudonym_for(ptype, original)

    @staticmethod
    def _mask(original: str) -> str:
        if len(original) <= 4:
            return "*" * len(original)
        return "*" * (len(original) - 4) + original[-4:]

    def scrub(self, text: str) -> str:
        if not text:
            return text
        matches = detect(text)
        if not matches:
            return text
        parts: list[str] = []
        pos = 0
        for s, e, ptype in matches:
            parts.append(text[pos:s])
            original = text[s:e]
            parts.append(self._replacement(ptype, original))
            self.counts[ptype] += 1
            self.total += 1
            pos = e
        parts.append(text[pos:])
        return "".join(parts)


# --------------------------------------------------------------------------- #
# File processors
# --------------------------------------------------------------------------- #

def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8-sig")


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="")


def sniff_delimiter(text: str) -> str:
    try:
        return csv.Sniffer().sniff(text[:4096], delimiters=",;\t|").delimiter
    except csv.Error:
        return ","


def process_csv(text: str, scrubber: Scrubber) -> str:
    delim = sniff_delimiter(text)
    reader = csv.reader(io.StringIO(text, newline=""), delimiter=delim)
    out = io.StringIO(newline="")
    writer = csv.writer(out, delimiter=delim, lineterminator="\n")
    for row in reader:
        writer.writerow([scrubber.scrub(cell) for cell in row])
    return out.getvalue()


def _walk_json(node, scrubber: Scrubber):
    if isinstance(node, str):
        return scrubber.scrub(node)
    if isinstance(node, list):
        return [_walk_json(x, scrubber) for x in node]
    if isinstance(node, dict):
        return {k: _walk_json(v, scrubber) for k, v in node.items()}
    return node


def process_json(text: str, scrubber: Scrubber) -> str:
    data = json.loads(text)
    return json.dumps(_walk_json(data, scrubber), ensure_ascii=False, indent=2) + "\n"


def process_jsonl(text: str, scrubber: Scrubber) -> str:
    lines = []
    for line in text.splitlines():
        if not line.strip():
            lines.append(line)
            continue
        obj = json.loads(line)
        lines.append(json.dumps(_walk_json(obj, scrubber), ensure_ascii=False))
    return "\n".join(lines) + ("\n" if lines else "")


def process_sql(text: str, scrubber: Scrubber) -> str:
    """Scrub only inside single-quoted SQL string literals (never identifiers)."""
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == "'":
            j = i + 1
            while j < n:
                if text[j] == "'":
                    if j + 1 < n and text[j + 1] == "'":
                        j += 2
                        continue
                    break
                j += 1
            if j >= n:  # unterminated literal -> leave the rest untouched
                out.append(text[i:])
                break
            inner = text[i + 1:j]
            out.append("'" + scrubber.scrub(inner) + "'")
            i = j + 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


PROCESSORS = {
    ".csv": process_csv,
    ".json": process_json,
    ".jsonl": process_jsonl,
    ".sql": process_sql,
}


def process_file(path: Path, scrubber: Scrubber) -> str:
    text = read_text(path)
    proc = PROCESSORS.get(path.suffix.lower())
    if proc is None:
        raise ValueError(f"Unsupported extension: {path.suffix}")
    return proc(text, scrubber)


def original_pii_values(text: str) -> set[str]:
    return {text[s:e] for s, e, _t in detect(text)}


# --------------------------------------------------------------------------- #
# Demo
# --------------------------------------------------------------------------- #

DEMO_DIR = Path("demo_output")

DEMO_PII = {
    "email": ["alice@example.com", "bob@example.com"],
    "phone": ["+1-555-010-2345", "+44 20 7946 0958"],
    "ssn": ["123-45-6789", "987-65-4321"],
    "card": ["4111 1111 1111 1111", "5500 0000 0000 0004"],
    "iban": ["DE89370400440532013000", "GB82WEST12345698765432"],
    "ipv4": ["203.0.113.42", "198.51.100.7"],
    "ipv6": ["2001:db8:85a3::8a2e:370:7334"],
    "api_token": [
        "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz1234567890",
        "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz1234567890",
        "AKIAIOSFODNN7EXAMPLE",
    ],
}


def _demo_files() -> dict[str, str]:
    csv_text = (
        "id,email,phone,ssn,credit_card,iban,notes\n"
        '1,alice@example.com,+1-555-010-2345,123-45-6789,4111 1111 1111 1111,'
        'DE89370400440532013000,"reach me at alice@example.com"\n'
        "2,bob@example.com,+44 20 7946 0958,987-65-4321,5500 0000 0000 0004,"
        "GB82WEST12345698765432,\n"
    )
    orders = [
        {"order_id": "A-1001", "customer_email": "alice@example.com",
         "total": "49.00", "note": "support: alice@example.com"},
        {"order_id": "A-1002", "customer_email": "bob@example.com",
         "total": "12.00", "note": ""},
    ]
    events = [
        '{"ts": "2026-12-02T10:00:00Z", "user": "alice@example.com", '
        '"ip": "203.0.113.42", "ip6": "2001:db8:85a3::8a2e:370:7334"}',
        '{"ts": "2026-12-02T10:01:00Z", "user": "bob@example.com", '
        '"ip": "198.51.100.7"}',
    ]
    sql_text = (
        "INSERT INTO users (id, email, phone) VALUES "
        "(1, 'alice@example.com', '+1-555-010-2345');\n"
        "INSERT INTO users (id, email, phone) VALUES "
        "(2, 'bob@example.com', '+44 20 7946 0958');\n"
        "INSERT INTO api_keys (id, key) VALUES "
        "(1, 'sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz1234567890');\n"
        "INSERT INTO api_keys (id, key) VALUES "
        "(2, 'ghp_AbCdEfGhIjKlMnOpQrStUvWxYz1234567890');\n"
    )
    return {
        "customers.csv": csv_text,
        "orders.json": json.dumps(orders, ensure_ascii=False, indent=2) + "\n",
        "events.jsonl": "\n".join(events) + "\n",
        "dump.sql": sql_text,
    }


def _all_demo_pii() -> list[str]:
    return [v for vals in DEMO_PII.values() for v in vals]


def run_demo() -> int:
    files = _demo_files()
    all_pii = _all_demo_pii()
    print(f"pii-scrub-cli v{VERSION} self-test")
    print(f"Generating {len(files)} sample files with realistic synthetic PII ...")

    for mode in ("redact", "pseudonymize"):
        scrubber = Scrubber(mode=mode)
        out_dir = DEMO_DIR / mode
        out_dir.mkdir(parents=True, exist_ok=True)
        for name, text in files.items():
            src = DEMO_DIR / name
            write_text(src, text)
            proc = PROCESSORS[Path(name).suffix]
            scrubbed = proc(text, scrubber)
            write_text(out_dir / name, scrubbed)

            # Assert zero residual of every original PII value.
            for value in all_pii:
                if value in scrubbed:
                    print(f"FAIL [{mode}] {name}: original PII leaked -> {value!r}")
                    return 1

        # Pseudonymize must map the same entity to the same token within a file.
        if mode == "pseudonymize":
            customers = read_text(out_dir / "customers.csv")
            pseudo_tokens = set(re.findall(r"[\w.]+@redacted\.local", customers))
            occurrences = len(re.findall(r"@redacted\.local", customers))
            # 2 distinct emails -> 2 distinct pseudonyms; alice appears twice.
            if len(pseudo_tokens) != 2 or occurrences != 3:
                print(f"FAIL pseudonymize consistency: {len(pseudo_tokens)} tokens, "
                      f"{occurrences} occurrences (expected 2 / 3)")
                return 1

        print(f"PASS [{mode}]: {len(files)} files scrubbed, "
              f"{scrubber.total} PII hits, zero residual originals.")

    print(f"OK: --demo passed (outputs under {DEMO_DIR}/).")
    return 0


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="100% offline PII redactor for CSV/JSON/JSONL/SQL. Zero deps.",
    )
    p.add_argument("--input", nargs="+", help="Input file(s) to scrub.")
    p.add_argument("--mode", choices=["redact", "pseudonymize", "mask"],
                   default="redact",
                   help="redact = [TYPE_REDACTED]; pseudonymize = deterministic "
                        "per-entity token; mask = keep last 4.")
    p.add_argument("--out-dir", default="scrubbed",
                   help="Output directory (default: scrubbed/).")
    p.add_argument("--dry-run", action="store_true",
                   help="Only report per-type hit counts; write nothing.")
    p.add_argument("--demo", action="store_true",
                   help="Generate sample PII files and verify zero-residual scrubbing.")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.demo:
        return run_demo()
    if not args.input:
        print("Error: provide --input FILE [FILE ...] or --demo.", file=sys.stderr)
        return 2

    scrubber = Scrubber(mode=args.mode)
    for raw in args.input:
        path = Path(raw)
        if not path.is_file():
            print(f"Error: not a file: {path}", file=sys.stderr)
            return 2
        text = read_text(path)
        scrubber.counts.clear()
        scrubber.total = 0
        scrubbed = process_file(path, scrubber)
        if args.dry_run:
            hits = ", ".join(f"{k}={v}" for k, v in sorted(scrubber.counts.items()))
            print(f"{path.name}: {scrubber.total} PII hits ({hits or 'none'})")
            continue
        out = Path(args.out_dir) / path.name
        write_text(out, scrubbed)
        print(f"{path.name} -> {out} ({scrubber.total} PII hits)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
