# pii-scrub-cli (free / MIT)

A single-file, **100% offline** PII redactor for `CSV`, `JSON`, `JSONL` and `SQL`
export files. Run it before you send production exports to ChatGPT / Claude /
Gemini, or hand them to a test or contractor team — so no real email, phone
number, credit card, SSN, IBAN, IP address, or API token ever leaves your
machine.

- **Zero dependencies** — Python 3 standard library only (one `.py` file).
- **Zero network** — nothing is uploaded, ever. You can audit the whole source.
- **Precision detectors** — regex plus Luhn (cards) and IBAN mod-97 checks, so
  ordinary numbers are not mangled.

## What it detects

| Type | Examples |
|---|---|
| Email | `alice@example.com` |
| Phone | `+1-555-010-2345`, `+44 20 7946 0958`, `(555) 123-4567`, `0049 30 1234 5678` |
| Credit card | `4111 1111 1111 1111` (Luhn-validated, avoids false positives) |
| US SSN | `123-45-6789` |
| IBAN | `DE89370400440532013000` (mod-97 validated) |
| IPv4 / IPv6 | `203.0.113.42`, `2001:db8:85a3::8a2e:370:7334` |
| API keys/tokens | `sk-…`, `ghp_…`, `AKIA…`, `AIza…`, `hf_…`, `xox…-…` |

## Install

No install. Requires **Python 3.8+** (already on most macOS/Linux; free on
Windows).

## Usage

```bash
# Redact (default): email -> [EMAIL_REDACTED], phone -> [PHONE_REDACTED], ...
python pii_scrub.py --input customers.csv

# Deterministic pseudonymization: same entity -> same token, per file
# (alice@example.com -> user_a8f3b2c1@redacted.local, consistently)
python pii_scrub.py --input customers.csv --mode pseudonymize

# Mask: keep only the last 4 characters
python pii_scrub.py --input customers.csv --mode mask

# See what would be scrubbed without writing anything
python pii_scrub.py --input customers.csv --dry-run
```

Output is written to `scrubbed/` by default (override with `--out-dir`).

## Self-test

```bash
python pii_scrub.py --demo
```

Generates realistic synthetic `CSV` / `JSON` / `JSONL` / `SQL` files under
`demo_output/`, scrubs them in both `redact` and `pseudonymize` modes, and
verifies **zero residual original PII**. Exit code `0` = all checks passed.

## Pro edition

The free edition scrubs one file at a time. The Pro edition adds a join-safe
cross-file pseudonymization vault (the same customer keeps the same token in
CSV, JSON and SQL), a GDPR/SOC2-style audit report, configurable custom
detectors, and a commercial-use license.

→ **[Get PII Scrub CLI Pro — $12 one-time](https://3275766967876.gumroad.com/l/lralaw)**

## Disclaimer

This tool helps you *reduce* PII exposure before sharing data. It is **not** a
GDPR compliance certification, and no tool can guarantee 100% detection of
free-text names or addresses. Final compliance responsibility remains yours.

## License

MIT — see [LICENSE](LICENSE).
