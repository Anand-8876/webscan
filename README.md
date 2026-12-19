# webscan

A single-file web-application security scanner in Python. Point it at **one site you own or are authorized to test**, and it runs a battery of safe, read-only checks aligned with the [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/) (WSTG), then writes one Markdown finding per issue plus a JSON report.

I built this to learn how automated baseline scanners (OWASP ZAP, Nikto) actually work under the hood: scope-locking, non-destructive probing, endpoint discovery and evidence capture.

> ⚠️ **Authorized use only.** Run it against systems you own or have **written permission** to test. Scanning systems you don't control may be illegal.

## What it checks

| Area | Check |
|---|---|
| Transport | HTTP→HTTPS redirect behaviour, TLS certificate expiry |
| Headers | HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy |
| Cookies | `Secure`, `HttpOnly`, `SameSite` flags |
| CORS | Reflects an arbitrary `Origin` (permissive CORS) |
| Exposed files | `.env`, `.git/`, backups, `swagger.json` / `openapi.json`, Spring `actuator`, `server-status` |
| Endpoint discovery | Harvests API paths from JavaScript bundles and `sitemap.xml`, auto-detects the API base |
| Access control | Unauthenticated-access sweep — flags endpoints that return data with no session |
| Injection signals | Reflected-input XSS/SQLi probe on query params; NoSQL operator-injection probe (URL bracket notation) |

Flags are **signals, not proof** — the tool points at what to verify; a human confirms.

## Design rules

- **One target, scope-locked.** It only touches the host you give it; it never wanders off-host.
- **Non-destructive.** Only `GET` / `HEAD` / `OPTIONS`. It never auto-sends `POST` / `PUT` / `DELETE`.
- **Rate-limited.** A configurable delay between requests.
- **Evidence, not hoarding.** Captured response bodies are truncated to what proves the finding.

## Usage

```bash
pip install -r requirements.txt

python scan.py https://target.example.com                         # full scan
python scan.py https://target.example.com --no-active             # headers / recon only
python scan.py https://target.example.com --cookie "session=..."  # authenticated checks
python scan.py https://target.example.com --rate 0.5 --out results
```

| Option | Default | Meaning |
|---|---|---|
| `--cookie` | — | Session cookie, to test authenticated endpoints |
| `--rate` | `0.25` | Minimum seconds between requests |
| `--no-active` | off | Skip the reflected-input probes |
| `--out` | `findings` | Output directory for the report |
| `--max-endpoints` | `250` | Cap on harvested endpoints to probe |

Output lands in `./findings/`: one `*.md` per issue and a `<host>-SCAN.json` summary.

## Stack

Python 3 · `requests` · standard library (`ssl`, `socket`, `concurrent.futures`). No heavy dependencies.

## License

MIT — see [LICENSE](LICENSE).
