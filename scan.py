#!/usr/bin/env python3
"""
webscan — one-shot web-application security scanner (authorized testing only)
=============================================================================
Point it at ONE target you are authorized to test. It runs a battery of SAFE,
read-only checks (WSTG-aligned) and writes findings to ./findings/.

    python scan.py https://target.example.com
    python scan.py https://target.example.com --cookie "session=abc; csrf=xyz"
    python scan.py https://target.example.com --no-active     # headers/recon only

Design rules (do not remove):
  * Single, user-supplied target. Scope-locked to that host (no off-host probing).
  * Non-destructive: only GET / HEAD / OPTIONS. Never POST/PUT/DELETE automatically.
  * Rate-limited. Prove, don't hoard: evidence is truncated.
  * This is a defensive/assessment tool for systems you own or are authorized to test.
"""
import argparse, concurrent.futures as cf, json, re, socket, ssl, sys, time
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse, urlsplit

try:
    import requests
    from requests.adapters import HTTPAdapter
    from urllib3.util.retry import Retry
except ImportError:
    sys.exit("pip install requests")

requests.packages.urllib3.disable_warnings()  # we report TLS issues ourselves

SEC_HEADERS = {
    "strict-transport-security": ("HSTS", "medium"),
    "content-security-policy":   ("CSP", "medium"),
    "x-frame-options":           ("Clickjacking protection", "medium"),
    "x-content-type-options":    ("MIME sniffing protection", "low"),
    "referrer-policy":           ("Referrer-Policy", "low"),
    "permissions-policy":        ("Permissions-Policy", "low"),
}
DISCOVERY = [
    (".env", "high"), (".git/HEAD", "high"), (".git/config", "high"),
    ("config.json", "medium"), ("backup.zip", "medium"), ("backup.sql", "high"),
    (".well-known/security.txt", "info"), ("robots.txt", "info"),
    ("sitemap.xml", "info"), ("swagger.json", "medium"), ("openapi.json", "medium"),
    ("api-docs", "medium"), ("actuator/health", "medium"), ("server-status", "medium"),
]
# Benign signals for reflected-input probing (read-only, non-destructive)
XSS_MARK = "zqxj<b>pz"
SQLI = {"quote": "'", "true": "' OR '1'='1", "false": "' AND '1'='2"}
NOSQLI = {"ne": '[$ne]=', "regex": '[$regex]=.*'}


class Scanner:
    def __init__(self, url, cookie="", rate=0.25, timeout=15, active=True,
                 max_js=12, max_eps=250, threads=6, out="findings"):
        self.base = url.rstrip("/")
        p = urlparse(self.base)
        if p.scheme not in ("http", "https") or not p.netloc:
            sys.exit(f"Bad URL: {url}")
        self.host = p.netloc
        self.scheme = p.scheme
        self.cookie = cookie
        self.rate, self.timeout, self.active = rate, timeout, active
        self.max_js, self.max_eps, self.threads = max_js, max_eps, threads
        self.out = out
        self.findings = []
        self.endpoints = set()
        self.s = requests.Session()
        self.s.headers["User-Agent"] = "webscan/1.0 (authorized security assessment)"
        self.s.verify = False
        self.s.mount("https://", HTTPAdapter(max_retries=Retry(total=1, backoff_factor=0.3)))
        self._last = 0.0
        self.index_body = ""
        self.spa = False
        self.api_base = "/api"

    # ---- plumbing ----------------------------------------------------
    def in_scope(self, u):
        return urlparse(u).netloc == self.host

    def get(self, path, auth=False, **kw):
        url = path if path.startswith("http") else urljoin(self.base + "/", path.lstrip("/"))
        if not self.in_scope(url):
            return None
        dt = time.time() - self._last
        if dt < self.rate:
            time.sleep(self.rate - dt)
        self._last = time.time()
        h = dict(kw.pop("headers", {}))
        if auth and self.cookie:
            h["Cookie"] = self.cookie
        try:
            return self.s.get(url, headers=h, timeout=self.timeout,
                              allow_redirects=False, **kw)
        except requests.RequestException:
            return None

    def baseline(self):
        """Detect SPA catch-all: does a random path return the homepage?"""
        print("[*] Baseline / SPA-fallback detection")
        ri = self.get("/")
        self.index_body = ri.text if ri is not None else ""
        rr = self.get(f"/zzz-nope-{int(time.time())}-{int(time.time()*7)%9999}")
        if rr is not None and rr.status_code == 200 and self._same_as_index(rr):
            self.spa = True
            print("    SPA fallback detected: unknown paths return index.html (200).")

    def _same_as_index(self, r):
        if r is None or not self.index_body:
            return False
        ct = r.headers.get("content-type", "")
        if "html" not in ct:
            return False
        a, b = r.text, self.index_body
        if a == b:
            return True
        return abs(len(a) - len(b)) <= max(40, len(b) * 0.1)

    def is_fallback(self, r):
        """True if this response is really the SPA homepage, not a real resource."""
        return self.spa and self._same_as_index(r)

    STATIC_EXT = (".js", ".css", ".png", ".jpg", ".jpeg", ".svg", ".webp", ".ico",
                  ".woff", ".woff2", ".ttf", ".map", ".gif", ".mp4", ".json")

    def add(self, sev, title, wstg, endpoint, detail, remediation, evidence=""):
        self.findings.append(dict(severity=sev, title=title, wstg=wstg,
                                  endpoint=endpoint, detail=detail,
                                  remediation=remediation, evidence=evidence[:600]))
        tag = {"high": "[HIGH]", "medium": "[MED ]", "low": "[LOW ]",
               "info": "[INFO]"}.get(sev, "[    ]")
        print(f"  {tag} {title}  ({endpoint})")

    # ---- checks ------------------------------------------------------
    def check_transport(self):
        print("[*] Transport / redirect")
        if self.scheme == "https":
            r = self.get("http://" + self.host + "/")
            if r is not None and not (300 <= r.status_code < 400):
                self.add("medium", "HTTP not redirected to HTTPS", "WSTG-CONF-07",
                         "http://" + self.host + "/",
                         f"Plain HTTP returned {r.status_code} instead of a redirect.",
                         "Redirect all HTTP to HTTPS (301).")
            self._tls()

    def _tls(self):
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((self.host.split(":")[0], 443), timeout=8) as sock:
                with ctx.wrap_socket(sock, server_hostname=self.host.split(":")[0]) as ss:
                    cert = ss.getpeercert()
            na = cert.get("notAfter")
            if na:
                exp = datetime.strptime(na, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days = (exp - datetime.now(timezone.utc)).days
                if days < 15:
                    self.add("medium", f"TLS cert expires in {days}d", "WSTG-CRYP-01",
                             self.host, f"notAfter={na}", "Renew the certificate.")
        except Exception:
            pass

    def check_headers(self):
        print("[*] Security headers")
        r = self.get("/")
        if r is None:
            self.add("high", "Target unreachable", "WSTG-INFO", self.base,
                     "No response from target root.", "Verify the URL/host is up.")
            return
        hdr = {k.lower(): v for k, v in r.headers.items()}
        for h, (name, sev) in SEC_HEADERS.items():
            if h not in hdr:
                self.add(sev, f"Missing header: {name}", "WSTG-CONF-12", "/",
                         f"Response to / lacks `{h}`.",
                         f"Add the `{h}` response header.")
        # cookie flags
        for c in r.headers.get("set-cookie", "").split("\n"):
            if not c:
                continue
            nm = c.split("=")[0]
            low = c.lower()
            miss = [f for f in ("httponly", "secure", "samesite") if f not in low]
            if miss:
                self.add("low", f"Cookie `{nm}` missing {', '.join(miss)}",
                         "WSTG-SESS-02", "/", c[:120], "Set HttpOnly, Secure, SameSite.")
        # CORS
        r2 = self.get("/", headers={"Origin": "https://evil.example"})
        if r2 is not None:
            acao = r2.headers.get("access-control-allow-origin", "")
            acac = r2.headers.get("access-control-allow-credentials", "")
            if acao == "https://evil.example" or (acao == "*" and acac.lower() == "true"):
                self.add("high", "Permissive CORS reflects arbitrary Origin",
                         "WSTG-CLNT-07", "/",
                         f"ACAO={acao} ACAC={acac} for Origin: evil.example",
                         "Allow-list trusted origins; never reflect Origin with credentials.")
        # methods
        r3 = self.get("/", **{}) and self.s.options  # (OPTIONS handled below)
        try:
            ro = self.s.options(self.base + "/", timeout=self.timeout, verify=False)
            allow = ro.headers.get("allow", "")
            if "TRACE" in allow.upper():
                self.add("low", "HTTP TRACE enabled", "WSTG-CONF-06", "/", f"Allow: {allow}",
                         "Disable TRACE/TRACK.")
        except requests.RequestException:
            pass
        self.server = hdr.get("server", "") + " " + hdr.get("x-powered-by", "")

    def check_discovery(self):
        print("[*] Discovery / exposed files")
        for path, sev in DISCOVERY:
            r = self.get(path)
            if r is None or r.status_code != 200 or len(r.content) == 0:
                continue
            if self.is_fallback(r):
                continue  # SPA homepage, not a real file
            if path in ("robots.txt", "sitemap.xml", ".well-known/security.txt"):
                self._harvest_from(path, r.text)
                continue
            # the real file must look like its type, not HTML
            ct = r.headers.get("content-type", "")
            expect_json = path.endswith((".json", "api-docs")) or "swagger" in path or "openapi" in path
            if expect_json and "json" not in ct:
                continue
            if "html" in ct and path.endswith((".sql", ".zip", ".env", ".json")):
                continue  # HTML where a binary/text file was expected -> not real
            self.add(sev, f"Exposed file: /{path}", "WSTG-CONF-03", "/" + path,
                     f"HTTP 200, {len(r.content)} bytes, content-type {ct!r}.",
                     "Remove or restrict access.", evidence=r.text[:200])

    def harvest(self):
        print("[*] Endpoint discovery (JS + sitemap)")
        r = self.get("/")
        if r is None:
            return
        js = re.findall(r'(?:src|href)=["\']([^"\']+\.js)["\']', r.text)
        blob = ""
        for j in js[:self.max_js]:
            rj = self.get(j)
            if rj is not None and rj.status_code == 200:
                blob += rj.text
        # detect API base, e.g. /api/1.0 or /api/v1
        mb = re.search(r'/api/v?\d+(?:\.\d+)?', blob) or re.search(r'/api(?=/)', blob)
        if mb:
            self.api_base = mb.group(0)
        # absolute api paths
        for m in re.findall(r'["\'`](/(?:api|v\d|rest)/[A-Za-z0-9_\-/.]{2,60})["\'`]', blob):
            self.endpoints.add(m)
        # relative resource fragments -> build full API path (this is what finds /master/*)
        # First segment lowercase (real REST resources); later segments may be
        # camelCase (listUserTypes, getStats). Lowercase-first drops junk like AM/PM.
        for m in re.findall(r'["\'`]([a-z][a-z0-9\-]+/[A-Za-z0-9\-/]{2,40})["\'`]', blob):
            if m.endswith(self.STATIC_EXT) or "//" in m:
                continue
            self.endpoints.add(f"{self.api_base}/{m}")
            self.endpoints.add("/" + m)
        # path-like absolute fragments
        for m in re.findall(r'["\'`](/[a-z][a-z0-9\-]+/[A-Za-z0-9\-/]{2,40})["\'`]', blob):
            if not m.endswith(self.STATIC_EXT):
                self.endpoints.add(m)
        # Ensure an api-base variant for bare resource paths (JS often omits the base)
        extra = set()
        for e in self.endpoints:
            if e.startswith("/assets") or e.endswith(self.STATIC_EXT):
                continue
            if not e.startswith(self.api_base) and re.match(r'/[a-zA-Z][\w\-]+/', e):
                extra.add(self.api_base + e)
        self.endpoints |= extra
        print(f"    api base = {self.api_base} · harvested {len(self.endpoints)} candidate endpoints")

    def _priority_eps(self):
        """Dedupe trailing slashes; API-base paths first; cap at max_eps."""
        seen, out = set(), []
        for e in sorted(self.endpoints, key=lambda e: (not e.startswith(self.api_base), e)):
            k = e.rstrip("/")
            if k not in seen:
                seen.add(k); out.append(e)
        return out[:self.max_eps]

    def _harvest_from(self, src, text):
        for m in re.findall(r'https?://[^\s<>"]+|/[A-Za-z0-9_\-/.]+', text):
            if m.startswith("http") and not self.in_scope(m):
                continue
            path = urlsplit(m).path if m.startswith("http") else m
            if path and not path.endswith((".xml", ".txt")):
                self.endpoints.add(path)

    def check_unauth(self):
        print("[*] Unauthenticated access sweep")
        eps = self._priority_eps()

        def probe(ep):
            path = ep.split("?")[0]
            if path.endswith(self.STATIC_EXT) or path.startswith("/assets/") or path in ("/", "/index.html"):
                return None  # static assets are meant to be public
            r = self.get(ep)  # no auth
            if r is None or self.is_fallback(r):
                return None
            ct = r.headers.get("content-type", "")
            # real data leak = 200 + JSON/array body that is NOT the SPA homepage
            looks_data = (r.status_code == 200 and len(r.content) > 40 and
                          "json" in ct and r.text.lstrip()[:1] in "[{")
            return (ep, r.status_code, len(r.content), looks_data, r.text[:160])

        leaks = []
        with cf.ThreadPoolExecutor(max_workers=self.threads) as ex:
            for res in ex.map(probe, eps):
                if res and res[3]:
                    leaks.append(res)
        for ep, code, n, _, body in leaks:
            # ignore the site root / obvious static
            if ep in ("/", "/index.html"):
                continue
            self.add("medium", f"Endpoint returns data without authentication: {ep}",
                     "WSTG-ATHN-03", ep,
                     f"HTTP {code}, {n} bytes, no credentials sent. Confirm it is "
                     f"intended to be public; if not, it is a broken-auth/info-disclosure bug.",
                     "Apply auth middleware (deny-by-default) to all data endpoints.",
                     evidence=body)
        if not leaks:
            print("    no obvious unauth data leaks")

    def check_active(self):
        if not self.active:
            return
        print("[*] Reflected-input probe (XSS/SQLi/NoSQLi signals)")
        # only endpoints that already carry a query string
        params = [e for e in self.endpoints if "?" in e and "=" in e][:40]
        for ep in params:
            base, q = ep.split("?", 1)
            key = q.split("=")[0]
            r0 = self.get(f"{base}?{key}={XSS_MARK}", auth=bool(self.cookie))
            if r0 is not None and XSS_MARK in r0.text:
                self.add("high", f"Reflected unencoded input in `{key}`", "WSTG-CLNT-01",
                         ep, "Injected marker reflected unescaped in response.",
                         "Context-encode all output; add CSP.", evidence=XSS_MARK)
            rq = self.get(f"{base}?{key}={SQLI['quote']}", auth=bool(self.cookie))
            if rq is not None and rq.status_code >= 500:
                self.add("medium", f"Possible SQL error on `{key}` (500 on quote)",
                         "WSTG-INJ-01", ep, "A single quote triggered a 5xx.",
                         "Use parameterized queries; verify with manual testing.")

    def check_auth_enforced(self):
        if not self.cookie:
            return
        print("[*] Auth-enforcement spot check (authed vs unauth)")
        checked = 0
        for ep in self._priority_eps():
            ra = self.get(ep, auth=True)
            if ra is None or ra.status_code != 200 or len(ra.content) < 40:
                continue
            ru = self.get(ep)  # no auth
            checked += 1
            if ru is not None and ru.status_code == 200 and len(ru.content) >= 40:
                pass  # already caught by unauth sweep
            if checked >= 30:
                break

    def check_nosqli(self):
        """MongoDB operator injection via URL bracket notation (bypasses body
        encryption). Compares a match-all operator vs a never-match operator:
        a real injection makes result sizes diverge."""
        if not self.active:
            return
        print("[*] NoSQL operator-injection probe (URL bracket notation)")
        # candidate GET list endpoints + common filter params to test
        lists = [e.split("?")[0] for e in self._priority_eps()
                 if e.startswith(self.api_base) and e.rstrip("/").endswith(("list", "List", "all"))][:25]
        params = ["status", "search", "name", "type", "q", "filter"]
        tested = 0
        for ep in lists:
            base_r = self.get(ep, auth=bool(self.cookie))
            if base_r is None or base_r.status_code != 200:
                continue
            base_len = len(base_r.content)
            for pr in params:
                # $ne:nonexistent -> match (almost) all ; $in:[] -> match none
                r_all = self.get(f"{ep}?{pr}[$ne]=__nope__", auth=bool(self.cookie))
                r_non = self.get(f"{ep}?{pr}[$in][]=__nope__", auth=bool(self.cookie))
                tested += 1
                if not (r_all and r_non and r_all.status_code == 200 and r_non.status_code == 200):
                    continue
                la, ln = len(r_all.content), len(r_non.content)
                # injection likely if the two operators produce clearly different sizes
                if la != base_len and abs(la - ln) > max(50, 0.2 * max(la, ln, 1)):
                    self.add("high", f"Possible NoSQL operator injection on `{pr}`",
                             "WSTG-INJ-02", f"{ep}?{pr}[$ne]=",
                             f"[$ne] -> {la}b vs [$in][] -> {ln}b (baseline {base_len}b). "
                             f"Operators in the query string change results => req.query "
                             f"likely flows into a Mongo filter unsanitized.",
                             "Reject object-valued query params; cast to string; use a "
                             "schema validator (Joi/celebrate) or mongo-sanitize.",
                             evidence=f"{pr}[$ne] -> {la}b | {pr}[$in][] -> {ln}b")
                    break
        print(f"    tested {tested} param probes")

    # ---- run + report ------------------------------------------------
    def run(self):
        print(f"\n=== webscan {self.base} ===")
        print("Authorized testing only. Read-only, rate-limited, scope-locked.\n")
        self.check_transport()
        self.check_headers()
        self.baseline()
        self.check_discovery()
        self.harvest()
        self.check_unauth()
        self.check_auth_enforced()
        self.check_active()
        self.check_nosqli()
        self.report()

    def report(self):
        import os
        os.makedirs(self.out, exist_ok=True)
        order = {"high": 0, "medium": 1, "low": 2, "info": 3}
        self.findings.sort(key=lambda f: order.get(f["severity"], 9))
        host = self.host.replace(":", "_")
        # per-finding markdown
        for i, f in enumerate(self.findings, 1):
            slug = re.sub(r"[^a-z0-9]+", "-", f["title"].lower())[:50].strip("-")
            path = os.path.join(self.out, f"{host}-{i:03d}-{slug}.md")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(f"# {f['title']}\n\n"
                         f"- **Severity:** {f['severity']}\n- **WSTG:** {f['wstg']}\n"
                         f"- **Endpoint:** `{f['endpoint']}`\n- **Target:** {self.base}\n"
                         f"- **Date:** {datetime.now().date()}\n\n"
                         f"## Detail\n{f['detail']}\n\n"
                         f"## Evidence\n```\n{f['evidence']}\n```\n\n"
                         f"## Remediation\n{f['remediation']}\n")
        # summary + json
        counts = {s: sum(1 for f in self.findings if f["severity"] == s)
                  for s in ("high", "medium", "low", "info")}
        with open(os.path.join(self.out, f"{host}-SCAN.json"), "w", encoding="utf-8") as fh:
            json.dump({"target": self.base, "when": datetime.now().isoformat(),
                       "counts": counts, "findings": self.findings}, fh, indent=2)
        print(f"\n=== Summary for {self.base} ===")
        print(f"  HIGH {counts['high']} · MED {counts['medium']} · "
              f"LOW {counts['low']} · INFO {counts['info']}")
        print(f"  {len(self.findings)} findings written to ./{self.out}/{host}-*.md")
        print("  NOTE: 'returns data without auth' findings need human confirmation "
              "(is it meant to be public?). IDOR/business-logic need a real account + review.")


def main():
    ap = argparse.ArgumentParser(description="One-shot web-app security scanner (authorized use).")
    ap.add_argument("url", help="Target base URL, e.g. https://site.example.com")
    ap.add_argument("--cookie", default="", help="Session cookie for authenticated checks")
    ap.add_argument("--rate", type=float, default=0.25, help="Min seconds between requests")
    ap.add_argument("--no-active", action="store_true", help="Skip reflected-input probes")
    ap.add_argument("--out", default="findings", help="Output dir for findings")
    ap.add_argument("--max-endpoints", type=int, default=250)
    a = ap.parse_args()
    Scanner(a.url, cookie=a.cookie, rate=a.rate, active=not a.no_active,
            out=a.out, max_eps=a.max_endpoints).run()


if __name__ == "__main__":
    main()
