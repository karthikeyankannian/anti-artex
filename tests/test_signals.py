"""Checks that the Splunk regexes classify requests the same way as the
original Sentinel KQL regexes. Synthetic samples only - this proves the port
is faithful, not that either query catches a real ARTEX intrusion.

Run: python3 tests/test_signals.py
"""
import re
import sys
from urllib.parse import unquote

# Original KQL patterns (Rajvardhan Patel's gist)
KQL = {
    1: r"(^|/)(cl1217\.jsp|f1219a\.jsp|z1219\.jsp|artx_s5\.php|zzartx0000\.php|artex-probe-[0-9]{5})",
    2: r"(?i)(^|[^a-z])(artex|artx)([^a-z]|probe|verify|$)|scopeweaver|antifox-|spa-api-recon",
    3: r"zzz-nonexistent|zz-?notexist-|artx-nonexistent|state=notvalidb64|(ey|lc)jhbgcioijub25li(n0\.|iwi)",
    4: r"webhook\.site|dnslog\.cn|interact\.sh|oast\.(me|fun|pro|live|site)",
    5: r"(?i)^norma/|reconprobe/",
}
# Splunk patterns as shipped in macros.conf (applied to lower-cased values)
SPL = {
    1: r"(^|/)(cl1217[.]jsp|f1219a[.]jsp|z1219[.]jsp|artx_s5[.]php|zzartx0000[.]php|artex-probe-[0-9]{5})",
    2: r"(^|[^a-z])(artex|artx)(probe|verify|(?![a-z]))|scopeweaver|antifox-|spa-api-recon",
    3: r"zzz-nonexistent|zz-?notexist-|artx-nonexistent|state=notvalidb64|(ey|lc)jhbgcioijub25li(n0[.]|iwi)",
    4: r"webhook[.]site|dnslog[.]cn|interact[.]sh|oast[.](me|fun|pro|live|site)",
    5: r"^norma/|reconprobe/",
}
ON_UA = {2, 5}


def classify(pats, url, ua, lower_ua):
    u = unquote(url).lower()
    a = ua.lower() if lower_ua else ua
    for sig in (1, 2, 3, 4, 5):
        if re.search(pats[sig], a if sig in ON_UA else u):
            return sig
    return None


# (url, user agent, expected signal)
SAMPLES = [
    ("/uploads/cl1217.jsp", "Mozilla/5.0", 1),
    ("/app/F1219A.JSP?cmd=id", "Mozilla/5.0", 1),
    ("/static/artex-probe-48213.txt", "curl/8.4", 1),
    ("/static/artex-probe-4821.txt", "curl/8.4", None),
    ("/x/zzartx0000.php", "Mozilla/5.0", 1),
    ("/xcl1217.jsp", "Mozilla/5.0", None),
    ("/", "artex-readonly/1.0", 2),
    ("/", "artex-auth-pentest", 2),
    ("/", "ARTEX-enrich/2.1", 2),
    ("/", "Mozilla/5.0 (spa-api-recon)", 2),
    ("/", "ArtxProbe", 2),
    ("/", "artexverify", 2),
    ("/", "scopeweaver/0.3", 2),
    ("/", "antifox-agent", 2),
    ("/", "Vortex/1.0", None),
    ("/", "artexa/1.0", None),
    ("/", "Mozilla/5.0 Cartex", None),
    ("/zzz-nonexistent-xyz123", "Mozilla/5.0", 3),
    ("/zznotexist-1", "Mozilla/5.0", 3),
    ("/zz-notexist-abc", "Mozilla/5.0", 3),
    ("/cb?state=notvalidb64", "Mozilla/5.0", 3),
    ("/api?token=eyJhbGciOiJub25lIn0.eyJzdWIiOiJhIn0.", "Mozilla/5.0", 3),
    ("/api?token=eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.e30.", "Mozilla/5.0", 3),
    ("/api?token=eyJhbGciOiJIUzI1NiJ9.e30.abc", "Mozilla/5.0", None),
    ("/r?u=https%3A%2F%2Fwebhook.site%2Fabc", "Mozilla/5.0", 4),
    ("/r?u=http://x.oast.fun/", "Nuclei", 4),
    ("/r?u=http://x.oast.com/", "Nuclei", None),
    ("/", "norma/0.4", 5),
    ("/", "ReconProbe/1.0", 5),
    ("/", "abnorma/0.4", None),
    ("/index.html", "Mozilla/5.0 (Windows NT 10.0)", None),
    # priority: file name beats user agent
    ("/a/z1219.jsp", "artex-pentest/1.0", 1),
]

bad = 0
for url, ua, want in SAMPLES:
    k = classify(KQL, url, ua, lower_ua=False)
    s = classify(SPL, url, ua, lower_ua=True)
    ok = (k == s == want)
    bad += not ok
    print(f"{'ok  ' if ok else 'FAIL'} want={want} kql={k} spl={s}  {url}  |  {ua}")
print(f"\n{len(SAMPLES) - bad}/{len(SAMPLES)} samples agree")
sys.exit(1 if bad else 0)
