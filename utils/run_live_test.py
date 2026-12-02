import json
import sys
import time
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from backend.app.cache.sqlite_store import SQLiteStore
from backend.app.fast_gate.gatekeeper import FastGatekeeper
from backend.app.schemas import VerdictType


sqlite_store = SQLiteStore()
gatekeeper = FastGatekeeper(sqlite_store=sqlite_store)

test_cases = [
    ("Google Homepage", "https://www.google.com", None, None, "BENIGN", "benign"),
    ("GitHub Repository", "https://github.com/user/repo", None, None, "BENIGN", "benign"),
    ("Government Site", "https://www.aicte-india.org", None, None, "BENIGN", "benign"),
    ("Bank Site HTTPS", "https://www.sbi.co.in", None, None, "BENIGN", "benign"),
    ("University Site", "https://www.iitb.ac.in", None, None, "BENIGN", "benign"),
    ("PayPal Phishing XYZ", "http://paypal-security-verification.xyz/login", None, None, "PHISHING", "phishing"),
    ("SBI Phishing Subdomain", "https://sbi.onlineservices.verify-account.malicious.com", None, None, "PHISHING", "phishing"),
    ("IP Address Host", "http://192.168.1.100/login.php", None, None, "PHISHING", "phishing"),
    ("Punycode Domain", "https://xn--pple-43d.com/login", None, None, "PHISHING", "phishing"),
    ("Credential Harvesting", "https://verify-account-login-update.phishersite.top/secure?token=abc", None, None, "PHISHING", "phishing"),
    ("Hex Obfuscation", "https://example.com/%6C%6F%67%69%6E", None, None, "PHISHING", "phishing"),
    ("AICTE Scholarship Phish", "https://aicte-scholarship-kyc-verify.com/login", None, None, "PHISHING", "phishing"),
    ("Short URL Suspicious", "https://bit.ly/verify-account", None, None, "SUSPICIOUS", "suspicious"),
    ("New TLD Mixed", "https://myapp.newtld.tech/dashboard", None, None, "SUSPICIOUS", "suspicious"),
    ("Benign URL + Urgent Email", "https://example.com", "Urgent: Your account will be suspended immediately. Click here to verify your identity and update your password within 24 hours.", "Security Alert - Action Required", "SUSPICIOUS", "email_urgent"),
    ("Phishing URL + Phishing Email", "http://paypal-verify.xyz/login", "Dear customer, your PayPal account has been limited. Please verify your identity immediately by clicking the link below. You have 24 hours before permanent suspension.", "URGENT: Account Verification Required", "PHISHING", "email_phishing"),
    ("Benign URL + Benign Email", "https://www.google.com", "Here is the document you requested for the project meeting tomorrow.", "Project Document", "BENIGN", "email_benign"),
    ("Scholarship Phishing Email", "https://scholarship-portal-verify.online/apply", "Congratulations! You have been approved for the AICTE scholarship. Urgent KYC verification required. Provide Aadhaar, PAN card, and bank details within 24 hours to claim disbursement.", "Scholarship Approved - KYC Required", "PHISHING", "email_phishing"),
]

print("=" * 80)
print("LIVE PERFORMANCE TEST - PHISHING DETECTION SYSTEM")
print("=" * 80)
print(f"Running {len(test_cases)} test cases...")
print()

results = []
for i, (name, url, email_content, email_subject, expected, category) in enumerate(test_cases, 1):
    start = time.perf_counter()
    verdict, risk, conf, features, reasons, gate_ms = gatekeeper.triage(url, email_content, email_subject)
    elapsed = (time.perf_counter() - start) * 1000

    verdict_str = verdict.value if isinstance(verdict, VerdictType) else str(verdict)
    passed = verdict_str == expected
    status = "PASS" if passed else "FAIL"

    result = {
        "test_id": i, "name": name, "category": category, "url": url,
        "has_email": email_content is not None, "expected": expected,
        "actual": verdict_str, "risk": round(risk, 4), "conf": round(conf, 4),
        "latency_ms": round(elapsed, 2), "gate_ms": round(gate_ms, 2),
        "passed": passed, "reasons": reasons,
        "features": {k: features.get(k) for k in ["url_length","domain_length","shannon_entropy_domain","suspicious_tld","has_suspicious_keywords","is_punycode","brand_in_subdomain","has_ip_address","https_flag"]}
    }
    results.append(result)

    print(f"[{i:2d}/{len(test_cases)}] {status} {name}")
    print(f"  URL: {url[:70]}...")
    if email_content: print(f"  Email: {email_subject[:60]}...")
    print(f"  Expected: {expected} | Actual: {verdict_str} | Risk: {risk:.4f} | Conf: {conf:.2f} | Latency: {elapsed:.2f}ms")
    if reasons: print(f"  Reasons: {'; '.join(reasons[:2])}")
    print()

# Summary
total = len(results)
avg_lat = sum(r["latency_ms"] for r in results) / total
verdicts = {}
for r in results: verdicts[r["actual"]] = verdicts.get(r["actual"], 0) + 1

print("=" * 80)
print("PERFORMANCE SUMMARY")
print("=" * 80)
print(f"Total Requests: {total}")
print(f"Average Latency: {avg_lat:.2f} ms")
print("Verdict Distribution:")
for v, c in verdicts.items(): print(f"  {v}: {c} ({c/total*100:.1f}%)")

# Percentiles
lats = sorted(r["latency_ms"] for r in results)
print(f"P50: {lats[len(lats)//2]:.2f}ms, P95: {lats[int(len(lats)*0.95)]:.2f}ms, P99: {lats[int(len(lats)*0.99)]:.2f}ms")

# Risk stats
risks = [r["risk"] for r in results]
print(f"Risk: Min={min(risks):.4f}, Max={max(risks):.4f}, Avg={sum(risks)/len(risks):.4f}")

# Per-category
print()
print("PER-CATEGORY ANALYSIS")
cats = {}
for r in results:
    c = r["category"]
    if c not in cats: cats[c] = []
    cats[c].append(r)

for cat, entries in cats.items():
    t = len(entries)
    p = sum(1 for e in entries if e["passed"])
    al = sum(e["latency_ms"] for e in entries) / t
    ar = sum(e["risk"] for e in entries) / t
    print(f"{cat.upper()} ({t}): Acc={p}/{t} ({p/t*100:.1f}%), AvgLat={al:.2f}ms, AvgRisk={ar:.4f}")

# SLA
gate_lats = [r["gate_ms"] for r in results]
sla_ok = sum(1 for l in gate_lats if l < 50)
print()
print("SLA CHECK (<50ms Layer 2):")
print(f"Gatekeeper <50ms: {sla_ok}/{len(gate_lats)} ({sla_ok/len(gate_lats)*100:.1f}%)")
print(f"Max Gate: {max(gate_lats):.2f}ms, Avg Gate: {sum(gate_lats)/len(gate_lats):.2f}ms")
print(f"E2E <50ms: {sum(1 for l in lats if l < 50)}/{total} ({sum(1 for l in lats if l < 50)/total*100:.1f}%)")
print(f"Max E2E: {max(lats):.2f}ms, Avg E2E: {sum(lats)/total:.2f}ms")

# Save log
log_file = Path("live_test_log.json")
log_entries = [{**r, "timestamp": datetime.now().isoformat()} for r in results]
log_file.write_text(json.dumps(log_entries, indent=2))
print(f"\nLog saved to: {log_file}")
