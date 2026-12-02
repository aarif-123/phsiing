import requests
import json

tests = [
    ("https://www.aicte-india.org", "AICTE Official"),
    ("http://192.168.1.100/login.php", "IP Host"),
    ("https://xn--pple-43d.com/login", "Punycode"),
    ("https://sbi.phishersite.top/verify", "Brand in Subdomain"),
    ("https://www.google.com", "Google Benign"),
    ("http://paypal-verify.xyz/login", "PayPal Phishing"),
]

print("Testing API endpoints...")
print("-" * 80)

for url, name in tests:
    r = requests.post('http://localhost:8000/api/v1/scan/url', json={'url': url}, timeout=30)
    d = r.json()
    print(f"{name:25s} | {d['verdict']:10s} | Risk: {d['risk_score']:.3f} | Latency: {d['latency']['total_ms']:.1f}ms | Layer: {d['layer_reached']}")

print("-" * 80)
print("\nTesting with email content...")

email_tests = [
    ("https://example.com", "Urgent: Account suspended. Verify now.", "Security Alert"),
    ("https://www.google.com", "Here is your document for tomorrow.", "Project Doc"),
]

for url, content, subject in email_tests:
    r = requests.post('http://localhost:8000/api/v1/scan/url', json={
        'url': url, 'email_content': content, 'email_subject': subject
    }, timeout=30)
    d = r.json()
    print(f"URL: {url:30s} | Subject: {subject:20s} | Verdict: {d['verdict']:10s} | Risk: {d['risk_score']:.3f} | Layer: {d['layer_reached']}")

print("\nDone!")