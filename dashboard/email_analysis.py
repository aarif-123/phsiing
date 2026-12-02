"""
Email Analysis Page for PhishGuard SOC Dashboard.
Analyzes email headers, body content, and embedded URLs for phishing indicators.
"""

import streamlit as st
import requests
import time

API_BASE_URL = "http://localhost:8000"


def render_email_analysis_page():
    """Render the email analysis page with phishing detection."""
    st.title("📧 Email Threat Analysis")
    st.markdown("Paste email headers, body, or suspicious content for multi-layer phishing evaluation.")

    # Email input form
    with st.form("email_analysis_form"):
        col1, col2 = st.columns(2)
        with col1:
            email_subject = st.text_input(
                "Email Subject",
                placeholder="Urgent: AICTE Scholarship KYC Verification Required",
                help="Subject line of the suspicious email"
            )
        with col2:
            sender = st.text_input(
                "Sender Address",
                placeholder="noreply@aicte-scholarship-verify.xyz",
                help="From address (may be spoofed)"
            )

        email_body = st.text_area(
            "Email Body / Content",
            height=200,
            placeholder="Paste the full email content here...\n\nExample:\nDear Student,\n\nYour AICTE scholarship KYC is pending. Click here to verify: http://aicte-scholarship-kyc.top/verify\n\nUrgent action required within 24 hours!",
            help="Full email body including any URLs"
        )

        extract_urls = st.checkbox("Auto-extract and scan URLs from email", value=True)

        submitted = st.form_submit_button("🔍 Analyze Email", type="primary")

    if submitted:
        if not email_body.strip() and not email_subject.strip():
            st.warning("Please provide at least email subject or body content.")
            return

        # Extract URLs from email body if checkbox is enabled
        import re
        url = "https://example.com"  # Default placeholder
        if extract_urls:
            urls = re.findall(r'https?://[^\s<>"\']+', email_body)
            if urls:
                url = urls[0]  # Use first URL found

        with st.spinner("Analyzing email across 4-Layer Hybrid Defense Pipeline..."):
            try:
                scan_data = {
                    "url": url,
                    "email_subject": email_subject,
                    "email_content": email_body,
                    "source": "SOC_DASHBOARD"
                }

                t0 = time.perf_counter()
                resp = requests.post(
                    f"{API_BASE_URL}/api/v1/scan/email",
                    json=scan_data,
                    timeout=10.0
                )
                elapsed = (time.perf_counter() - t0) * 1000.0

                if resp.status_code == 200:
                    v = resp.json()
                    st.success(f"Analysis Complete in {elapsed:.1f} ms")

                    colA, colB, colC = st.columns(3)
                    with colA:
                        verdict = v["verdict"]
                        if verdict == "PHISHING":
                            st.metric("Verdict", verdict, delta="🔴 HIGH RISK", delta_color="inverse")
                        elif verdict == "SUSPICIOUS":
                            st.metric("Verdict", verdict, delta="🟡 REVIEW", delta_color="off")
                        else:
                            st.metric("Verdict", verdict, delta="🟢 CLEAR", delta_color="normal")
                    with colB:
                        st.metric("Risk Score", f"{(v['risk_score']*100):.1f}%")
                    with colC:
                        st.metric("Layer Reached", v["layer_reached"])

                    from explanations import build_scan_explanation
                    explanation = build_scan_explanation(v)
                    st.subheader("Why this result?")
                    st.info(explanation["summary"])
                    st.markdown(f"**How the scan reached this result:** {explanation['method']}")

                    reasons = v.get("evidence", {}).get("reasons", [])
                    if reasons:
                        st.markdown("**Evidence observed**")
                        for reason in reasons:
                            st.markdown(f"- {reason}")

                    if email_body or email_subject:
                        st.subheader("📧 Email-Specific Analysis")
                        urgency_indicators = []
                        urgent_keywords = ["urgent", "immediate", "expire", "24 hour", "cancel", "verify now", "act now", "deadline"]
                        body_lower = (email_body + " " + email_subject).lower()
                        for kw in urgent_keywords:
                            if kw in body_lower:
                                urgency_indicators.append(kw)
                        
                        if urgency_indicators:
                            st.warning(f"⚠️ Urgency keywords detected: {', '.join(urgency_indicators)}")
                        else:
                            st.success("✅ No obvious urgency manipulation detected")

                        pii_patterns = ["aadhaar", "pan card", "ssn", "social security", "credit card", "cvv", "password"]
                        pii_found = [p for p in pii_patterns if p in body_lower]
                        if pii_found:
                            st.error(f"🚨 PII harvesting indicators: {', '.join(pii_found)}")

                        brands = ["aicte", "sbi", "digilocker", "incometax", "scholarship", "nic", "gov.in"]
                        for brand in brands:
                            if brand in body_lower or brand in email_subject.lower():
                                st.warning(f"⚠️ Brand reference detected: {brand.upper()}")

                    if v.get("evidence", {}).get("hard_policy_triggered"):
                        st.error("🛡️ **Hard Policy Override**: Deterministic brand-protection rule triggered!")

                    if v.get("cached"):
                        st.warning("⚠️ This verdict came from cache. New email context was not re-analyzed.")

                    with st.expander("Granular Latency & Telemetry"):
                        st.json(v["latency"])

                else:
                    st.error(f"API Error ({resp.status_code}): {resp.text}")

            except requests.exceptions.ConnectionError:
                st.error("❌ Cannot connect to backend API. Ensure FastAPI is running on port 8000.")
            except Exception as e:
                st.error(f"Analysis failed: {e}")

    st.divider()
    with st.expander("ℹ️ How Email Analysis Works"):
        st.markdown("""
        **4-Layer Analysis Pipeline for Emails:**
        
        1. **L1 Cache** - Checks if email content/URLs were previously analyzed
        2. **L2 Fast-Gate** - LightGBM model analyzes:
           - URL lexical features (if URLs present)
           - NLP urgency scoring
           - Brand impersonation heuristics
        3. **L3 Graph Engine** - DNS recon on extracted domains
        4. **L4 LangGraph Agent** - Full agentic analysis for ambiguous cases
        
        **Detection Capabilities:**
        - Urgency/social engineering language
        - PII harvesting (Aadhaar, PAN, SSN, credentials)
        - Brand impersonation (AICTE, SBI, DigiLocker, etc.)
        - Hidden prompt injection attempts
        - Malicious URL extraction and scanning
        
        **Note:** For full email header analysis (SPF/DKIM/DMARC), 
        use the `/api/v1/scan/email` endpoint directly with parsed headers.
        """)


if __name__ == "__main__":
    import streamlit as st
    render_email_analysis_page()
