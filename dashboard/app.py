
"""
Real-Time SOC Analyst Dashboard for Phishing Detection & Prevention System.
Built with Streamlit & PyVis.

SIH25159 - AICTE
"""

import time
from html import escape
from urllib.parse import urlparse

import requests
import streamlit as st
import streamlit.components.v1 as components
import pandas as pd
import matplotlib.pyplot as plt

from pyvis.network import Network

from explanations import build_scan_explanation
from email_analysis import render_email_analysis_page


# ============================================================
# CONFIGURATION
# ============================================================

API_BASE_URL = "http://localhost:8000"
REQUEST_TIMEOUT = 5.0

st.set_page_config(
    page_title="SOC Analyst Dashboard | PhishGuard AI",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)


# ============================================================
# CUSTOM STYLING
# ============================================================

st.markdown(
    """
    <style>
        .metric-card {
            background-color: #1e293b;
            padding: 16px;
            border-radius: 10px;
            border-left: 4px solid #38bdf8;
        }

        .phish-badge {
            color: #ef4444;
            font-weight: bold;
        }

        .safe-badge {
            color: #10b981;
            font-weight: bold;
        }
    </style>
    """,
    unsafe_allow_html=True
)


# ============================================================
# API HELPERS
# ============================================================

def check_api_health():
    """Check whether the backend API is available."""

    try:
        response = requests.get(
            f"{API_BASE_URL}/healthz",
            timeout=1.0
        )

        return response.status_code == 200

    except requests.RequestException:
        return False


def fetch_incidents(limit=20):
    """Fetch recent incidents from the backend."""

    try:
        response = requests.get(
            f"{API_BASE_URL}/api/v1/incidents",
            params={"limit": limit},
            timeout=REQUEST_TIMEOUT
        )

        response.raise_for_status()

        data = response.json()

        # Support either a direct list or a wrapped response.
        if isinstance(data, list):
            return data

        if isinstance(data, dict):
            return data.get("incidents", data.get("items", []))

        return []

    except (requests.RequestException, ValueError):
        return []


def extract_domain(value):
    """Extract and normalize a domain from a URL or domain string."""

    value = value.strip()

    if not value:
        return None

    parsed = urlparse(
        value if "://" in value else f"//{value}"
    )

    domain = parsed.hostname

    if not domain:
        return None

    return domain.lower().rstrip(".")


# ============================================================
# SIDEBAR
# ============================================================

api_status = check_api_health()

st.sidebar.image(
    "https://img.icons8.com/fluency/96/shield.png",
    width=64
)

st.sidebar.title("PhishGuard SOC")

st.sidebar.markdown("**IEEE Hybrid 4-Layer Defense**")

if api_status:
    st.sidebar.success("● Gateway Online (Port 8000)")
else:
    st.sidebar.warning("○ Backend Offline / Standalone Mode")


st.sidebar.divider()

nav_choice = st.sidebar.radio(
    "Navigation",
    [
        "Live Incidents Feed",
        "Interactive URL Scanner",
        "Email Analysis",
        "Ego-Graph Visualizer",
        "Whitelist Management"
    ]
)

st.sidebar.divider()

st.sidebar.caption(
    "SIH25159 - AICTE Production System v1.0"
)


# ============================================================
# VIEW 1: LIVE INCIDENTS FEED
# ============================================================

if nav_choice == "Live Incidents Feed":

    st.title("🛡️ SOC Threat Telemetry & Incident Feed")

    st.markdown(
        "Real-time telemetry captured from Chrome Extension "
        "and Gateway scan events."
    )

    # --------------------------------------------------------
    # HIGH-LEVEL METRICS
    # --------------------------------------------------------

    st.info(
        "The following summary metrics are illustrative demo values. "
        "Connect them to backend telemetry before presenting them "
        "as live production statistics."
    )

    col1, col2, col3, col4 = st.columns(4)

    with col1:
        st.metric(
            "Threats Quarantined",
            "1,248",
            "+12 today"
        )

    with col2:
        st.metric(
            "Avg Fast-Gate Latency",
            "1.42 ms",
            "-0.15 ms"
        )

    with col3:
        st.metric(
            "P95 Agent Latency",
            "124 ms",
            "SLA Compliant"
        )

    with col4:
        st.metric(
            "Zero-Day Interceptions",
            "38",
            "Demo value"
        )

    # --------------------------------------------------------
    # INCIDENT TABLE
    # --------------------------------------------------------

    st.subheader("Recent Quarantined Incidents")

    incidents_data = []

    if api_status:
        incidents_data = fetch_incidents(limit=20)

    if not incidents_data:

        st.warning(
            "No live incident records available. "
            "Displaying sample demonstration data."
        )

        incidents_data = [
            {
                "incident_id": "INC-8A91B4",
                "url": "https://aicte-scholarship-kyc.top/verify",
                "verdict": "PHISHING",
                "risk_score": 1.00,
                "brand_impersonated": "AICTE",
                "forensic_summary": (
                    "Unauthorized domain impersonating AICTE"
                ),
                "created_at": "2026-11-16 23:15:20"
            },
            {
                "incident_id": "INC-7C42F1",
                "url": "http://sbi-pan-update.xyz/login",
                "verdict": "PHISHING",
                "risk_score": 0.98,
                "brand_impersonated": "State Bank of India",
                "forensic_summary": (
                    "Suspicious domain and credential harvesting"
                ),
                "created_at": "2026-11-16 23:02:11"
            },
            {
                "incident_id": "INC-3E11D9",
                "url": "https://digilocker-aadhaar-verify.club/auth",
                "verdict": "PHISHING",
                "risk_score": 0.95,
                "brand_impersonated": "DigiLocker",
                "forensic_summary": (
                    "Suspicious shared nameserver association"
                ),
                "created_at": "2026-11-16 22:45:00"
            }
        ]

    if incidents_data:

        df = pd.DataFrame(incidents_data)

        st.dataframe(
            df,
            use_container_width=True,
            hide_index=True
        )

    else:
        st.info("No incidents available.")

    # --------------------------------------------------------
    # LATENCY WATERFALL
    # --------------------------------------------------------

    st.subheader("Architecture Latency Waterfall")

    st.caption(
        "Illustrative latency values. Replace with measured "
        "backend telemetry for actual performance reporting."
    )

    latency_stages = [
        "L1 WAL Cache",
        "L2 Fast-Gate",
        "L3 GraphSAGE",
        "L4 LangGraph"
    ]

    latencies = [0.05, 0.45, 1.85, 38.5]

    fig, ax = plt.subplots(figsize=(9, 3))

    ax.barh(
        latency_stages,
        latencies,
        color=[
            "#10b981",
            "#3b82f6",
            "#f59e0b",
            "#ef4444"
        ]
    )

    ax.set_xlabel("Latency (Milliseconds)")
    ax.set_title("Illustrative Execution Latency by Defense Layer")

    fig.tight_layout()

    st.pyplot(fig)

    plt.close(fig)


# ============================================================
# VIEW 2: INTERACTIVE URL SCANNER
# ============================================================

elif nav_choice == "Interactive URL Scanner":

    st.title("🔍 Live Triage & Explainable AI Analyzer")

    st.markdown(
        "Submit target URLs or associated email communications "
        "for evaluation by the hybrid defense pipeline."
    )

    input_url = st.text_input(
        "Target URL",
        value="https://aicte-scholarship-kyc.top/verify-student"
    )

    input_text = st.text_area(
        "Optional Associated Email / Context",
        value=(
            "URGENT: Your AICTE scholarship KYC is expired! "
            "Update your Aadhaar immediately."
        )
    )

    if st.button(
        "Run Deep Security Scan",
        type="primary"
    ):

        if not input_url.strip():

            st.warning("Please enter a target URL.")

        elif not api_status:

            st.error(
                "Backend is offline. Start the API before scanning."
            )

        else:

            with st.spinner(
                "Analyzing across 4-Layer Hybrid Defense Pipeline..."
            ):

                try:

                    t0 = time.perf_counter()

                    response = requests.post(
                        f"{API_BASE_URL}/api/v1/scan/url",
                        json={
                            "url": input_url.strip(),
                            "email_content": input_text,
                            "source": "SOC_DASHBOARD"
                        },
                        timeout=REQUEST_TIMEOUT
                    )

                    elapsed = (
                        time.perf_counter() - t0
                    ) * 1000.0

                    if response.status_code == 200:

                        v = response.json()

                        st.success(
                            f"Analysis completed in {elapsed:.1f} ms"
                        )

                        # ------------------------------------
                        # RESULTS
                        # ------------------------------------

                        colA, colB, colC = st.columns(3)

                        with colA:
                            st.metric(
                                "Verdict",
                                v.get("verdict", "UNKNOWN")
                            )

                        with colB:
                            risk_score = v.get("risk_score")

                            st.metric(
                                "Risk Score",
                                (
                                    f"{risk_score * 100:.1f}%"
                                    if isinstance(risk_score, (int, float))
                                    else "N/A"
                                )
                            )

                        with colC:
                            st.metric(
                                "Layer Reached",
                                v.get("layer_reached", "N/A")
                            )

                        # ------------------------------------
                        # EXPLANATION
                        # ------------------------------------

                        explanation = build_scan_explanation(v)

                        st.subheader("Why this result?")

                        st.info(
                            explanation.get(
                                "summary",
                                "No explanation available."
                            )
                        )

                        st.markdown(
                            "**How the scan reached this result:**"
                        )

                        st.markdown(
                            explanation.get("method", "N/A")
                        )

                        # ------------------------------------
                        # EVIDENCE
                        # ------------------------------------

                        evidence = v.get("evidence") or {}

                        reasons = evidence.get("reasons", [])

                        if reasons:

                            st.markdown("**Evidence observed**")

                            for reason in reasons:
                                st.markdown(f"- {reason}")

                        else:

                            st.caption(
                                "No specific evidence strings returned."
                            )

                        # ------------------------------------
                        # HARD POLICY
                        # ------------------------------------

                        if evidence.get("hard_policy_triggered"):

                            st.warning(
                                "A deterministic brand-protection policy "
                                "overrode the model score because the "
                                "detected brand was not on an authorized "
                                "domain."
                            )

                        # ------------------------------------
                        # GRAPH EVIDENCE
                        # ------------------------------------

                        graph_evidence = (
                            evidence.get("graph_evidence") or {}
                        )

                        if graph_evidence:

                            with st.expander(
                                "What the domain graph observed"
                            ):

                                graph_fields = {
                                    "A records": graph_evidence.get(
                                        "a_records"
                                    ),
                                    "Nameservers": graph_evidence.get(
                                        "ns_records"
                                    ),
                                    "ASN": graph_evidence.get("asn"),
                                    "Domain age (days)": (
                                        graph_evidence.get(
                                            "domain_age_days"
                                        )
                                    ),
                                    "Graph risk signal": (
                                        graph_evidence.get(
                                            "graphsage_score"
                                        )
                                    ),
                                    "Nodes / connections": (
                                        f"{graph_evidence.get('node_count', 0)}"
                                        " / "
                                        f"{graph_evidence.get('edge_count', 0)}"
                                    )
                                }

                                for label, value in graph_fields.items():

                                    if value is not None and value != []:

                                        st.markdown(
                                            f"- **{label}:** {value}"
                                        )

                                st.caption(
                                    "Shared hosting and CDN infrastructure "
                                    "can be legitimate. Graph associations "
                                    "are signals, not proof of malicious "
                                    "ownership. Current GraphSAGE weights "
                                    "are deterministic prototype weights, "
                                    "not trained or calibrated for production."
                                )

                        # ------------------------------------
                        # CACHE INFORMATION
                        # ------------------------------------

                        if v.get("cached"):

                            st.warning(
                                "This verdict came from the URL cache. "
                                "If you entered new email context, the "
                                "cached result may not reflect that context."
                            )

                        st.caption(
                            "This explanation summarizes recorded evidence "
                            "and pipeline rules. It is not a guarantee or "
                            "a free-form AI chain-of-thought."
                        )

                        # ------------------------------------
                        # LATENCY
                        # ------------------------------------

                        with st.expander(
                            "Granular Latency & Telemetry"
                        ):

                            st.json(
                                v.get("latency", {})
                            )

                    else:

                        st.error(
                            f"API Error: {response.status_code}"
                        )

                        st.code(response.text[:2000])

                except requests.Timeout:

                    st.error(
                        "The scan request timed out. "
                        "Check backend processing and retry."
                    )

                except requests.RequestException as exc:

                    st.error(
                        f"Connection failed: {exc}"
                    )

                except (ValueError, KeyError, TypeError) as exc:

                    st.error(
                        f"Invalid API response: {exc}"
                    )


# ============================================================
# VIEW 3: EMAIL ANALYSIS
# ============================================================

elif nav_choice == "Email Analysis":

    render_email_analysis_page()


# ============================================================
# VIEW 4: EGO-GRAPH VISUALIZER
# ============================================================

elif nav_choice == "Ego-Graph Visualizer":

    st.title("🕸️ Heterogeneous Domain Ego-Graph Visualizer")

    st.markdown(
        "Resolve a domain and visualize its live DNS infrastructure "
        "and previously observed shared-hosting or nameserver associations."
    )

    with st.expander(
        "How this graph is built and what it can tell you"
    ):

        st.markdown(
            """
            - The entered domain is the center node.
            - DNS lookups can add IPv4 address (A) and nameserver (NS) nodes.
            - `RESOLVES_TO` connects a domain to an IP.
            - `MANAGED_BY` connects a domain to a nameserver.
            - Previously observed domains sharing infrastructure may appear
              as neighboring nodes.
            - CDN and shared-hosting associations should not be interpreted
              as proof of common ownership or malicious activity.
            """
        )

    st.caption(
        "Graph enrichment depends on the backend's available DNS and "
        "infrastructure data. Deterministic prototype GraphSAGE weights "
        "are not equivalent to a trained and calibrated production model."
    )

    # --------------------------------------------------------
    # DOMAIN INPUT
    # --------------------------------------------------------

    with st.form("live_graph_form"):

        target_domain = st.text_input(
            "Domain or URL",
            placeholder="example.com",
            help="Each refresh performs a new DNS lookup through the backend."
        )

        refresh_graph = st.form_submit_button(
            "Refresh Live Graph",
            type="primary"
        )

    # --------------------------------------------------------
    # FETCH GRAPH
    # --------------------------------------------------------

    if refresh_graph:

        graph_domain = extract_domain(target_domain)

        if not graph_domain:

            st.warning("Enter a valid domain or URL.")

        elif not api_status:

            st.error(
                "Backend is offline. Start the API to retrieve live graph data."
            )

        else:

            try:

                with st.spinner(
                    f"Resolving infrastructure for {graph_domain}..."
                ):

                    response = requests.get(
                        f"{API_BASE_URL}/api/v1/graph/{graph_domain}",
                        timeout=REQUEST_TIMEOUT
                    )

                if response.status_code == 200:

                    graph_data = response.json()

                    if not isinstance(graph_data, dict):

                        st.error(
                            "Unexpected graph API response format."
                        )

                    else:

                        st.session_state["live_graph_data"] = graph_data

                else:

                    st.error(
                        f"Graph refresh failed "
                        f"({response.status_code}): {response.text[:1000]}"
                    )

            except requests.RequestException as exc:

                st.error(
                    f"Could not refresh graph: {exc}"
                )

            except ValueError:

                st.error(
                    "The graph API returned invalid JSON."
                )

    # --------------------------------------------------------
    # RENDER GRAPH
    # --------------------------------------------------------

    graph_data = st.session_state.get("live_graph_data")

    if graph_data:

        nodes = graph_data.get("nodes", [])
        edges = graph_data.get("edges", [])

        if not isinstance(nodes, list) or not isinstance(edges, list):

            st.error("Invalid nodes or edges format in graph response.")

        else:

            # -----------------------------------------------
            # GRAPH METRICS
            # -----------------------------------------------

            metric_cols = st.columns(4)

            risk_score = graph_data.get("risk_score")

            metric_cols[0].metric(
                "GraphSAGE Risk",
                (
                    f"{risk_score:.1%}"
                    if isinstance(risk_score, (int, float))
                    else "N/A"
                )
            )

            metric_cols[1].metric(
                "Nodes",
                len(nodes)
            )

            metric_cols[2].metric(
                "Connections",
                graph_data.get("edge_count", len(edges))
            )

            graph_evidence = graph_data.get("evidence") or {}

            metric_cols[3].metric(
                "Live DNS Addresses",
                len(graph_evidence.get("a_records") or [])
            )

            st.caption(
                f"Domain: `{graph_data.get('domain', 'Unknown')}` "
                f"| Refreshed: {graph_data.get('refreshed_at', 'N/A')}"
            )

            ns_records = graph_evidence.get("ns_records") or []

            st.caption(
                "Nameservers: "
                + (", ".join(map(str, ns_records)) if ns_records else "None returned")
            )

            # -----------------------------------------------
            # BUILD PYVIS GRAPH
            # -----------------------------------------------

            if nodes:

                graph = Network(
                    height="700px",
                    width="100%",
                    bgcolor="#0e1117",
                    font_color="#e2e8f0",
                    directed=True,
                    cdn_resources="in_line"
                )

                graph.barnes_hut(
                    gravity=-35000,
                    central_gravity=0.25,
                    spring_length=180,
                    spring_strength=0.04,
                    damping=0.85
                )

                graph.set_options(
                    """
                    {
                      "interaction": {
                        "hover": true,
                        "navigationButtons": true,
                        "keyboard": true,
                        "tooltipDelay": 100
                      },
                      "nodes": {
                        "font": {
                          "size": 16,
                          "face": "Arial"
                        },
                        "borderWidth": 2,
                        "scaling": {
                          "min": 20,
                          "max": 32
                        }
                      },
                      "edges": {
                        "color": {
                          "color": "#64748b",
                          "highlight": "#38bdf8"
                        },
                        "smooth": {
                          "type": "dynamic"
                        },
                        "font": {
                          "size": 12,
                          "background": "#0e1117"
                        }
                      },
                      "physics": {
                        "stabilization": {
                          "iterations": 180,
                          "fit": true
                        }
                      }
                    }
                    """
                )

                # -------------------------------------------
                # ADD NODES
                # -------------------------------------------

                valid_node_ids = set()

                for node in nodes:

                    if not isinstance(node, dict):
                        continue

                    node_id = node.get("id")

                    if node_id is None:
                        continue

                    node_id = str(node_id)

                    full_label = str(
                        node.get("label", node_id)
                    )

                    node_type = str(
                        node.get("node_type", "unknown")
                    )

                    display_label = (
                        full_label
                        if len(full_label) <= 24
                        else f"{full_label[:11]}...{full_label[-10:]}"
                    )

                    tooltip = (
                        f"<b>{escape(full_label)}</b><br>"
                        f"Type: {escape(node_type)}<br>"
                        f"ID: {escape(node_id)}"
                    )

                    graph.add_node(
                        node_id,
                        label=display_label,
                        title=tooltip,
                        color=node.get("color", "#38bdf8"),
                        size=(
                            26
                            if node_type == "domain"
                            else 21
                        ),
                        shape="dot"
                    )

                    valid_node_ids.add(node_id)

                # -------------------------------------------
                # ADD EDGES
                # -------------------------------------------

                for edge in edges:

                    if not isinstance(edge, dict):
                        continue

                    source = edge.get("source")
                    target = edge.get("target")

                    if source is None or target is None:
                        continue

                    source = str(source)
                    target = str(target)

                    # Prevent references to missing nodes.
                    if (
                        source not in valid_node_ids
                        or target not in valid_node_ids
                    ):
                        continue

                    edge_type = str(
                        edge.get("edge_type", "CONNECTED_TO")
                    )

                    try:

                        weight = float(
                            edge.get("weight", 1.0)
                        )

                    except (TypeError, ValueError):

                        weight = 1.0

                    weight = max(0.0, min(weight, 1.0))

                    graph.add_edge(
                        source,
                        target,
                        title=(
                            f"<b>{escape(edge_type)}</b><br>"
                            f"Weight: {weight:.3f}"
                        ),
                        width=1 + weight * 2.5,
                        color={
                            "color": "#64748b",
                            "highlight": "#38bdf8"
                        }
                    )

                # -------------------------------------------
                # DISPLAY
                # -------------------------------------------

                if valid_node_ids:

                    components.html(
                        graph.generate_html(),
                        height=720,
                        scrolling=False
                    )

                    st.caption(
                        "Drag nodes to rearrange. Scroll to zoom, "
                        "drag the background to pan, and hover "
                        "over nodes or edges for details."
                    )

                else:

                    st.warning(
                        "No valid graph nodes were returned by the API."
                    )

            else:

                st.info(
                    "DNS returned no infrastructure nodes for this domain."
                )

            # -----------------------------------------------
            # THREAT ASSOCIATIONS
            # -----------------------------------------------

            reasons = graph_data.get("reasons", [])

            if reasons:

                st.subheader("Threat Associations")

                for reason in reasons:

                    st.warning(str(reason))

            elif edges:

                st.success(
                    "No known malicious infrastructure associations "
                    "were returned in the observed graph."
                )

            else:

                st.info(
                    "No stored infrastructure associations are available."
                )

    else:

        st.info(
            "Enter a domain and click Refresh Live Graph to visualize "
            "its infrastructure."
        )


# ============================================================
# VIEW 5: WHITELIST MANAGEMENT
# ============================================================

elif nav_choice == "Whitelist Management":

    st.title("📋 SOC Analyst Whitelist Management")

    st.markdown(
        "Authorize falsely reported legitimate domains "
        "with mandatory analyst attribution."
    )

    with st.form("whitelist_form"):

        dom = st.text_input(
            "Domain to Whitelist",
            placeholder="portal.college.edu.in"
        )

        note = st.text_input(
            "Justification Note",
            placeholder=(
                "Verified state polytechnic portal "
                "for student registration."
            )
        )

        analyst = st.text_input(
            "Analyst ID",
            placeholder="SOC-LEAD-01"
        )

        submit = st.form_submit_button(
            "Authorize Domain",
            type="primary"
        )

        if submit:

            normalized_domain = extract_domain(dom)

            if not normalized_domain or not note.strip() or not analyst.strip():

                st.warning(
                    "Enter a valid domain, justification, and analyst ID."
                )

            elif not api_status:

                st.error(
                    "Backend is offline. Cannot authorize the domain."
                )

            else:

                try:

                    response = requests.post(
                        f"{API_BASE_URL}/api/v1/whitelist",
                        json={
                            "domain": normalized_domain,
                            "analyst_note": note.strip(),
                            "analyst_id": analyst.strip()
                        },
                        timeout=REQUEST_TIMEOUT
                    )

                    if response.status_code == 201:

                        st.success(
                            f"Domain '{normalized_domain}' "
                            "successfully whitelisted!"
                        )

                    else:

                        st.error(
                            f"Failed to whitelist: "
                            f"{response.status_code} - {response.text[:1000]}"
                        )

                except requests.RequestException as exc:

                    st.error(
                        f"API Error: {exc}"
                    )
