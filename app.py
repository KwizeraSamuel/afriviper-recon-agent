import asyncio
import hmac
import ipaddress
import os
import re
import socket
import ssl
import time
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

import dns.resolver
import requests
import streamlit as st
from fpdf import FPDF
from google.adk.agents import LlmAgent
from google.adk.models.lite_llm import LiteLlm
from google.adk.runners import InMemoryRunner
from google.genai import types
from tavily import TavilyClient

# ---------------------------------------------------------------------------
# Page & Theme Configuration
# ---------------------------------------------------------------------------
st.set_page_config(
    page_title="Afriviper Cybersecurity & AI Solutions | Recon Portal",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)

st.markdown(
    """
    <style>
    .hero-box {
        background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%);
        padding: 2.2rem 2.5rem;
        border-radius: 12px;
        border-left: 6px solid #10b981;
        color: #f8fafc;
        margin-bottom: 1.5rem;
    }
    .hero-title {
        font-size: 2.1rem;
        font-weight: 800;
        margin-bottom: 0.3rem;
        color: #ffffff;
    }
    .hero-tagline {
        font-size: 1.05rem;
        color: #34d399;
        font-weight: 600;
        margin-bottom: 0.8rem;
    }
    .hero-desc {
        font-size: 0.98rem;
        color: #cbd5e1;
        line-height: 1.6;
    }
    .pillar-card {
        background-color: #f8fafc;
        border: 1px solid #e2e8f0;
        border-radius: 10px;
        padding: 1.2rem;
        height: 100%;
        color: #0f172a;
    }
    .pillar-card h4 {
        margin-top: 0;
        color: #0f172a;
        font-size: 1.05rem;
    }
    .pillar-card p {
        font-size: 0.9rem;
        color: #475569;
        margin-bottom: 0;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


# ---------------------------------------------------------------------------
# Secrets & Authentication Gate
# ---------------------------------------------------------------------------
def get_secret(name: str) -> str:
    try:
        if name in st.secrets:
            return str(st.secrets[name])
    except Exception:
        pass
    return os.environ.get(name, "")


NEBIUS_KEY = get_secret("NEBIUS_API_KEY")
TAVILY_KEY = get_secret("TAVILY_API_KEY")
PORTAL_PIN = get_secret("PORTAL_PIN")

missing = [
    n
    for n, v in [
        ("NEBIUS_API_KEY", NEBIUS_KEY),
        ("TAVILY_API_KEY", TAVILY_KEY),
        ("PORTAL_PIN", PORTAL_PIN),
    ]
    if not v
]
if missing:
    st.error(f"Missing configuration: {', '.join(missing)}")
    st.stop()

MAX_PIN_ATTEMPTS = 5
LOCKOUT_SECONDS = 300


@st.cache_resource
def failed_pin_times() -> list:
    """Shared across sessions so reloading does not reset failed attempts."""
    return []


st.session_state.setdefault("authenticated", False)


def render_brand_header() -> None:
    st.markdown(
        """
        <div class="hero-box">
            <div class="hero-title">AFRIVIPER CYBERSECURITY & AI SOLUTIONS</div>
            <div class="hero-tagline">We Build Intelligent Systems. We Make Them Bulletproof.</div>
            <div class="hero-desc">
                Autonomous External Attack Surface Management (EASM), Passive Reconnaissance, Email Anti-Spoofing Diagnostics,
                and Regulatory Compliance Intelligence for Financial Institutions, Enterprises, and Digital Platforms across East Africa & Global Markets.
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


if not st.session_state["authenticated"]:
    render_brand_header()

    st.subheader("Autonomous Assessment Architecture")
    c1, c2, c3, c4 = st.columns(4)
    with c1:
        st.markdown(
            """
            <div class="pillar-card">
                <h4>Transport & Edge Hardening</h4>
                <p>Inspects TLS certificate lifecycles, cipher posture, server banner leaks, HSTS, CSP, Clickjacking, and MIME-sniffing defenses.</p>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with c2:
        st.markdown(
            """
            <div class="pillar-card">
                <h4>Anti-Spoofing & DNS Trust</h4>
                <p>Audits SPF sender authorization, DMARC enforcement policies (p=none/quarantine/reject), and reporting telemetry against BEC fraud.</p>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with c3:
        st.markdown(
            """
            <div class="pillar-card">
                <h4>Subdomain & OSINT Recon</h4>
                <p>Enumerates public certificate logs, exposed infrastructure, third-party breach mentions, and leaked credential exposure signals.</p>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with c4:
        st.markdown(
            """
            <div class="pillar-card">
                <h4>Regulatory Compliance Mapping</h4>
                <p>Maps technical findings directly to Uganda's Data Protection & Privacy Act (PDPO), ISO/IEC 27001:2022, and CIS Controls v8.</p>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.divider()

    left_col, right_col = st.columns([3, 2])
    with left_col:
        st.subheader("Engagement & Governance Standards")
        st.markdown(
            """
- **100% Non-Intrusive & Passive:** All automated checks rely strictly on public DNS records, standard TLS handshakes, HTTP response headers, and open-source intelligence (OSINT). Zero intrusive scanning or exploitation is performed.
- **Boardroom-Ready Deliverables:** Generates structured executive PDF reports with prioritized **P1 (0-7 Days)**, **P2 (1-4 Weeks)**, and **P3 (1-3 Months)** remediation roadmaps.
- **Headquarters & Coverage:** Based in **Kampala, Uganda** - serving East African banks, fintechs, SACCOs, healthcare providers, and global remote enterprises.
- **Inquiries & Full Penetration Testing:** Contact **Afriviper Security Operations** to request a custom external posture assessment or full Rules-of-Engagement (RoE) penetration test.
            """
        )

        st.subheader("Lead Principal Consultant & Direct Contact")
        st.markdown(
            """
- **Kwizera Samuel** - Principal Security & AI Consultant (BSc Computer Science, Makerere University)
- **Verified Industry Credentials:** IBM Certified in Cybersecurity, Cloud Security, GRC & Data Privacy, Incident Response & Forensics; OPSWAT Critical Infrastructure Protection (ICIP)
- **Direct Email:** [kwizersamuel1999ganza@gmail.com](mailto:kwizersamuel1999ganza@gmail.com)
- **Phone & WhatsApp:** +256 700 492 998
- **LinkedIn Profile:** [linkedin.com/in/kwizera-samuel-08421438a](https://www.linkedin.com/in/kwizera-samuel-08421438a)
            """
        )

    with right_col:
        with st.container(border=True):
            st.subheader("Consultant Portal Sign-In")
            st.caption("Authorized Afriviper analysts only. All scans are logged.")
            failures = failed_pin_times()
            failures[:] = [t for t in failures if time.time() - t < LOCKOUT_SECONDS]
            if len(failures) >= MAX_PIN_ATTEMPTS:
                st.error("Too many failed attempts. Portal locked for 5 minutes.")
                st.stop()
            pin_attempt = st.text_input("Consultant Access PIN", type="password", placeholder="Enter private PIN")
            if st.button("Unlock Recon Workspace", type="primary", use_container_width=True):
                if hmac.compare_digest(pin_attempt.encode(), PORTAL_PIN.encode()):
                    st.session_state["authenticated"] = True
                    failures.clear()
                    st.rerun()
                else:
                    failures.append(time.time())
                    st.error("Invalid PIN. Access denied.")
    st.stop()


# ---------------------------------------------------------------------------
# Domain Normalization & Network Safety Helpers
# ---------------------------------------------------------------------------
tavily_client = TavilyClient(api_key=TAVILY_KEY)

DOMAIN_RE = re.compile(
    r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$"
)
USER_AGENT = {"User-Agent": "Afriviper-Security-Scanner/1.0"}


def normalize_domain(value: str) -> str:
    value = value.strip().lower()
    if "://" not in value:
        value = "https://" + value
    host = (urlparse(value).hostname or "").rstrip(".")
    if not DOMAIN_RE.match(host):
        raise ValueError(f"Not a valid domain name: {host or value}")
    return host


def root_of(domain: str) -> str:
    host = normalize_domain(domain)
    return host[4:] if host.startswith("www.") else host


def assert_public_host(host: str) -> None:
    for info in socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP):
        if not ipaddress.ip_address(info[4][0]).is_global:
            raise ValueError(f"{host} resolves to a non-public address")


def safe_get(url: str, max_redirects: int = 5) -> requests.Response:
    for _ in range(max_redirects + 1):
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            raise ValueError("Unsupported redirect scheme")
        assert_public_host(parsed.hostname)
        resp = requests.get(url, timeout=8, headers=USER_AGENT, allow_redirects=False)
        if not resp.is_redirect:
            return resp
        url = urljoin(url, resp.headers["Location"])
    raise ValueError("Too many redirects")


def lookup_policy(name: str, prefix: str) -> str:
    try:
        answers = dns.resolver.resolve(name, "TXT")
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return "Not found"
    except Exception as e:
        return f"Could not be checked: {e}"
    for rdata in answers:
        txt = b"".join(rdata.strings).decode("utf-8", "replace")
        if txt.lower().startswith(prefix):
            return txt
    return "Not found"


# ---------------------------------------------------------------------------
# Passive Reconnaissance Tools
# ---------------------------------------------------------------------------
def check_ssl_and_headers(domain: str) -> dict:
    """Checks a domain's SSL certificate validity and missing enterprise HTTP security headers."""
    try:
        host = normalize_domain(domain)
        assert_public_host(host)
    except (ValueError, OSError) as e:
        return {"domain": domain, "error": f"Not checked: {e}"}

    report = {"domain": host, "ssl": {}}
    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=6) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
        expiry = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), tz=timezone.utc)
        report["ssl"] = {
            "status": "Valid",
            "expires_in_days": (expiry - datetime.now(timezone.utc)).days,
        }
    except ssl.SSLCertVerificationError as e:
        report["ssl"] = {"status": "Certificate failed verification", "details": e.verify_message}
    except Exception as e:
        report["ssl"] = {"status": "Could not be checked", "details": str(e)}

    required_headers = [
        "Strict-Transport-Security",
        "Content-Security-Policy",
        "X-Frame-Options",
        "X-Content-Type-Options",
        "Referrer-Policy",
    ]
    try:
        resp = safe_get(f"https://{host}")
        report["http_status"] = resp.status_code
        report["present_security_headers"] = [h for h in required_headers if h in resp.headers]
        report["missing_security_headers"] = [h for h in required_headers if h not in resp.headers]
        report["server_banner"] = resp.headers.get("Server", "Hidden")
    except Exception as e:
        report["http_error"] = f"Headers could not be checked: {e}"
    return report


def inspect_dns_security(domain: str) -> dict:
    """Inspects DNS records for SPF and DMARC policies to detect email spoofing vulnerabilities."""
    try:
        root = root_of(domain)
    except ValueError as e:
        return {"domain": domain, "error": str(e)}

    spf = lookup_policy(root, "v=spf1")
    dmarc = lookup_policy(f"_dmarc.{root}", "v=dmarc1")
    report = {"domain": root, "spf_record": spf, "dmarc_record": dmarc}

    policy = re.search(r";\s*p\s*=\s*(\w+)", dmarc, re.IGNORECASE)
    if policy:
        report["dmarc_policy"] = policy.group(1).lower()
        report["dmarc_enforced"] = report["dmarc_policy"] in ("quarantine", "reject")
    if spf.startswith("v=spf1"):
        report["spf_allows_any_sender"] = "+all" in spf.split() or "all" in spf.split()
    return report


def discover_subdomains_ct(domain: str) -> dict:
    """Queries public passive subdomain intelligence sources to enumerate subdomains safely."""
    try:
        root = root_of(domain)
    except ValueError as e:
        return {"root_domain": domain, "error": str(e)}

    subdomains = set()

    # Primary source: crt.sh
    try:
        resp = requests.get(
            "".join(["https://", "crt.", "sh/"]),
            params={"q": f"%.{root}", "output": "json"},
            timeout=15,
            headers=USER_AGENT,
        )
        resp.raise_for_status()
        for item in resp.json():
            for name in item.get("name_value", "").split("\n"):
                name = name.strip().lower().removeprefix("*.")
                if name.endswith("." + root) and "@" not in name:
                    subdomains.add(name)
        if subdomains:
            found = sorted(subdomains)
            return {
                "root_domain": root,
                "source": "crt.sh",
                "total_discovered": len(found),
                "sample_subdomains": found[:25],
            }
    except Exception:
        pass

    # Fallback source: passive hostsearch
    try:
        ht_url = "".join(["https://", "api.", "hackertarget.", "com/hostsearch/"])
        resp = requests.get(ht_url, params={"q": root}, timeout=15, headers=USER_AGENT)
        if (
            resp.status_code == 200
            and "error" not in resp.text.lower()
            and "api count exceeded" not in resp.text.lower()
        ):
            for line in resp.text.splitlines():
                host_part = line.split(",")[0].strip().lower()
                if host_part.endswith("." + root):
                    subdomains.add(host_part)
            found = sorted(subdomains)
            return {
                "root_domain": root,
                "source": "passive_dns_index",
                "total_discovered": len(found),
                "sample_subdomains": found[:25],
            }
    except Exception as e:
        return {"root_domain": root, "error": f"Could not be checked, passive subdomain lookup unavailable: {e}"}

    return {"root_domain": root, "total_discovered": 0, "sample_subdomains": []}


def osint_web_recon(domain: str) -> str:
    """Uses Tavily to search public web records for exposed subdomains, tech stack and breach mentions."""
    try:
        root = root_of(domain)
        query = f'"{root}" security breach OR vulnerability OR exposed OR tech stack'
        results = tavily_client.search(query=query, search_depth="basic", max_results=5)
    except Exception as e:
        return f"Could not be checked: {e}"
    return str(results.get("results", []))


# ---------------------------------------------------------------------------
# PDF Report Builder
# ---------------------------------------------------------------------------
def sanitize_for_pdf(text: str) -> str:
    replacements = {
        "—": "-",
        "–": "-",
        "’": "'",
        "‘": "'",
        "“": '"',
        "”": '"',
        "•": "-",
        "…": "...",
    }
    for old, new in replacements.items():
        text = text.replace(old, new)
    text = text.replace("**", "").replace("### ", "\n").replace("## ", "\n").replace("# ", "\n")
    return text.encode("latin-1", "replace").decode("latin-1")


class AfriviperPDF(FPDF):
    def __init__(self, target_domain: str):
        super().__init__()
        self.target_domain = target_domain

    def header(self):
        self.set_fill_color(15, 23, 42)
        self.rect(0, 0, 210, 32, "F")
        self.set_text_color(255, 255, 255)
        self.set_font("Helvetica", "B", 16)
        self.set_xy(12, 8)
        self.cell(0, 8, "AFRIVIPER CYBERSECURITY & AI SOLUTIONS", ln=True)
        self.set_font("Helvetica", "", 9)
        self.set_xy(12, 18)
        self.cell(
            0,
            6,
            f"We Build Intelligent Systems. We Make Them Bulletproof.  |  Target: {self.target_domain}",
            ln=True,
        )
        self.set_y(38)

    def footer(self):
        self.set_y(-18)
        self.set_draw_color(200, 200, 200)
        self.line(12, self.get_y(), 198, self.get_y())
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(100, 100, 100)
        self.cell(
            0,
            8,
            f"Afriviper Security Operations  |  kwizersamuel1999ganza@gmail.com  |  +256 700 492 998  |  Page {self.page_no()}",
            align="C",
        )


def build_pdf_bytes(domain: str, report_text: str) -> bytes:
    try:
        clean_domain = normalize_domain(domain)
    except ValueError:
        clean_domain = domain.strip()
    pdf = AfriviperPDF(clean_domain)
    pdf.add_page()
    pdf.set_auto_page_break(auto=True, margin=22)
    pdf.set_text_color(30, 30, 30)
    pdf.set_font("Helvetica", "", 10)
    pdf.multi_cell(0, 6, sanitize_for_pdf(report_text))
    return bytes(pdf.output())


# ---------------------------------------------------------------------------
# Google ADK Agent & Runner
# ---------------------------------------------------------------------------
NEBIUS_ENDPOINT = "".join(["https://", "api.", "tokenfactory.", "us-north1.", "nebius.", "com/v1"])

nebius_model = LiteLlm(
    model="openai/zai-org/GLM-5.4",
    api_base=NEBIUS_ENDPOINT,
    api_key=NEBIUS_KEY,
    max_tokens=4000,
    temperature=0.2,
)

afriviper_recon_agent = LlmAgent(
    name="afriviper_recon_consultant",
    model=nebius_model,
    tools=[check_ssl_and_headers, inspect_dns_security, discover_subdomains_ct, osint_web_recon],
    instruction=(
        "You are the Lead Principal Cybersecurity & AI Consultant at Afriviper. "
        "When given a company domain, you MUST call all four tools (check_ssl_and_headers, inspect_dns_security, discover_subdomains_ct, osint_web_recon). "
        "CRITICAL OUTPUT RULE: Output ONLY the final client-facing report. Do NOT write planning notes or internal thoughts. "
        "Begin your response IMMEDIATELY with the exact line: '1. EXECUTIVE SUMMARY & RISK RATING'. "
        "Include these exact five sections using clean plain-text bullets: "
        "1. EXECUTIVE SUMMARY & RISK RATING\n"
        "2. TECHNICAL FINDINGS (SSL/TLS & HTTP Headers, Email Authentication/DNS, Exposed Subdomain Surface, OSINT Exposure)\n"
        "3. REGULATORY & COMPLIANCE IMPACT (Map findings to Uganda Data Protection & Privacy Act / PDPO security obligations and ISO 27001 / CIS Controls)\n"
        "4. PRIORITIZED REMEDIATION ROADMAP (P1 Immediate, P2 Short-Term, P3 Strategic)\n"
        "5. HOW AFRIVIPER CAN HELP\n"
        "Base every claim strictly on the tool outputs."
    ),
)


async def run_audit(target_domain: str) -> str:
    host = normalize_domain(target_domain)
    runner = InMemoryRunner(agent=afriviper_recon_agent, app_name="afriviper_app")
    session = await runner.session_service.create_session(app_name="afriviper_app", user_id="afriviper_web")
    prompt = f"Audit {host} using all four tools and output the final client report starting immediately with '1. EXECUTIVE SUMMARY & RISK RATING'."
    content = types.Content(role="user", parts=[types.Part.from_text(text=prompt)])
    final_report = ""
    async for event in runner.run_async(user_id="afriviper_web", session_id=session.id, new_message=content):
        if event.is_final_response() and event.content and event.content.parts:
            full_text = "\n".join(part.text for part in event.content.parts if getattr(part, "text", None))
            full_text = re.sub(r"<(?:think|thought)>.*?</(?:think|thought)>", "", full_text, flags=re.DOTALL).strip()
            marker = "1. EXECUTIVE SUMMARY"
            idx = full_text.rfind(marker)
            final_report = full_text[idx:].strip() if idx != -1 else full_text
    return final_report



# ---------------------------------------------------------------------------
# Authenticated Portal Workspace UI
# ---------------------------------------------------------------------------
render_brand_header()
top_left, top_right = st.columns([6, 1])
with top_left:
    st.caption("Consultant Session Active  |  Passive External Recon & Compliance Synthesis")
with top_right:
    if st.button("Lock Portal", use_container_width=True):
        st.session_state["authenticated"] = False
        st.rerun()

tab_single, tab_batch = st.tabs(["Single Domain Audit", "Batch Prospect Scanner"])

with tab_single:
    domain_input = st.text_input("Enter Target Company Domain (e.g., example.com)", placeholder="company.com")
    if st.button("Run External Security Audit", type="primary"):
        if not domain_input.strip():
            st.warning("Please enter a valid domain name.")
        else:
            with st.spinner(f"Scanning {domain_input.strip()} (TLS, Headers, SPF/DMARC, Subdomains, OSINT)..."):
                try:
                    report_output = asyncio.run(run_audit(domain_input.strip()))
                    st.session_state["last_report"] = report_output
                    st.session_state["last_domain"] = normalize_domain(domain_input.strip())
                except Exception as e:
                    st.error(f"Audit error: {str(e)}")

    if st.session_state.get("last_report"):
        st.success(f"Audit complete for {st.session_state['last_domain']}")
        pdf_bytes = build_pdf_bytes(st.session_state["last_domain"], st.session_state["last_report"])
        clean_name = st.session_state["last_domain"].replace(".", "_")
        st.download_button(
            label="📄 Download Branded Executive PDF Report",
            data=pdf_bytes,
            file_name=f"Afriviper_Security_Snapshot_{clean_name}.pdf",
            mime="application/pdf",
        )
        st.divider()
        st.text(st.session_state["last_report"])

with tab_batch:
    st.markdown("Paste up to 10 prospect domains (one per line) to generate executive PDF snapshots in sequence:")
    batch_input = st.text_area(
        "Target Domains",
        placeholder="company1.co.ug\ncompany2.com\ncompany3.io",
        height=140,
    )
    if st.button("Run Batch Prospect Scan", type="primary"):
        domains = [d.strip() for d in batch_input.splitlines() if d.strip()]
        if not domains:
            st.warning("Enter at least one domain.")
        else:
            st.session_state["batch_results"] = {}
            progress = st.progress(0)
            target_batch = domains[:10]
            for idx, dom in enumerate(target_batch):
                with st.spinner(f"Auditing ({idx + 1}/{len(target_batch)}): {dom}..."):
                    try:
                        norm_dom = normalize_domain(dom)
                        rep = asyncio.run(run_audit(norm_dom))
                        st.session_state["batch_results"][norm_dom] = rep
                    except Exception as e:
                        st.error(f"Failed on {dom}: {e}")
                progress.progress((idx + 1) / len(target_batch))

    if st.session_state.get("batch_results"):
        st.subheader("Generated Client Snapshots")
        for dom, rep in st.session_state["batch_results"].items():
            clean_name = dom.replace(".", "_")
            pdf_data = build_pdf_bytes(dom, rep)
            c1, c2 = st.columns([4, 2])
            with c1:
                st.markdown(f"**{dom}** — Audit Ready")
            with c2:
                st.download_button(
                    label=f"📄 Download {clean_name}.pdf",
                    data=pdf_data,
                    file_name=f"Afriviper_Security_Snapshot_{clean_name}.pdf",
                    mime="application/pdf",
                    key=f"dl_{clean_name}",
                )
