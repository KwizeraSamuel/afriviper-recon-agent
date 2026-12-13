import os
import re
import ssl
import socket
import asyncio
import requests
import dns.resolver
import streamlit as st
from datetime import datetime, timezone
from fpdf import FPDF
from tavily import TavilyClient
from google.adk.agents import LlmAgent
from google.adk.models.lite_llm import LiteLlm
from google.adk.runners import InMemoryRunner
from google.genai import types

# Load API keys securely from Streamlit Secrets (or environment variables)
NEBIUS_KEY = st.secrets.get("NEBIUS_API_KEY", os.environ.get("NEBIUS_API_KEY", ""))
TAVILY_KEY = st.secrets.get("TAVILY_API_KEY", os.environ.get("TAVILY_API_KEY", ""))

os.environ["NEBIUS_API_KEY"] = NEBIUS_KEY
os.environ["TAVILY_API_KEY"] = TAVILY_KEY

tavily_client = TavilyClient(api_key=TAVILY_KEY)

# Tool 1: SSL Certificate & HTTP Security Headers Check
def check_ssl_and_headers(domain: str) -> dict:
    """Checks a domain's SSL certificate validity and missing enterprise HTTP security headers."""
    clean_domain = domain.replace("https://", "").replace("http://", "").split("/")[0].strip()
    report = {"domain": clean_domain, "ssl": {}, "missing_security_headers": [], "present_security_headers": []}
    try:
        context = ssl.create_default_context()
        with socket.create_connection((clean_domain, 443), timeout=6) as sock:
            with context.wrap_socket(sock, server_hostname=clean_domain) as ssock:
                cert = ssock.getpeercert()
                expiry_date = datetime.strptime(cert['notAfter'], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days_left = (expiry_date - datetime.now(timezone.utc)).days
                report["ssl"] = {"status": "Valid", "expires_in_days": days_left}
    except Exception as e:
        report["ssl"] = {"status": "Error or Missing HTTPS", "details": str(e)}

    required_headers = [
        "Strict-Transport-Security",
        "Content-Security-Policy",
        "X-Frame-Options",
        "X-Content-Type-Options",
        "Referrer-Policy"
    ]
    try:
        resp = requests.get(f"https://{clean_domain}", timeout=8, headers={"User-Agent": "Afriviper-Security-Scanner/1.0"})
        for header in required_headers:
            if header in resp.headers:
                report["present_security_headers"].append(header)
            else:
                report["missing_security_headers"].append(header)
        report["server_banner"] = resp.headers.get("Server", "Hidden")
    except Exception as e:
        report["http_error"] = str(e)
    return report

# Tool 2: DNS Email Spoofing Protection (SPF & DMARC)
def inspect_dns_security(domain: str) -> dict:
    """Inspects DNS records for SPF and DMARC policies to detect email spoofing vulnerabilities."""
    clean_domain = domain.replace("https://", "").replace("http://", "").split("/")[0].strip()
    dns_report = {
        "domain": clean_domain,
        "spf_record": "Missing (Vulnerable to spoofing)",
        "dmarc_record": "Missing (Vulnerable to spoofing)"
    }
    try:
        for rdata in dns.resolver.resolve(clean_domain, 'TXT'):
            txt = rdata.to_text().strip('"')
            if txt.startswith("v=spf1"):
                dns_report["spf_record"] = txt
    except Exception:
        pass
    try:
        for rdata in dns.resolver.resolve(f"_dmarc.{clean_domain}", 'TXT'):
            txt = rdata.to_text().strip('"')
            if txt.startswith("v=DMARC1"):
                dns_report["dmarc_record"] = txt
    except Exception:
        pass
    return dns_report

# Tool 3: Tavily OSINT & Digital Footprint Recon
def osint_web_recon(domain: str) -> str:
    """Uses Tavily to search public web records for exposed subdomains, tech stack, and breach mentions."""
    clean_domain = domain.replace("https://", "").replace("http://", "").split("/")[0].strip()
    query = f'"{clean_domain}" security breach OR vulnerability OR exposed OR tech stack'
    results = tavily_client.search(query=query, search_depth="basic", max_results=5)
    return str(results.get("results", []))

# Clean Unicode characters so PDF never prints '?'
def sanitize_for_pdf(text: str) -> str:
    replacements = {
        "—": "-", "–": "-", "’": "'", "‘": "'",
        "“": '"', "”": '"', "•": "-", "…": "..."
    }
    for old, new in replacements.items():
        text = text.replace(old, new)
    text = text.replace("**", "").replace("### ", "\n").replace("## ", "\n").replace("# ", "\n")
    return text.encode("latin-1", "replace").decode("latin-1")

def build_pdf_bytes(domain: str, report_text: str) -> bytes:
    clean_domain = domain.replace("https://", "").replace("http://", "").split("/")[0].strip()
    pdf = FPDF()
    pdf.add_page()
    pdf.set_auto_page_break(auto=True, margin=15)
    
    # Branded Header
    pdf.set_fill_color(15, 23, 42)
    pdf.rect(0, 0, 210, 32, 'F')
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Helvetica", "B", 16)
    pdf.set_xy(12, 8)
    pdf.cell(0, 8, "AFRIVIPER CYBERSECURITY & AI SOLUTIONS", ln=True)
    pdf.set_font("Helvetica", "", 10)
    pdf.set_xy(12, 18)
    pdf.cell(0, 6, f"External Security Posture Snapshot  |  Target: {clean_domain}  |  Date: {datetime.now().strftime('%Y-%m-%d')}", ln=True)
    
    # Body Content
    pdf.set_xy(12, 38)
    pdf.set_text_color(30, 30, 30)
    pdf.set_font("Helvetica", "", 10)
    pdf.multi_cell(0, 6, sanitize_for_pdf(report_text))
    return bytes(pdf.output())

# Configure Nebius Token Factory Agent
nebius_model = LiteLlm(
    model="openai/deepseek-ai/DeepSeek-V4.1-Flash-1017-fast",
    api_base="https://nebius.com",
    api_key=NEBIUS_KEY,
    max_tokens=4000,
    temperature=0.2,
    reasoning_effort="low"
)

afriviper_recon_agent = LlmAgent(
    name="afriviper_recon_consultant",
    model=nebius_model,
    tools=[check_ssl_and_headers, inspect_dns_security, osint_web_recon],
    instruction=(
        "You are the Lead Principal Cybersecurity & AI Consultant at Afriviper. "
        "When given a company domain, you MUST call all three tools (check_ssl_and_headers, inspect_dns_security, osint_web_recon). "
        "CRITICAL OUTPUT RULE: Output ONLY the final client-facing report. Do NOT write planning notes or internal thoughts. "
        "Begin your response IMMEDIATELY with the exact line: '1. EXECUTIVE SUMMARY & RISK RATING'. "
        "Include these exact four sections using clean plain-text bullets: "
        "1. EXECUTIVE SUMMARY & RISK RATING\n"
        "2. TECHNICAL FINDINGS (SSL/TLS & HTTP Headers, Email Authentication/DNS, OSINT Exposure)\n"
        "3. PRIORITIZED REMEDIATION ROADMAP (P1 Immediate, P2 Short-Term, P3 Strategic)\n"
        "4. HOW AFRIVIPER CAN HELP\n"
        "Base every claim strictly on the tool outputs."
    )
)

async def run_audit(target_domain: str) -> str:
    runner = InMemoryRunner(agent=afriviper_recon_agent, app_name="afriviper_app")
    session = await runner.session_service.create_session(app_name="afriviper_app", user_id="afriviper_web")
    prompt = f"Audit {target_domain} and output the final client report starting immediately with '1. EXECUTIVE SUMMARY & RISK RATING'."
    content = types.Content(role="user", parts=[types.Part.from_text(text=prompt)])
    
    final_report = ""
    async for event in runner.run_async(user_id="afriviper_web", session_id=session.id, new_message=content):
        if event.is_final_response() and event.content and event.content.parts:
            full_text = "\n".join(part.text for part in event.content.parts if getattr(part, "text", None))
            full_text = re.sub(r"<think>.*?</think>", "", full_text, flags=re.DOTALL).strip()
            marker = "1. EXECUTIVE SUMMARY"
            final_report = full_text[full_text.index(marker):].strip() if marker in full_text else full_text
    return final_report

# Streamlit Web Interface
st.set_page_config(page_title="Afriviper Security Recon Agent", page_icon="🛡️", layout="wide")
st.title("🛡️ Afriviper Autonomous Security & Recon Portal")
st.markdown("Passive External Attack Surface, DNS/Email Spoofing & OSINT Intelligence Engine")

domain_input = st.text_input("Enter Target Company Domain (e.g., example.com)", placeholder="company.com")

if st.button("Run External Security Audit", type="primary"):
    if not domain_input.strip():
        st.warning("Please enter a valid domain name.")
    elif not NEBIUS_KEY or not TAVILY_KEY:
        st.error("API keys are missing. Please configure NEBIUS_API_KEY and TAVILY_API_KEY in Streamlit Secrets.")
    else:
        with st.spinner(f"Scanning {domain_input.strip()} (TLS, Security Headers, SPF/DMARC, OSINT)..."):
            try:
                report_output = asyncio.run(run_audit(domain_input.strip()))
                st.session_state["last_report"] = report_output
                st.session_state["last_domain"] = domain_input.strip()
            except Exception as e:
                st.error(f"Audit error: {str(e)}")
                st.info("Tip: Verify that your Nebius Token Factory promo code (tT8YY4Dw2gcg62dj) is redeemed in Billing and your API key is valid.")

if "last_report" in st.session_state and st.session_state["last_report"]:
    st.success(f"Audit complete for **{st.session_state['last_domain']}**")
    pdf_bytes = build_pdf_bytes(st.session_state["last_domain"], st.session_state["last_report"])
    clean_name = st.session_state["last_domain"].replace("https://", "").replace("http://", "").split("/")[0].replace(".", "_")
    
    st.download_button(
        label="📄 Download Branded Executive PDF Report",
        data=pdf_bytes,
        file_name=f"Afriviper_Security_Snapshot_{clean_name}.pdf",
        mime="application/pdf"
    )
    st.divider()
    st.text(st.session_state["last_report"])
