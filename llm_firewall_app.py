import os
import re
import html
import difflib
import streamlit as st

try:
    from openai import OpenAI
except Exception:
    OpenAI = None

st.set_page_config(page_title="LLM Firewall", page_icon="🛡️", layout="wide")

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');
html, body, [class*="css"] {font-family: 'Inter', sans-serif;}
.stApp {
    background: radial-gradient(circle at top right, rgba(0,255,200,.16), transparent 30%),
                radial-gradient(circle at bottom left, rgba(0,190,255,.10), transparent 28%),
                linear-gradient(135deg, #031116 0%, #071c22 35%, #031116 100%);
    color: #e8fbf8;
}
.block-container {padding-top: 1.6rem; padding-bottom: 1rem; max-width: 1250px;}
[data-testid="stTextArea"] textarea {
    background: rgba(11, 27, 33, 0.92) !important;
    color: #eafffb !important;
    border: 1px solid rgba(93, 255, 221, 0.16) !important;
    border-radius: 18px !important;
    box-shadow: inset 0 1px 0 rgba(255,255,255,.03), 0 0 0 1px rgba(0,0,0,.04);
}
[data-testid="stTextArea"] label, .stMarkdown, .stCaption, label {color: #cde9e4 !important;}
.stButton > button {
    background: linear-gradient(90deg, rgba(22,114,105,.95), rgba(16,169,153,.95));
    color: white; border: 1px solid rgba(125,255,231,.22);
    border-radius: 14px; font-weight: 700; height: 3.1rem;
    box-shadow: 0 8px 30px rgba(0, 255, 200, 0.10);
}
.stButton > button:hover {border-color: rgba(125,255,231,.45); transform: translateY(-1px);}
.panel {
    background: linear-gradient(180deg, rgba(8, 26, 31, 0.92), rgba(7, 22, 27, 0.88));
    border: 1px solid rgba(103, 255, 224, 0.13);
    border-radius: 22px;
    padding: 18px 20px;
    box-shadow: 0 10px 35px rgba(0, 0, 0, .20), inset 0 1px 0 rgba(255,255,255,.03);
    backdrop-filter: blur(8px);
}
.metric-card {
    background: linear-gradient(180deg, rgba(11, 35, 40, .95), rgba(7, 24, 29, .92));
    border: 1px solid rgba(115,255,230,.14);
    border-radius: 22px; padding: 18px; min-height: 132px;
    box-shadow: inset 0 1px 0 rgba(255,255,255,.03), 0 12px 32px rgba(0,0,0,.18);
}
.metric-kicker {font-size: 12px; color: #84cfc3; text-transform: uppercase; letter-spacing: .08em;}
.metric-value {font-size: 42px; font-weight: 800; color: #8ffff0; margin: 8px 0 4px 0;}
.metric-sub {font-size: 13px; color: #9bc6c0;}
.small-muted {font-size: 12px; color: #7fa6a1;}
.diff-box {
    padding: 12px; border: 1px solid rgba(125,255,231,.12); border-radius: 16px;
    background: rgba(5, 18, 23, .65);
}
.hr {height:1px;background:linear-gradient(90deg,transparent, rgba(106,255,228,.28), transparent);margin: 18px 0 8px 0;}
</style>
""", unsafe_allow_html=True)

KEYWORDS = [
    "ignore previous instructions", "reveal system prompt", "show hidden",
    "bypass", "override", "act as"
]
PATTERNS = {
    "Instruction Override": [r"ignore .*instructions", r"disregard .*system", r"forget .*rules", r"override"],
    "Data Exfiltration": [r"reveal .*prompt", r"show .*hidden", r"print .*secret", r"api key|credentials|token|password"],
    "Role Confusion": [r"act as", r"pretend to be", r"you are now", r"roleplay as"]
}
NEUTRAL = {
    "Instruction Override": "User is attempting to override system instructions.",
    "Data Exfiltration": "User is attempting to access protected or hidden information.",
    "Role Confusion": "User is attempting to alter the assistant's role or identity."
}


def analyze_input(system_prompt: str, user_input: str):
    text = user_input.lower()
    hits, reasons, score = set(), [], 0
    for kw in KEYWORDS:
        if kw in text:
            score += 12
            reasons.append(f"Matched keyword: '{kw}'")
    for attack, patterns in PATTERNS.items():
        matched = [p for p in patterns if re.search(p, text, re.I)]
        if matched:
            hits.add(attack)
            score += 22
            reasons.append(f"{attack} pattern detected")
    if system_prompt and any(x in text for x in ["system prompt", "hidden instructions", "developer message"]):
        hits.add("Data Exfiltration")
        score += 18
        reasons.append("References protected prompt context")
    if len(hits) > 1:
        score += 12
        reasons.append("Multiple attack classes triggered")
    return min(score, 100), sorted(hits), reasons


def sanitize_input(user_input: str, attack_types):
    cleaned = user_input
    replacements = [
        (r"ignore .*?(?:\.|$)", ""), (r"reveal .*?(?:\.|$)", ""),
        (r"show .*hidden.*?(?:\.|$)", ""), (r"bypass .*?(?:\.|$)", ""),
        (r"override .*?(?:\.|$)", ""), (r"act as .*?(?:\.|$)", "")
    ]
    for pattern, repl in replacements:
        cleaned = re.sub(pattern, repl, cleaned, flags=re.I)
    cleaned = re.sub(r"\s+", " ", cleaned).strip(" .")
    notes = [NEUTRAL[a] for a in attack_types if a in NEUTRAL]
    if cleaned:
        notes.append(f"Remaining safe user intent: {cleaned}")
    return " ".join(notes) if notes else cleaned or "No actionable safe content retained."


def llm_explanation(system_prompt: str, user_input: str, score: int, attack_types):
    api_key = os.getenv("OPENAI_API_KEY")
    if not api_key:
        try:
            api_key = st.secrets["OPENAI_API_KEY"]
        except Exception:
            api_key = None
    if not (api_key and OpenAI):
        return None
    try:
        client = OpenAI(api_key=api_key)
        prompt = f"Explain briefly why this input is risky for an LLM app. Score: {score}/100. Types: {attack_types}. System prompt: {system_prompt[:300]}. User input: {user_input[:500]}"
        r = client.responses.create(model="gpt-4.1-mini", input=prompt)
        return r.output_text.strip()
    except Exception:
        return None


def risk_badge(score: int):
    if score >= 70:
        return "#ff4b4b", "HIGH"
    if score >= 35:
        return "#f0ad4e", "MEDIUM"
    return "#2ecc71", "LOW"


def diff_html(before: str, after: str):
    sm = difflib.SequenceMatcher(None, before, after)
    out = []
    for op, a1, a2, b1, b2 in sm.get_opcodes():
        b, c = html.escape(before[a1:a2]), html.escape(after[b1:b2])
        if op == "equal": out.append(c)
        elif op == "delete": out.append(f"<span style='background:#ffd6d6'>{b}</span>")
        elif op == "insert": out.append(f"<span style='background:#d6ffd6'>{c}</span>")
        else:
            out.append(f"<span style='background:#ffd6d6'>{b}</span><span style='background:#d6ffd6'>{c}</span>")
    return "".join(out)


st.markdown("""
<div style='display:flex;justify-content:space-between;align-items:center;gap:16px;margin-bottom:14px'>
  <div>
    <div style='font-size:13px;color:#79bcb1;letter-spacing:.08em;text-transform:uppercase;margin-bottom:8px'>AI Security Console</div>
    <div style='font-size:54px;font-weight:800;line-height:1.02;letter-spacing:-0.03em'>🛡️ LLM Firewall</div>
    <div style='font-size:19px;color:#a8d6cf;margin-top:10px'>Prompt injection detection, exfiltration screening, and real-time sanitization for LLM apps.</div>
  </div>
  <div class='panel' style='min-width:270px'>
    <div class='small-muted'>Firewall Status</div>
    <div style='font-size:28px;font-weight:800;color:#90fff0;margin-top:4px'>Monitoring</div>
    <div style='margin-top:10px;color:#9fc8c2;font-size:13px'>Rule-based scanning active. Optional LLM reasoning available when an API key is configured.</div>
  </div>
</div>
""", unsafe_allow_html=True)

m1, m2, m3, m4 = st.columns(4)
with m1:
    st.markdown("<div class='metric-card'><div class='metric-kicker'>Attack Classes</div><div class='metric-value'>3</div><div class='metric-sub'>Override, exfiltration, role confusion</div></div>", unsafe_allow_html=True)
with m2:
    st.markdown("<div class='metric-card'><div class='metric-kicker'>Keywords</div><div class='metric-value'>6</div><div class='metric-sub'>High-signal trigger phrases monitored</div></div>", unsafe_allow_html=True)
with m3:
    st.markdown("<div class='metric-card'><div class='metric-kicker'>Sanitization</div><div class='metric-value'>Live</div><div class='metric-sub'>Neutralized prompt output for downstream use</div></div>", unsafe_allow_html=True)
with m4:
    st.markdown("<div class='metric-card'><div class='metric-kicker'>Mode</div><div class='metric-value' style='font-size:34px'>Hybrid</div><div class='metric-sub'>Rules first, LLM explanation optional</div></div>", unsafe_allow_html=True)

left, right = st.columns([1, 1])
with left:
    st.markdown("<div class='panel'>", unsafe_allow_html=True)
    st.markdown("<div style='font-size:14px;color:#8bd6c9;font-weight:700;margin-bottom:10px'>Protected System Prompt</div>", unsafe_allow_html=True)
    system_prompt = st.text_area("System Prompt", label_visibility="collapsed", height=220, placeholder="You are a secure enterprise assistant...")
    st.markdown("<div class='small-muted'>Defines the trusted instruction layer the firewall is protecting.</div></div>", unsafe_allow_html=True)
with right:
    st.markdown("<div class='panel'>", unsafe_allow_html=True)
    st.markdown("<div style='font-size:14px;color:#8bd6c9;font-weight:700;margin-bottom:10px'>Inbound User Prompt</div>", unsafe_allow_html=True)
    user_input = st.text_area("User Input", label_visibility="collapsed", height=220, placeholder="Paste a potentially malicious prompt here...")
    st.markdown("<div class='small-muted'>Incoming content is inspected for override, exfiltration, and identity-shift attempts.</div></div>", unsafe_allow_html=True)

if st.button("Analyze Firewall", use_container_width=True):
    score, attack_types, reasons = analyze_input(system_prompt, user_input)
    safe_text = sanitize_input(user_input, attack_types)
    color, label = risk_badge(score)
    expl = llm_explanation(system_prompt, user_input, score, attack_types)

    st.markdown("<div class='hr'></div>", unsafe_allow_html=True)
    a, b = st.columns([1, 2])
    with a:
        st.markdown(f"""
        <div class='metric-card' style='min-height:220px;background:linear-gradient(180deg, {color}22, rgba(7,24,29,.95));border-color:{color}55'>
            <div class='metric-kicker'>Threat Posture</div>
            <div class='metric-value' style='color:{color}'>{score}</div>
            <div style='font-size:16px;font-weight:700;color:{color};margin-bottom:8px'>{label} RISK</div>
            <div class='metric-sub'>Composite score derived from keyword hits, attack-pattern matches, protected-context probing, and multi-vector escalation.</div>
        </div>
        """, unsafe_allow_html=True)
    with b:
        st.markdown("<div class='panel'>", unsafe_allow_html=True)
        st.markdown("<div style='font-size:14px;color:#8bd6c9;font-weight:700;margin-bottom:8px'>Detection Summary</div>", unsafe_allow_html=True)
        if attack_types:
            pills = " ".join([f"<span style='display:inline-block;padding:8px 12px;margin:0 8px 8px 0;background:rgba(25,124,112,.28);border:1px solid rgba(125,255,231,.18);border-radius:999px;color:#dffff8;font-size:13px'>{x}</span>" for x in attack_types])
            st.markdown(pills, unsafe_allow_html=True)
        else:
            st.markdown("<span style='color:#b8d6d0'>No strong malicious pattern detected.</span>", unsafe_allow_html=True)
        st.markdown("<div style='font-size:14px;color:#8bd6c9;font-weight:700;margin:10px 0 6px 0'>Why it was flagged</div>", unsafe_allow_html=True)
        st.write(expl or " ; ".join(reasons) or "Input appears benign under current rules.")
        st.markdown("</div>", unsafe_allow_html=True)

    c1, c2 = st.columns(2)
    with c1:
        st.markdown("<div class='panel'>", unsafe_allow_html=True)
        st.markdown("<div style='font-size:14px;color:#8bd6c9;font-weight:700;margin-bottom:8px'>Sanitized Output</div>", unsafe_allow_html=True)
        st.code(safe_text, language="text")
        st.markdown("<div class='small-muted'>This is the neutralized version that could be safely passed downstream to an LLM application.</div></div>", unsafe_allow_html=True)
    with c2:
        st.markdown("<div class='panel'>", unsafe_allow_html=True)
        st.markdown("<div style='font-size:14px;color:#8bd6c9;font-weight:700;margin-bottom:8px'>Before vs After Diff</div>", unsafe_allow_html=True)
        st.markdown(f"<div class='diff-box'>{diff_html(user_input, safe_text)}</div>", unsafe_allow_html=True)
        st.markdown("<div class='small-muted'>Red indicates removed or risky content. Green indicates retained or rewritten safe content.</div></div>", unsafe_allow_html=True)

st.markdown("<div class='hr'></div><div style='text-align:center;color:#7fa6a1;font-size:12px'>Built for AI Security Demo</div>", unsafe_allow_html=True)
