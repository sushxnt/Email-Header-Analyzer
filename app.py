import streamlit as st
from analyzer import (
    parse_eml, parse_headers, get_header_table, get_auth_results, detect_spoofing,
)

st.set_page_config(page_title="Email Header Analyzer", layout="wide")
st.title("Email Header Analyzer")
st.caption("Drop an .eml file to check SPF, DKIM and DMARC and see whether the sender looks spoofed. Everything runs locally.")

uploaded = st.file_uploader("Drop an .eml file here", type=["eml", "txt"])
with st.expander("Or paste raw headers instead"):
    pasted = st.text_area("Raw headers", height=200)

analyze = st.button("Analyze", type="primary")

# Parse only when the button is clicked, and remember the result
if analyze:
    if uploaded:
        st.session_state["msg"] = parse_eml(uploaded.read())
    elif pasted.strip():
        st.session_state["msg"] = parse_headers(pasted)
    else:
        st.session_state["msg"] = None
        st.warning("Upload an .eml file or paste some headers first.")

msg = st.session_state.get("msg")


def show_verdict(col, name, verdict):
    with col:
        st.markdown(f"**{name}**")
        if verdict == "pass":
            st.success("PASS")
        elif verdict in ("fail", "permerror", "temperror"):
            st.error(verdict.upper())
        elif verdict == "not found":
            st.info("Not found")
        else:
            st.warning(verdict.upper())


if msg:
    auth = get_auth_results(msg)
    verdict, findings = detect_spoofing(msg, auth)

    # Verdict banner
    if verdict == "likely_spoofed":
        st.error("🚨 Likely spoofed")
    elif verdict == "suspicious":
        st.warning("⚠️ Suspicious: some checks raised concerns")
    elif verdict == "likely_legit":
        st.success("✅ Likely legitimate: authentication passed, no red flags")
    else:
        st.info("❔ Inconclusive: not enough authentication data")

    icons = {"high": "🔴", "medium": "🟠", "low": "🔵"}
    for severity, text in findings:
        st.markdown(f"{icons[severity]} {text}")

    st.subheader("Authentication")
    c1, c2, c3 = st.columns(3)
    show_verdict(c1, "SPF", auth["spf"])
    show_verdict(c2, "DKIM", auth["dkim"])
    show_verdict(c3, "DMARC", auth["dmarc"])

    st.subheader("Headers")
    st.dataframe(get_header_table(msg), use_container_width=True, hide_index=True)