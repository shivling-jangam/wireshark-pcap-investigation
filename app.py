import json
from pathlib import Path

import pandas as pd
import streamlit as st

st.set_page_config(page_title="PCAP Investigation", page_icon="🔎", layout="wide")

BASE = Path(__file__).parent
FINDINGS_FILE = BASE / "findings.json"
EVIDENCE_DIR = BASE / "evidence"


@st.cache_data
def load_findings():
    with open(FINDINGS_FILE, encoding="utf-8") as f:
        return json.load(f)


if not FINDINGS_FILE.exists():
    st.error("findings.json not found.")
    st.stop()

data = load_findings()
case = data["case"]

st.title(f"🔎 {case['title']}")
st.caption(f"Source: {case['source']}  |  Analyst: {case['analyst']}")

if "FILL IN" in json.dumps(data):
    st.warning("Some findings are still placeholders (FILL IN). Edit findings.json.")

c1, c2 = st.columns(2)
c1.metric("Verdict", case["verdict"])
c2.metric("Severity", case["severity"])

tab_summary, tab_timeline, tab_iocs, tab_evidence, tab_notes = st.tabs(
    ["Summary", "Timeline", "IOCs", "Evidence", "Triage notes"]
)

with tab_summary:
    st.subheader("Who")
    who_df = pd.DataFrame(list(data["who"].items()), columns=["Field", "Value"])
    st.table(who_df)
    st.subheader("What")
    st.write(data["what"])
    st.subheader("When")
    st.write(data["when"])
    st.subheader("How")
    st.write(data["how"])

with tab_timeline:
    st.dataframe(pd.DataFrame(data["timeline"]), use_container_width=True)

with tab_iocs:
    ioc_df = pd.DataFrame(data["iocs"])
    st.dataframe(ioc_df, use_container_width=True)
    st.download_button(
        "Download IOCs (CSV)",
        data=ioc_df.to_csv(index=False),
        file_name="iocs.csv",
        mime="text/csv",
    )
    st.caption("All indicators are defanged. Do not visit them.")

with tab_evidence:
    images = sorted(EVIDENCE_DIR.glob("*.png")) if EVIDENCE_DIR.exists() else []
    texts = sorted(EVIDENCE_DIR.glob("*.txt")) if EVIDENCE_DIR.exists() else []
    if not images and not texts:
        st.info("Add .txt or .png evidence files to the evidence/ folder.")
    for t in texts:
        with st.expander(t.name, expanded=False):
            st.code(t.read_text(encoding="utf-8", errors="replace")[:20000], language="text")
    for img in images:
        st.image(str(img), caption=img.name, use_container_width=True)

with tab_notes:
    st.write("Type your triage notes. They are kept only while this page is open.")
    notes = st.text_area("Triage notes", key="notes", height=300)
    st.download_button(
        "Download notes",
        data=notes,
        file_name="triage_notes.md",
        mime="text/markdown",
    )
