# Wireshark PCAP Investigation  

**Live demo:** (https://wireshark-pcap-investigation-hxrm6zculzvugnhup7gdd8.streamlit.app)

Investigation of a malware-traffic capture from malware-traffic-analysis.net.
Answers Who / What / When / How using Wireshark, with a Streamlit app that presents the case.

## Tools
Wireshark, VirusTotal, AbuseIPDB, Python, Streamlit

## Contents
- `report/` : full PDF report
- `evidence/` : screenshots
- `app.py` + `findings.json` : web app

## Run locally
```
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
streamlit run app.py
```

## Safety
The pcap is not included. All indicators are defanged.

## Author

**Shivling Jangam**  
B.Tech AI & ML Student | Aspiring SOC Analyst

- GitHub: [shivling-jangam](https://github.com/shivling-jangam)
- LinkedIn: [Shivling Jangam](https://www.linkedin.com/in/shivling-jangam-55a37a415/)
