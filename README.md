# Fraud Shield – Golden Hour Scam Interrupter

A single-page, accessible Streamlit web application built to help scared, rushed, or non-tech-savvy Indian citizens (elderly parents, students) interrupt active cyber scams such as fake police **"Digital Arrest"** video calls and **AI Voice Clone** emergency calls.

## Key Features

1. **Emergency Assistance & Golden Hour (Top Banner + Tab 1)**
   - Prominent National Cyber Crime Helpline **1930** banner and direct link to [https://cybercrime.gov.in/](https://cybercrime.gov.in/).
   - **Auto-Draft 1930 Complaint Form** generating a copy-ready and downloadable report draft.
   - Clear Golden Hour disclaimer noting that reporting within 60 minutes increases the probability of banks holding funds, though fund freezing cannot be guaranteed.
2. **Mandatory Legal Safety Notice (Top Banner)**
   - Explicitly states: *"A video call is NOT a lawful arrest process under Indian law (BNSS). Independently verify any police or government official's identity."*
   - Clarifies that AI-generated scam analysis provides precautionary guidance and is **not** verified legal advice.
3. **Gemini AI Scam Analysis (Tab 2)**
   - Uses `gemini-1.5-flash` via `GEMINI_API_KEY` (read securely from `os.getenv("GEMINI_API_KEY")` or `st.secrets["GEMINI_API_KEY"]`).
   - Automatic **offline rule-based fallback** when no API key is configured or if the API cannot be reached.
4. **Local Family Safe Word Verification (Tab 3)**
   - Stores a private family secret phrase **only in local session memory (`st.session_state`)** with zero external transmission or disk storage.
5. **Demo Panic Alert & Copyable Emergency Message (Tab 4)**
   - Explicitly labeled **DEMO FEATURE — SIMULATED ALERT** with a clear warning that no live SMS or network message is sent, plus a 1-click copyable WhatsApp/SMS emergency message.

## Setup & Run

```bash
pip install -r requirements.txt
streamlit run app.py
```

### Optional: Enable Gemini AI Analysis

Set `GEMINI_API_KEY` in your environment (or in `.streamlit/secrets.toml` — never commit secrets to git):

```powershell
$env:GEMINI_API_KEY="your-api-key-here"
streamlit run app.py
```
