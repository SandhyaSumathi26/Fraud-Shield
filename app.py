"""Fraud Shield – Golden Hour Scam Interrupter.

Full-screen, wide-layout multipage Streamlit cybersecurity platform helping
Indian citizens interrupt active cyber scams such as fake police "Digital
Arrest" video calls and AI voice clones, with Senior Citizen Mode and
5-language support (English, Kannada, Tamil, Hindi, Telugu).
"""

from __future__ import annotations

import base64
import html
import json
from pathlib import Path

import streamlit as st

from i18n import GEMINI_LANGUAGE_NAMES, LANGUAGE_OPTIONS, SPEECH_LANG_CODES, t
from scam_analyzer import (
    RISK_HIGH,
    RISK_SAFE,
    RISK_SUSPICIOUS,
    SCAM_TYPES,
    analyze_scam_text,
    compute_risk_score,
    format_1930_complaint,
    get_gemini_api_key,
    verify_safe_word,
)

ASSETS_DIR = Path(__file__).resolve().parent / "assets"

PAGES = [
    ("Home", "nav_home"),
    ("Emergency Rescue", "nav_emergency"),
    ("AI Scam Analyzer", "nav_analyzer"),
    ("Family Safe Word", "nav_safeword"),
    ("Demo Panic Alert", "nav_panic"),
    ("About & Safety", "nav_about"),
]

EMERGENCY_WHATSAPP_MESSAGE = (
    "EMERGENCY: I am on a suspicious call demanding money/video arrest. "
    "Please call me back on my normal phone number immediately to help me verify!"
)

SAMPLE_DIGITAL_ARREST = (
    "This is Inspector Sharma from Mumbai Crime Branch CBI. Your Aadhaar was used "
    "in a FedEx parcel with illegal drugs. You are under Digital Arrest. Stay on "
    "this WhatsApp video call right now, do not tell anyone, and transfer ₹50,000 "
    "via UPI for verification or police will arrest you today."
)

SAMPLE_VOICE_CLONE = (
    "Mom please help me, I had a car accident and I am stuck at the hospital! "
    "My phone broke so I am calling from a friend's number. Do not call my old "
    "number. Send ₹25,000 on this UPI ID immediately, urgent!"
)

SAMPLE_SAFE_MESSAGE = (
    "Hi Maa, I reached the hostel safely after my train journey. "
    "I will call you after dinner around 9 PM. Love you!"
)

SUGGESTED_SAFE_WORDS = [
    "Blue Mango 42",
    "Filter Coffee 19",
    "Peacock Garden 8",
    "Gulab Jamun 55",
]

_SHIELD_SVG = (
    '<svg width="42" height="42" viewBox="0 0 24 24" fill="none" '
    'xmlns="http://www.w3.org/2000/svg" aria-hidden="true">'
    '<path d="M12 2L4 5.5V11.5C4 16.8 7.4 21.6 12 23C16.6 21.6 20 16.8 20 11.5V5.5L12 2Z" '
    'fill="#DC2626" stroke="#FFFFFF" stroke-width="1.8"/>'
    '<path d="M9 12.2L11.2 14.4L15.5 9.8" stroke="#FFFFFF" stroke-width="2.2" '
    'stroke-linecap="round" stroke-linejoin="round"/></svg>'
)


def _init_session_state() -> None:
    """Initialize all local-only session state keys."""
    defaults = {
        "current_page": "Home",
        "language": "en",
        "senior_mode": False,
        "family_safe_word": "",
        "demo_panic_triggered": False,
        "scam_input_text": "",
        "scam_analysis_result": None,
        "complaint_draft_text": "",
        "safe_word_suggestion_idx": 0,
    }
    for key, value in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = value


def _navigate_to(page_name: str) -> None:
    """Switch active page safely in session state."""
    valid_pages = {p[0] for p in PAGES}
    if page_name in valid_pages:
        st.session_state["current_page"] = page_name


def _asset_img_html(filename: str, alt_text: str, max_height: int = 135) -> str:
    """Load a local SVG asset as an inline data-URI img tag with alt text."""
    asset_path = ASSETS_DIR / filename
    if not asset_path.exists():
        return ""
    raw = asset_path.read_bytes()
    b64 = base64.b64encode(raw).decode("ascii")
    safe_alt = html.escape(alt_text)
    return (
        f'<img src="data:image/svg+xml;base64,{b64}" alt="{safe_alt}" '
        f'style="width:100%; max-height:{max_height}px; object-fit:contain; '
        f'border-radius:10px; display:block; margin:0 auto;" />'
    )


def _render_read_aloud_widget(text_to_speak: str, lang_code: str) -> None:
    """Render a browser Web Speech API Read Aloud button with graceful fallback."""
    speech_lang = SPEECH_LANG_CODES.get(lang_code, "en-IN")
    btn_label = t(lang_code, "read_aloud_btn")
    stop_label = t(lang_code, "read_aloud_stop")
    unsupported_msg = t(lang_code, "read_aloud_unsupported")

    payload_text = json.dumps(text_to_speak)
    payload_lang = json.dumps(speech_lang)
    payload_unsupported = json.dumps(unsupported_msg)

    widget_html = f"""
    <div style="display:flex; flex-wrap:wrap; gap:10px; align-items:center; margin:4px 0;">
      <button type="button" id="fs-speak-btn"
        style="background:#0B1F3A; color:#FFFFFF; border:2px solid #FFFFFF; border-radius:10px;
               padding:12px 22px; font-size:18px; font-weight:800; cursor:pointer; min-height:54px;">
        {html.escape(btn_label)}
      </button>
      <button type="button" id="fs-stop-btn"
        style="background:#475569; color:#FFFFFF; border:2px solid #CBD5E1; border-radius:10px;
               padding:12px 18px; font-size:18px; font-weight:700; cursor:pointer; min-height:54px;">
        {html.escape(stop_label)}
      </button>
      <span id="fs-tts-status" style="font-family:sans-serif; font-size:16px; color:#0F172A; font-weight:600;"></span>
    </div>
    <script>
      (function() {{
        const speakBtn = document.getElementById("fs-speak-btn");
        const stopBtn = document.getElementById("fs-stop-btn");
        const statusEl = document.getElementById("fs-tts-status");
        const text = {payload_text};
        const lang = {payload_lang};
        const unsupported = {payload_unsupported};

        if (!("speechSynthesis" in window)) {{
          statusEl.textContent = unsupported;
          speakBtn.disabled = true;
          speakBtn.style.opacity = "0.55";
          return;
        }}
        speakBtn.addEventListener("click", function() {{
          window.speechSynthesis.cancel();
          const utter = new SpeechSynthesisUtterance(text);
          utter.lang = lang;
          utter.rate = 0.92;
          window.speechSynthesis.speak(utter);
        }});
        stopBtn.addEventListener("click", function() {{
          window.speechSynthesis.cancel();
        }});
      }})();
    </script>
    """
    try:
        import streamlit.components.v1 as components

        components.v1.html(widget_html, height=74)
    except Exception:
        st.caption(unsupported_msg)


def _inject_accessible_styles(senior_mode: bool) -> None:
    """Apply full-width desktop-first cybersecurity design system & Indian script fonts."""
    base_font = "22px" if senior_mode else "18px"
    h1_size = "42px" if senior_mode else "38px"
    btn_height = "64px" if senior_mode else "54px"
    btn_font = "21px" if senior_mode else "18px"
    bg_color = "#FFFFFF" if senior_mode else "#F4F7FB"

    st.markdown(
        f"""
        <style>
        @import url('https://fonts.googleapis.com/css2?family=Noto+Sans:wght@400;700;900&family=Noto+Sans+Devanagari:wght@400;700;900&family=Noto+Sans+Kannada:wght@400;700;900&family=Noto+Sans+Tamil:wght@400;700;900&family=Noto+Sans+Telugu:wght@400;700;900&display=swap');

        .stApp {{
            background-color: {bg_color};
            font-family: 'Noto Sans', 'Noto Sans Kannada', 'Noto Sans Tamil', 'Noto Sans Devanagari', 'Noto Sans Telugu', 'Nirmala UI', sans-serif !important;
        }}
        html, body, [class*="css"], .stMarkdown, .stMarkdown p, .stMarkdown li,
        .stTextInput label, .stTextArea label, .stSelectbox label, .stNumberInput label,
        .stCheckbox label {{
            font-family: 'Noto Sans', 'Noto Sans Kannada', 'Noto Sans Tamil', 'Noto Sans Devanagari', 'Noto Sans Telugu', 'Nirmala UI', sans-serif !important;
            font-size: {base_font} !important;
            line-height: 1.6 !important;
            color: #0F172A;
        }}

        /* Full-width desktop layout */
        .main .block-container {{
            max-width: 100% !important;
            padding: 1.5rem 2.5rem 3rem 2.5rem !important;
        }}

        /* Permanent Deep Navy Sidebar */
        [data-testid="stSidebar"] {{
            background-color: #0B1F3A !important;
            border-right: 1px solid #1E3A5F;
        }}
        [data-testid="stSidebar"] * {{
            color: #F8FAFC !important;
        }}
        [data-testid="stSidebar"] .stSelectbox div[data-baseweb="select"] * {{
            color: #0F172A !important;
        }}
        [data-testid="stSidebar"] .stButton > button {{
            min-height: {btn_height} !important;
            font-size: {btn_font} !important;
            font-weight: 700 !important;
            border-radius: 10px !important;
            text-align: left !important;
            justify-content: flex-start !important;
            padding: 10px 16px !important;
            margin-bottom: 4px;
            border: 1px solid #1E3A5F !important;
            background-color: #112A4C !important;
            color: #E2E8F0 !important;
        }}
        [data-testid="stSidebar"] .stButton > button[kind="primary"] {{
            background-color: #DC2626 !important;
            border-color: #FCA5A5 !important;
            color: #FFFFFF !important;
        }}
        .sidebar-brand {{
            padding: 6px 4px 12px 4px;
            border-bottom: 1px solid #1E3A5F;
            margin-bottom: 12px;
        }}
        .sidebar-brand-row {{
            display: flex;
            align-items: center;
            gap: 10px;
        }}
        .sidebar-brand h2 {{
            margin: 0 !important;
            font-size: 22px !important;
            font-weight: 900 !important;
            color: #FFFFFF !important;
        }}
        .sidebar-sub {{
            margin: 2px 0 0 0 !important;
            font-size: 14px !important;
            color: #93C5FD !important;
        }}
        .sidebar-helpline {{
            background-color: #7F1D1D;
            border: 2px solid #FCA5A5;
            border-radius: 12px;
            padding: 14px;
            margin-top: 14px;
        }}
        .sidebar-helpline h4 {{
            margin: 0 0 4px 0 !important;
            font-size: 17px !important;
            font-weight: 800 !important;
            color: #FFFFFF !important;
        }}
        .sidebar-helpline p {{
            margin: 0 !important;
            font-size: 15px !important;
            color: #FEE2E2 !important;
        }}

        /* Senior Citizen Persistent Emergency Bar */
        .senior-top-bar {{
            background-color: #991B1B;
            color: #FFFFFF;
            border: 3px solid #FEF08A;
            border-radius: 14px;
            padding: 16px 22px;
            margin-bottom: 16px;
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            justify-content: space-between;
            gap: 12px;
        }}
        .senior-top-bar h3 {{
            margin: 0 !important;
            color: #FFFFFF !important;
            font-size: 24px !important;
            font-weight: 900 !important;
        }}
        .senior-call-pill {{
            background-color: #FEF08A;
            color: #111827 !important;
            font-size: 22px !important;
            font-weight: 900 !important;
            padding: 12px 24px;
            border-radius: 10px;
            text-decoration: none !important;
            border: 2px solid #FFFFFF;
        }}

        /* Hero Section */
        .hero-grid {{
            display: grid;
            grid-template-columns: 1.55fr 1fr;
            gap: 20px;
            margin-bottom: 20px;
        }}
        .hero-brand-card {{
            background: linear-gradient(135deg, #0B1F3A 0%, #15345E 100%);
            color: #FFFFFF;
            border-radius: 18px;
            padding: 26px 30px;
            border: 1px solid #1E3A5F;
            box-shadow: 0 12px 30px rgba(11, 31, 58, 0.16);
            display: grid;
            grid-template-columns: 1.4fr 0.85fr;
            gap: 16px;
            align-items: center;
        }}
        .brand-row {{
            display: flex;
            align-items: center;
            gap: 12px;
            margin-bottom: 10px;
        }}
        .brand-kicker {{
            font-size: 14px !important;
            font-weight: 800;
            letter-spacing: 0.8px;
            text-transform: uppercase;
            color: #93C5FD !important;
        }}
        .hero-brand-card h1 {{
            color: #FFFFFF !important;
            font-size: {h1_size} !important;
            font-weight: 900 !important;
            margin: 0 !important;
            line-height: 1.15 !important;
        }}
        .hero-tagline {{
            color: #FCA5A5 !important;
            font-size: 22px !important;
            font-weight: 800 !important;
            margin: 8px 0 !important;
        }}
        .hero-reassure {{
            color: #E2E8F0 !important;
            font-size: {base_font} !important;
            margin: 0 !important;
        }}

        /* Emergency 1930 Card */
        .hero-emergency-card {{
            background-color: #FFFFFF;
            border: 3px solid #B91C1C;
            border-top: 10px solid #B91C1C;
            border-radius: 18px;
            padding: 22px 24px;
            box-shadow: 0 10px 26px rgba(185, 28, 28, 0.12);
            display: flex;
            flex-direction: column;
            justify-content: space-between;
        }}
        .emergency-kicker {{
            color: #991B1B !important;
            font-size: 14px !important;
            font-weight: 900 !important;
            letter-spacing: 0.8px;
            text-transform: uppercase;
            margin: 0 0 4px 0 !important;
        }}
        .emergency-big-num {{
            font-size: 46px !important;
            font-weight: 900 !important;
            color: #0B1F3A !important;
            line-height: 1.05 !important;
            margin: 0 0 12px 0 !important;
        }}
        .btn-call-1930 {{
            display: block;
            text-align: center;
            background-color: #B91C1C;
            color: #FFFFFF !important;
            font-size: {btn_font} !important;
            font-weight: 900 !important;
            padding: 15px 18px;
            min-height: {btn_height};
            border-radius: 10px;
            text-decoration: none !important;
            border: 2px solid #7F1D1D;
            margin-bottom: 10px;
        }}
        .btn-portal {{
            display: block;
            text-align: center;
            background-color: #0B1F3A;
            color: #FFFFFF !important;
            font-size: {btn_font} !important;
            font-weight: 800 !important;
            padding: 14px 16px;
            min-height: {btn_height};
            border-radius: 10px;
            text-decoration: none !important;
            border: 2px solid #0B1F3A;
        }}

        /* Golden Hour Card */
        .golden-card {{
            background-color: #FFF5F5;
            border: 2px solid #DC2626;
            border-left: 10px solid #B91C1C;
            border-radius: 16px;
            padding: 20px 24px;
            margin-bottom: 16px;
        }}
        .golden-grid {{
            display: grid;
            grid-template-columns: 1.8fr 1fr;
            gap: 18px;
            align-items: center;
        }}
        .golden-title {{
            color: #991B1B !important;
            font-size: 24px !important;
            font-weight: 900 !important;
            margin: 0 0 6px 0 !important;
        }}
        .golden-lead {{
            color: #0F172A !important;
            font-size: 20px !important;
            font-weight: 800 !important;
            margin: 0 0 6px 0 !important;
        }}
        .golden-text {{
            color: #1E293B !important;
            font-size: {base_font} !important;
            margin: 4px 0 !important;
        }}
        .countdown-illustration {{
            background-color: #0B1F3A;
            color: #FFFFFF;
            border-radius: 14px;
            padding: 16px 18px;
            text-align: center;
            border: 2px solid #1E3A5F;
        }}
        .countdown-label {{
            font-size: 13px !important;
            font-weight: 800 !important;
            color: #FCA5A5 !important;
            text-transform: uppercase;
            margin-bottom: 4px;
        }}
        .countdown-clock {{
            font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
            font-size: 34px !important;
            font-weight: 900 !important;
            color: #FFFFFF !important;
            margin: 2px 0 8px 0;
        }}
        .countdown-bar-bg {{
            background-color: #334155;
            height: 10px;
            border-radius: 999px;
            overflow: hidden;
            margin-bottom: 6px;
        }}
        .countdown-bar-fill {{
            background-color: #EF4444;
            width: 75%;
            height: 100%;
            border-radius: 999px;
        }}
        .countdown-caption {{
            font-size: 14px !important;
            color: #CBD5E1 !important;
        }}

        /* Legal Safety Strip */
        .legal-notice-banner {{
            background-color: #FFFBEB;
            color: #1F2937;
            border: 2px solid #D97706;
            border-left: 10px solid #B45309;
            border-radius: 14px;
            padding: 16px 22px;
            margin-bottom: 18px;
        }}
        .legal-notice-title {{
            font-size: 19px !important;
            font-weight: 900 !important;
            color: #78350F !important;
            margin-bottom: 4px !important;
        }}
        .legal-notice-banner p {{
            color: #111827 !important;
            font-size: {base_font} !important;
            margin: 4px 0 !important;
        }}

        /* Feature Cards & Step Cards */
        .feature-card {{
            background-color: #FFFFFF;
            border: 1.5px solid #CBD5E1;
            border-top: 5px solid #0B1F3A;
            border-radius: 14px;
            padding: 16px 18px;
            margin-bottom: 10px;
            box-shadow: 0 4px 12px rgba(15, 23, 42, 0.05);
            min-height: 220px;
        }}
        .feature-card-urgent {{ border-top-color: #B91C1C; }}
        .feature-card-safe {{ border-top-color: #0F766E; }}
        .feature-card h4 {{
            margin: 10px 0 6px 0 !important;
            font-size: 20px !important;
            font-weight: 800 !important;
            color: #0B1F3A !important;
        }}
        .feature-card p {{
            margin: 0 !important;
            font-size: {base_font} !important;
            color: #334155 !important;
        }}

        .step-grid-3 {{
            display: grid;
            grid-template-columns: repeat(3, minmax(0, 1fr));
            gap: 14px;
            margin: 10px 0 20px 0;
        }}
        .step-card {{
            background-color: #FFFFFF;
            border: 2px solid #CBD5E1;
            border-radius: 14px;
            padding: 20px;
        }}
        .step-badge {{
            display: inline-block;
            background-color: #0B1F3A;
            color: #FFFFFF;
            font-size: 15px !important;
            font-weight: 800;
            padding: 4px 10px;
            border-radius: 6px;
            margin-bottom: 8px;
        }}
        .step-badge-red {{ background-color: #B91C1C; }}
        .step-card p {{
            margin: 0 !important;
            font-size: {base_font} !important;
            color: #1E293B !important;
        }}

        /* Digital Arrest Contrasting Cards */
        .compare-grid {{
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 16px;
            margin: 12px 0 22px 0;
        }}
        .card-red-flag {{
            background-color: #FEF2F2;
            border: 2px solid #DC2626;
            border-left: 8px solid #991B1B;
            border-radius: 14px;
            padding: 20px 22px;
        }}
        .card-safety-reminder {{
            background-color: #FFFFFF;
            border: 2px solid #0B1F3A;
            border-left: 8px solid #0F766E;
            border-radius: 14px;
            padding: 20px 22px;
        }}
        .awareness-tag {{
            display: inline-block;
            font-size: 14px !important;
            font-weight: 900;
            padding: 3px 10px;
            border-radius: 6px;
            margin-bottom: 8px;
        }}
        .tag-red {{ background-color: #991B1B; color: #FFFFFF; }}
        .tag-navy {{ background-color: #0F766E; color: #FFFFFF; }}
        .card-red-flag h4, .card-safety-reminder h4 {{
            margin: 0 0 8px 0 !important;
            font-size: 20px !important;
            font-weight: 900 !important;
            color: #0F172A !important;
        }}
        .awareness-list {{
            margin: 0;
            padding-left: 20px;
            color: #1E293B;
        }}
        .awareness-list li {{
            margin-bottom: 6px;
            font-size: {base_font} !important;
        }}

        /* Cards & Status Badges */
        .section-card {{
            background-color: #FFFFFF;
            border: 1.5px solid #CBD5E1;
            border-radius: 14px;
            padding: 20px 22px;
            margin-bottom: 16px;
        }}
        .demo-badge {{
            display: inline-block;
            background-color: #0B1F3A;
            color: #FFFFFF;
            font-size: 16px;
            font-weight: 800;
            padding: 7px 16px;
            border-radius: 8px;
            margin-bottom: 12px;
        }}
        .status-pill {{
            display: inline-block;
            font-size: 16px;
            font-weight: 800;
            padding: 6px 14px;
            border-radius: 8px;
            margin-bottom: 10px;
        }}
        .pill-active {{ background-color: #DCFCE7; color: #14532D; border: 2px solid #16A34A; }}
        .pill-inactive {{ background-color: #E2E8F0; color: #1E293B; border: 2px solid #64748B; }}
        .pill-ai {{ background-color: #DBEAFE; color: #1E3A8A; border: 2px solid #2563EB; }}

        .tactic-wrap {{ display: flex; flex-wrap: wrap; gap: 8px; margin: 8px 0 14px 0; }}
        .tactic-pill {{
            display: inline-block;
            background-color: #FFFFFF;
            color: #0F172A;
            border: 2px solid #475569;
            border-radius: 8px;
            padding: 6px 14px;
            font-size: {base_font};
            font-weight: 700;
        }}
        .risk-card {{ border-radius: 14px; padding: 20px 22px; margin: 12px 0; color: #FFFFFF; }}
        .risk-card-top {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; margin-bottom: 8px; }}
        .risk-card-title {{ font-size: 22px !important; font-weight: 900 !important; }}
        .risk-score-badge {{ background-color: #FFFFFF; color: #0F172A; font-size: 18px; font-weight: 900; padding: 6px 14px; border-radius: 8px; }}
        .risk-meter {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 6px; margin-top: 10px; }}
        .meter-seg {{ text-align: center; padding: 6px 8px; border-radius: 8px; font-size: 15px; font-weight: 800; background-color: rgba(255, 255, 255, 0.2); color: #FFFFFF; }}
        .meter-seg-active {{ background-color: #FFFFFF; color: #0F172A; border: 2px solid #0F172A; }}
        .risk-high {{ background-color: #991B1B; border: 3px solid #FCA5A5; }}
        .risk-suspicious {{ background-color: #B45309; border: 3px dashed #FEF08A; }}
        .risk-safe {{ background-color: #0F766E; border: 3px solid #99F6E4; }}

        .sms-preview {{
            background-color: #FFFFFF;
            border: 2px solid #0B1F3A;
            border-left: 8px solid #0B1F3A;
            border-radius: 12px;
            padding: 16px 18px;
            margin: 12px 0;
            color: #0F172A;
            font-size: {base_font};
            font-weight: 600;
        }}

        /* Large Touch-Friendly Buttons & Inputs */
        .main div.stButton > button,
        .main div.stFormSubmitButton > button,
        .main div.stDownloadButton > button,
        .main div.stLinkButton > a {{
            min-height: {btn_height} !important;
            font-size: {btn_font} !important;
            font-weight: 800 !important;
            border-radius: 10px !important;
            padding: 12px 20px !important;
            width: 100%;
        }}
        .main div.stButton > button[kind="primary"],
        .main div.stFormSubmitButton > button[kind="primary"] {{
            background-color: #B91C1C !important;
            color: #FFFFFF !important;
            border: 2px solid #7F1D1D !important;
        }}
        .stTextInput input, .stNumberInput input, .stTextArea textarea {{
            font-size: {base_font} !important;
            padding: 12px 14px !important;
            border: 2px solid #64748B !important;
            border-radius: 10px !important;
            background-color: #FFFFFF !important;
        }}

        @media (max-width: 900px) {{
            .main .block-container {{
                padding: 1rem 1rem 2.5rem 1rem !important;
            }}
            .hero-grid, .hero-brand-card, .golden-grid, .step-grid-3, .compare-grid {{
                grid-template-columns: 1fr;
            }}
        }}
        </style>
        """,
        unsafe_allow_html=True,
    )


def _render_sidebar() -> tuple[str, str, bool]:
    """Render permanent sidebar with Language Selector, Senior Mode toggle, and navigation."""
    current = st.session_state.get("current_page", "Home")
    valid_pages = [p[0] for p in PAGES]
    if current not in valid_pages:
        current = "Home"
        st.session_state["current_page"] = current

    lang_code = st.session_state.get("language", "en")
    if lang_code not in LANGUAGE_OPTIONS:
        lang_code = "en"
        st.session_state["language"] = "en"

    with st.sidebar:
        st.markdown(
            f"""
            <div class="sidebar-brand">
                <div class="sidebar-brand-row">
                    {_SHIELD_SVG}
                    <div>
                        <h2>Fraud Shield</h2>
                        <p class="sidebar-sub">Golden Hour Cyber Defense</p>
                    </div>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        # Language selector (English default)
        lang_keys = list(LANGUAGE_OPTIONS.keys())
        selected_lang = st.selectbox(
            t(lang_code, "lang_label"),
            options=lang_keys,
            index=lang_keys.index(lang_code),
            format_func=lambda code: LANGUAGE_OPTIONS[code],
            key="language_selector",
        )
        st.session_state["language"] = selected_lang
        lang_code = selected_lang

        # Clearly visible Senior Citizen Mode toggle
        senior_mode = st.checkbox(
            t(lang_code, "senior_mode_label"),
            value=bool(st.session_state.get("senior_mode", False)),
            help=t(lang_code, "senior_mode_help"),
            key="senior_mode_toggle",
        )
        st.session_state["senior_mode"] = senior_mode

        st.divider()

        # In Senior Citizen Mode, keep navigation minimal and distraction-free
        visible_pages = PAGES[:4] if senior_mode else PAGES
        for page_name, nav_key in visible_pages:
            label = t(lang_code, nav_key)
            btn_type = "primary" if current == page_name else "secondary"
            if st.button(label, key=f"nav_sidebar_{page_name}", type=btn_type, use_container_width=True):
                _navigate_to(page_name)
                current = page_name

        st.markdown(
            f"""
            <div class="sidebar-helpline">
                <h4>{html.escape(t(lang_code, "helpline_title"))}: 1930</h4>
                <p>cybercrime.gov.in</p>
            </div>
            """,
            unsafe_allow_html=True,
        )

    return st.session_state.get("current_page", "Home"), lang_code, bool(st.session_state.get("senior_mode", False))


def _render_senior_mode_header(lang_code: str) -> None:
    """Render prominent 1930 emergency bar + Senior Citizen Mode intro on every page when enabled."""
    call_label = html.escape(t(lang_code, "call_1930_btn"))
    title_label = html.escape(t(lang_code, "senior_intro_title"))
    desc_label = html.escape(t(lang_code, "senior_intro_desc"))
    elderly_img = _asset_img_html("elderly_smartphone.svg", "Elderly Indian citizen safely using a smartphone", 110)

    st.markdown(
        f"""
        <div class="senior-top-bar" role="region" aria-label="Senior Citizen Emergency Bar">
            <h3>{title_label}</h3>
            <a class="senior-call-pill" href="tel:1930">{call_label} (1930)</a>
        </div>
        """,
        unsafe_allow_html=True,
    )

    c_img, c_txt = st.columns([0.4, 1.6])
    with c_img:
        if elderly_img:
            st.markdown(elderly_img, unsafe_allow_html=True)
    with c_txt:
        st.info(desc_label)
        _render_read_aloud_widget(
            f"{t(lang_code, 'senior_intro_desc')} {t(lang_code, 'step1_title')}: {t(lang_code, 'step1_desc')} "
            f"{t(lang_code, 'step2_title')}: {t(lang_code, 'step2_desc')} {t(lang_code, 'step3_title')}: {t(lang_code, 'step3_desc')}",
            lang_code,
        )


def _render_page_home(lang_code: str, senior_mode: bool) -> None:
    """Page 1: Full-width cybersecurity landing dashboard."""
    hero_img = _asset_img_html("elderly_smartphone.svg", "Elderly Indian person safely using a smartphone", 150)

    st.markdown(
        f"""
        <div class="hero-grid">
            <div class="hero-brand-card">
                <div>
                    <div class="brand-row">
                        {_SHIELD_SVG}
                        <div>
                            <div class="brand-kicker">{html.escape(t(lang_code, "hero_kicker"))}</div>
                            <h1>Fraud Shield</h1>
                        </div>
                    </div>
                    <p class="hero-tagline">{html.escape(t(lang_code, "hero_subtitle"))}</p>
                    <p class="hero-reassure">{html.escape(t(lang_code, "hero_reassure"))}</p>
                </div>
                <div>{hero_img}</div>
            </div>
            <div class="hero-emergency-card" role="region" aria-label="Emergency Cyber Crime Helpline 1930">
                <div>
                    <div class="emergency-kicker">{html.escape(t(lang_code, "helpline_title"))}</div>
                    <div class="emergency-big-num">1930</div>
                </div>
                <div>
                    <a class="btn-call-1930" href="tel:1930">{html.escape(t(lang_code, "call_1930_btn"))}</a>
                    <a class="btn-portal" href="https://cybercrime.gov.in/" target="_blank" rel="noopener noreferrer">
                        {html.escape(t(lang_code, "portal_btn"))}
                    </a>
                </div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if not senior_mode:
        _render_read_aloud_widget(
            f"{t(lang_code, 'hero_subtitle')} {t(lang_code, 'hero_reassure')} "
            f"{t(lang_code, 'golden_title')} {t(lang_code, 'golden_lead')}",
            lang_code,
        )

    st.markdown(
        f"""
        <div class="golden-card" role="region" aria-label="Golden Hour Emergency Guidance">
            <div class="golden-grid">
                <div>
                    <h2 class="golden-title">{html.escape(t(lang_code, "golden_title"))}</h2>
                    <p class="golden-lead">{html.escape(t(lang_code, "golden_lead"))}</p>
                    <p class="golden-text">{html.escape(t(lang_code, "golden_desc"))}</p>
                </div>
                <div class="countdown-illustration" aria-label="Golden Hour 60-minute illustration">
                    <div class="countdown-label">Golden Hour (Illustration)</div>
                    <div class="countdown-clock">00:60:00</div>
                    <div class="countdown-bar-bg"><div class="countdown-bar-fill"></div></div>
                    <div class="countdown-caption">0 - 60 min</div>
                </div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.markdown(
        f"""
        <div class="legal-notice-banner" role="alert" aria-label="Mandatory Legal Safety Notice">
            <div class="legal-notice-title">{html.escape(t(lang_code, "legal_title"))}</div>
            <p><strong>{html.escape(t(lang_code, "legal_bnss"))}</strong></p>
            <p>{html.escape(t(lang_code, "legal_ai"))}</p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.subheader(t(lang_code, "tools_heading"))
    c1, c2, c3, c4 = st.columns(4)
    cards = [
        (c1, "Emergency Rescue", "nav_emergency", "card_rescue_desc", "emergency_1930.svg", "Emergency 1930 reporting", "feature-card-urgent", "primary"),
        (c2, "AI Scam Analyzer", "nav_analyzer", "card_analyzer_desc", "voice_clone_awareness.svg", "AI voice cloning awareness", "", "secondary"),
        (c3, "Family Safe Word", "nav_safeword", "card_safeword_desc", "family_safety.svg", "Family members discussing online safety", "feature-card-safe", "secondary"),
        (c4, "Demo Panic Alert", "nav_panic", "card_panic_desc", "upi_banking_safety.svg", "Online banking and UPI safety", "feature-card-urgent", "secondary"),
    ]
    for col, page_target, title_key, desc_key, img_file, alt_txt, extra_cls, btn_type in cards:
        with col:
            img_tag = _asset_img_html(img_file, alt_txt, 105)
            st.markdown(
                f"""
                <div class="feature-card {extra_cls}">
                    {img_tag}
                    <h4>{html.escape(t(lang_code, title_key))}</h4>
                    <p>{html.escape(t(lang_code, desc_key))}</p>
                </div>
                """,
                unsafe_allow_html=True,
            )
            if st.button(
                f"{t(lang_code, 'open_btn')} {t(lang_code, title_key)}",
                key=f"home_btn_{page_target}",
                type=btn_type,
                use_container_width=True,
            ):
                _navigate_to(page_target)


def _render_page_emergency_rescue(lang_code: str) -> None:
    """Page 2: Emergency Guidance, Digital Arrest Scam Awareness, and 1930 Complaint Generator."""
    st.title(t(lang_code, "nav_emergency"))

    top_left, top_right = st.columns([1.3, 1])
    with top_left:
        st.markdown(
            f"""
            <div class="golden-card" style="margin-bottom:12px;">
                <h3 class="golden-title">{html.escape(t(lang_code, "golden_title"))}</h3>
                <p class="golden-lead">{html.escape(t(lang_code, "golden_lead"))}</p>
                <p class="golden-text">{html.escape(t(lang_code, "golden_desc"))}</p>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with top_right:
        st.markdown(
            f"""
            <div class="hero-emergency-card" style="margin-bottom:12px;">
                <div class="emergency-kicker">{html.escape(t(lang_code, "helpline_title"))}</div>
                <div class="emergency-big-num">1930</div>
                <a class="btn-call-1930" href="tel:1930">{html.escape(t(lang_code, "call_1930_btn"))}</a>
            </div>
            """,
            unsafe_allow_html=True,
        )
        st.link_button(t(lang_code, "portal_btn"), "https://cybercrime.gov.in/", use_container_width=True)

    st.markdown(
        f"""
        <div class="step-grid-3">
            <div class="step-card">
                <div class="step-badge step-badge-red">{html.escape(t(lang_code, "step1_title"))}</div>
                <p>{html.escape(t(lang_code, "step1_desc"))}</p>
            </div>
            <div class="step-card">
                <div class="step-badge">{html.escape(t(lang_code, "step2_title"))}</div>
                <p>{html.escape(t(lang_code, "step2_desc"))}</p>
            </div>
            <div class="step-card">
                <div class="step-badge step-badge-red">{html.escape(t(lang_code, "step3_title"))}</div>
                <p>{html.escape(t(lang_code, "step3_desc"))}</p>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    scam_img = _asset_img_html("video_scam_warning.svg", "Fake police video call scam awareness", 120)
    upi_img = _asset_img_html("upi_banking_safety.svg", "Online banking and UPI safety", 120)
    st.markdown(
        f"""
        <div class="compare-grid">
            <div class="card-red-flag">
                {scam_img}
                <div class="awareness-tag tag-red" style="margin-top:10px;">SCAM ALERT</div>
                <h4>{html.escape(t(lang_code, "red_flag_title"))}</h4>
                <ul class="awareness-list">
                    <li>{html.escape(t(lang_code, "red_flag_1"))}</li>
                    <li>{html.escape(t(lang_code, "red_flag_2"))}</li>
                    <li>{html.escape(t(lang_code, "red_flag_3"))}</li>
                    <li>{html.escape(t(lang_code, "red_flag_4"))}</li>
                </ul>
            </div>
            <div class="card-safety-reminder">
                {upi_img}
                <div class="awareness-tag tag-navy" style="margin-top:10px;">VERIFY FIRST</div>
                <h4>{html.escape(t(lang_code, "safety_rem_title"))}</h4>
                <p style="margin:0; color:#1E293B;">
                    {html.escape(t(lang_code, "safety_rem_desc"))} {html.escape(t(lang_code, "legal_bnss"))}
                </p>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.subheader("1930 Complaint Generator")
    with st.form("complaint_1930_form"):
        col_a, col_b, col_c = st.columns(3)
        with col_a:
            scam_type = st.selectbox("Scam Type", SCAM_TYPES)
        with col_b:
            suspect_identifier = st.text_input(
                "Suspect UPI ID or Phone Number",
                placeholder="Example: 98XXXXXXXX or fraudster@okaxis",
            )
        with col_c:
            amount_transferred = st.number_input(
                "Amount Transferred (₹)",
                min_value=0,
                step=500,
                value=0,
            )
        incident_details = st.text_area(
            "Incident Details",
            height=130,
            placeholder="Example: Received a video call claiming to be police. Asked me to send ₹25,000 via UPI.",
        )
        submitted = st.form_submit_button("Create 1930 Complaint Draft", type="primary", use_container_width=True)

    if submitted:
        st.session_state["complaint_draft_text"] = format_1930_complaint(
            scam_type=scam_type,
            suspect_identifier=suspect_identifier,
            amount_transferred=amount_transferred,
            incident_details=incident_details,
        )

    if st.session_state["complaint_draft_text"]:
        st.code(st.session_state["complaint_draft_text"], language=None)
        st.download_button(
            label="Download Complaint Draft (.txt)",
            data=st.session_state["complaint_draft_text"],
            file_name="fraud_shield_1930_complaint_draft.txt",
            mime="text/plain",
            use_container_width=True,
        )


def _render_scam_result_card(result, lang_code: str) -> None:
    """Render structured AI/offline scam analysis without relying on color alone."""
    if result.analysis_source == "gemini":
        model_label = html.escape(result.model_used or "gemini-3.5-flash")
        st.markdown(
            f'<span class="status-pill pill-ai">Gemini AI ACTIVE ({model_label})</span>',
            unsafe_allow_html=True,
        )
    elif result.error_category:
        st.warning(f"Gemini AI Error Category: {result.error_category}. Showing Offline Rule-Based Check instead.")
    elif result.status_note:
        st.info(result.status_note)

    risk_score = compute_risk_score(result)
    if result.risk_level == RISK_HIGH:
        card_cls = "risk-high"
        headline = "[HIGH SCAM RISK] Hang up and do not send money"
        seg_safe, seg_susp, seg_high = "", "", "meter-seg-active"
    elif result.risk_level == RISK_SUSPICIOUS:
        card_cls = "risk-suspicious"
        headline = "[SUSPICIOUS] Pause and verify independently"
        seg_safe, seg_susp, seg_high = "", "meter-seg-active", ""
    else:
        card_cls = "risk-safe"
        headline = "[SAFE] No clear scam pattern detected"
        seg_safe, seg_susp, seg_high = "meter-seg-active", "", ""

    st.markdown(
        f"""
        <div class="risk-card {card_cls}">
            <div class="risk-card-top">
                <div class="risk-card-title">{headline}</div>
                <div class="risk-score-badge">Risk Score: {risk_score} / 100</div>
            </div>
            <div class="risk-meter">
                <div class="meter-seg {seg_safe}">SAFE</div>
                <div class="meter-seg {seg_susp}">SUSPICIOUS</div>
                <div class="meter-seg {seg_high}">HIGH SCAM RISK</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.subheader("Detected Scam Tactics")
    pills_html = "".join(
        f'<span class="tactic-pill">{html.escape(tactic)}</span>'
        for tactic in result.detected_tactics
    )
    st.markdown(f'<div class="tactic-wrap">{pills_html}</div>', unsafe_allow_html=True)

    st.subheader("Simple Explanation")
    st.markdown(f'<div class="section-card">{html.escape(result.simple_explanation)}</div>', unsafe_allow_html=True)

    st.subheader("Recommended Actions")
    for idx, action in enumerate(result.recommended_actions, start=1):
        st.write(f"**{idx}.** {action}")

    _render_read_aloud_widget(
        f"{result.risk_level}. {result.simple_explanation}",
        lang_code,
    )


def _render_page_ai_analyzer(lang_code: str) -> None:
    """Page 3: Dedicated 2-column AI Scam Analyzer workspace."""
    st.title(t(lang_code, "nav_analyzer"))
    st.info(f"{t(lang_code, 'legal_ai')} {t(lang_code, 'analyzer_offline_note')}")

    left_col, right_col = st.columns([1.05, 1])

    with left_col:
        api_key = get_gemini_api_key()
        result = st.session_state.get("scam_analysis_result")
        if result is not None and result.analysis_source == "gemini":
            model_label = html.escape(result.model_used or "gemini-3.5-flash")
            st.markdown(
                f'<span class="status-pill pill-ai">Gemini AI ACTIVE ({model_label})</span>',
                unsafe_allow_html=True,
            )
        elif api_key:
            st.markdown(
                '<span class="status-pill pill-inactive">Gemini API Key Detected • Offline Fallback Ready</span>',
                unsafe_allow_html=True,
            )
        else:
            st.markdown(
                '<span class="status-pill pill-inactive">Offline Fallback Active (No Gemini API Key Set)</span>',
                unsafe_allow_html=True,
            )

        s1, s2, s3 = st.columns(3)
        with s1:
            if st.button("Sample: Fake Police Video Call", use_container_width=True):
                st.session_state["scam_input_text"] = SAMPLE_DIGITAL_ARREST
        with s2:
            if st.button("Sample: Relative Voice Clone", use_container_width=True):
                st.session_state["scam_input_text"] = SAMPLE_VOICE_CLONE
        with s3:
            if st.button("Sample: Safe Family Text", use_container_width=True):
                st.session_state["scam_input_text"] = SAMPLE_SAFE_MESSAGE

        user_message = st.text_area(
            t(lang_code, "analyzer_instr"),
            key="scam_input_text",
            height=210,
            placeholder="Example: Someone called on video wearing a police uniform saying my Aadhaar is linked to a parcel...",
        )

        if st.button(t(lang_code, "analyze_btn"), type="primary", use_container_width=True):
            if not user_message.strip():
                st.warning(t(lang_code, "analyzer_empty_warn"))
            else:
                with st.spinner("Analyzing..."):
                    output_lang = GEMINI_LANGUAGE_NAMES.get(lang_code, "English")
                    st.session_state["scam_analysis_result"] = analyze_scam_text(
                        user_message,
                        api_key=api_key,
                        output_language=output_lang,
                    )

    with right_col:
        result = st.session_state.get("scam_analysis_result")
        if result is not None:
            _render_scam_result_card(result, lang_code)
        else:
            voice_img = _asset_img_html("voice_clone_awareness.svg", "AI voice cloning awareness", 145)
            st.markdown(
                f"""
                <div class="section-card">
                    {voice_img}
                    <h3 style="margin-top:12px;">{html.escape(t(lang_code, "nav_analyzer"))}</h3>
                    <p>{html.escape(t(lang_code, "analyzer_instr"))}</p>
                </div>
                """,
                unsafe_allow_html=True,
            )


def _render_page_family_safe_word(lang_code: str) -> None:
    """Page 4: Dedicated 2-column Family Safe Word setup and verification."""
    st.title(t(lang_code, "nav_safeword"))

    if st.session_state["family_safe_word"]:
        st.markdown(
            '<span class="status-pill pill-active">[SAVED LOCALLY] Safe Word Active</span>',
            unsafe_allow_html=True,
        )
    else:
        st.markdown(
            '<span class="status-pill pill-inactive">[NOT SET] No Local Safe Word Saved Yet</span>',
            unsafe_allow_html=True,
        )

    hide_phrase = st.checkbox("Hide secret phrase on screen", value=False)
    input_type = "password" if hide_phrase else "default"

    left_col, right_col = st.columns(2)
    with left_col:
        if st.button("Suggest an Easy Safe Word to Use", use_container_width=True):
            idx = st.session_state["safe_word_suggestion_idx"] % len(SUGGESTED_SAFE_WORDS)
            st.session_state["family_safe_word"] = SUGGESTED_SAFE_WORDS[idx]
            st.session_state["safe_word_suggestion_idx"] = idx + 1
            st.success("Suggested safe word saved locally!")

        new_phrase = st.text_input(
            t(lang_code, "safeword_instr"),
            value="",
            type=input_type,
            placeholder="Example: Blue Mango 42",
            key="safe_word_setup_input",
        )

        c_save, c_clear = st.columns(2)
        with c_save:
            if st.button(t(lang_code, "safeword_save_btn"), type="primary", use_container_width=True):
                cleaned = new_phrase.strip()
                if not cleaned:
                    st.warning("Please type a secret word or phrase first.")
                else:
                    st.session_state["family_safe_word"] = cleaned
                    st.success("Saved in local session memory only.")
        with c_clear:
            if st.button("Clear Saved Safe Word", use_container_width=True):
                st.session_state["family_safe_word"] = ""
                st.info("Cleared from local session memory.")

        if st.session_state["family_safe_word"]:
            shown = "••••••••" if hide_phrase else st.session_state["family_safe_word"]
            st.write(f"**Current Local Safe Word:** `{shown}`")

    with right_col:
        spoken_phrase = st.text_input(
            "Type what the caller said:",
            type=input_type,
            placeholder="Type spoken phrase...",
            key="safe_word_verify_input",
        )

        if st.button(t(lang_code, "safeword_check_btn"), type="primary", use_container_width=True):
            matched, feedback = verify_safe_word(st.session_state["family_safe_word"], spoken_phrase)
            if matched:
                st.success(feedback)
            else:
                st.error(feedback)

        family_img = _asset_img_html("family_safety.svg", "Family members discussing online safety", 125)
        st.markdown(
            f"""
            <div class="section-card">
                {family_img}
                <p style="margin-top:10px; margin-bottom:0;">{html.escape(t(lang_code, "safeword_limit"))}</p>
            </div>
            """,
            unsafe_allow_html=True,
        )


def _render_page_demo_panic_alert(lang_code: str) -> None:
    """Page 5: Dedicated Demo Panic Alert simulation workspace."""
    st.title(t(lang_code, "nav_panic"))
    st.markdown('<div class="demo-badge">DEMO FEATURE — SIMULATED ALERT</div>', unsafe_allow_html=True)

    left_col, right_col = st.columns([1, 1.15])
    with left_col:
        st.info(t(lang_code, "panic_instr"))

        if st.button(t(lang_code, "panic_btn"), type="primary", use_container_width=True):
            st.session_state["demo_panic_triggered"] = True

        if st.session_state["demo_panic_triggered"]:
            st.warning(t(lang_code, "panic_warn"))

    with right_col:
        escaped_msg = html.escape(EMERGENCY_WHATSAPP_MESSAGE)
        st.markdown(
            f'<div class="sms-preview"><strong>WhatsApp / SMS Preview:</strong><br>{escaped_msg}</div>',
            unsafe_allow_html=True,
        )
        st.code(EMERGENCY_WHATSAPP_MESSAGE, language=None)


def _render_page_about_safety(lang_code: str) -> None:
    """Page 6: Mission, Architecture, Privacy Principles, Safety Tips, and Resources."""
    st.title(t(lang_code, "about_title"))

    shield_img = _asset_img_html("cyber_shield.svg", "Cybersecurity shield and digital protection", 130)
    family_img = _asset_img_html("family_safety.svg", "Family members discussing online safety", 130)

    col1, col2 = st.columns(2)
    with col1:
        st.markdown(
            f"""
            <div class="section-card">
                {shield_img}
                <h3 style="margin-top:12px;">Project Mission</h3>
                <p>{html.escape(t(lang_code, "hero_reassure"))}</p>
                <h3>{html.escape(t(lang_code, "safety_tips_heading"))}</h3>
                <ul>
                    <li>{html.escape(t(lang_code, "safety_tip_1"))}</li>
                    <li>{html.escape(t(lang_code, "safety_tip_2"))}</li>
                    <li>{html.escape(t(lang_code, "safety_tip_3"))}</li>
                </ul>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with col2:
        st.markdown(
            f"""
            <div class="section-card">
                {family_img}
                <h3 style="margin-top:12px;">Privacy &amp; AI Limitations</h3>
                <p>{html.escape(t(lang_code, "safeword_instr"))}</p>
                <p>{html.escape(t(lang_code, "legal_bnss"))}</p>
                <p>{html.escape(t(lang_code, "legal_ai"))}</p>
                <p style="margin-bottom:0;">
                    <strong>{html.escape(t(lang_code, "helpline_title"))}:</strong> 1930 •
                    <strong>Portal:</strong> https://cybercrime.gov.in/
                </p>
            </div>
            """,
            unsafe_allow_html=True,
        )


def main() -> None:
    """Application entry point."""
    st.set_page_config(
        page_title="Fraud Shield – Cyber Safety Platform",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="collapsed",
    )

    _init_session_state()
    active_page, lang_code, senior_mode = _render_sidebar()
    _inject_accessible_styles(senior_mode)


    if senior_mode:
        _render_senior_mode_header(lang_code)

    if active_page == "Home":
        _render_page_home(lang_code, senior_mode)
    elif active_page == "Emergency Rescue":
        _render_page_emergency_rescue(lang_code)
    elif active_page == "AI Scam Analyzer":
        _render_page_ai_analyzer(lang_code)
    elif active_page == "Family Safe Word":
        _render_page_family_safe_word(lang_code)
    elif active_page == "Demo Panic Alert":
        _render_page_demo_panic_alert(lang_code)
    elif active_page == "About & Safety":
        _render_page_about_safety(lang_code)


if __name__ == "__main__":
    main()
    