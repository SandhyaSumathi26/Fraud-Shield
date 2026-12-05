"""Core scam analysis, 1930 complaint formatting, and local safe-word helpers."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any

RISK_HIGH = "HIGH SCAM RISK"
RISK_SUSPICIOUS = "SUSPICIOUS"
RISK_SAFE = "SAFE"

DEFAULT_GEMINI_MODEL = "gemini-3.5-flash"
GEMINI_FLASH_MODELS = (
    "gemini-3.5-flash",
    "gemini-3.5-flash-lite",
    "gemini-3.8-flash",
    "gemini-2.5-flash",
)

VALID_RISK_LEVELS = {RISK_HIGH, RISK_SUSPICIOUS, RISK_SAFE}

SCAM_TYPES = [
    'Fake Police / "Digital Arrest" Video Call',
    "AI Voice Clone (Relative / Friend Asking for Money)",
    "Fake Courier / Customs / Drugs Parcel Scam",
    "Bank KYC / Account Freeze / SIM Block Scam",
    "UPI / QR Code / Screen-Sharing Scam",
    "Part-Time Job / Investment / Task Scam",
    "Other Cyber Fraud",
]


@dataclass(frozen=True)
class ScamAnalysisResult:
    """Structured result returned by either Gemini AI or offline rule analysis."""

    risk_level: str
    detected_tactics: list[str]
    simple_explanation: str
    recommended_actions: list[str]
    analysis_source: str  # "gemini" or "offline"
    status_note: str = ""
    model_used: str = ""
    error_category: str = ""


def get_gemini_api_key() -> str | None:
    """Securely retrieve GEMINI_API_KEY from environment or Streamlit secrets.

    Returns None if not configured. Never logs or returns placeholders.
    """
    env_key = os.getenv("GEMINI_API_KEY", "").strip()
    if env_key:
        return env_key

    try:
        import streamlit as st

        if "GEMINI_API_KEY" in st.secrets:
            secret_val = st.secrets["GEMINI_API_KEY"]
            if isinstance(secret_val, str) and secret_val.strip():
                return secret_val.strip()
    except Exception:
        # Secrets file may not exist or Streamlit may be running in test mode.
        return None

    return None


def _normalize_risk_level(raw_risk: str) -> str:
    """Normalize a model-returned risk label to one of the three strict levels."""
    cleaned = (raw_risk or "").strip().upper()
    if cleaned in VALID_RISK_LEVELS:
        return cleaned
    if "HIGH" in cleaned or "SCAM" in cleaned or "DANGER" in cleaned:
        return RISK_HIGH
    if "SUSPICIOUS" in cleaned or "MEDIUM" in cleaned or "CAUTION" in cleaned:
        return RISK_SUSPICIOUS
    if "SAFE" in cleaned or "LOW" in cleaned:
        return RISK_SAFE
    return RISK_SUSPICIOUS


def _extract_json_object(raw_text: str) -> dict[str, Any]:
    """Parse JSON from a Gemini response, stripping optional markdown code fences."""
    cleaned = raw_text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned, flags=re.IGNORECASE)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start != -1 and end != -1 and end > start:
        cleaned = cleaned[start : end + 1]
    data = json.loads(cleaned)
    if not isinstance(data, dict):
        raise ValueError("Expected a JSON object from Gemini response.")
    return data

def _build_gemini_prompt(user_text: str, output_language: str = "English") -> str:
    """Build a safe multilingual prompt for Gemini scam analysis."""

    supported_languages = ["English", "Kannada", "Tamil", "Hindi", "Telugu"]

    if output_language not in supported_languages:
        output_language = "English"

    return f"""You are Fraud Shield, a cybersecurity assistant helping Indian citizens identify cyber scams.

LANGUAGE:
- Write ALL user-facing output in {output_language}.
- Keep JSON keys in English.
- Keep risk_level values exactly as specified.
- Use simple language suitable for elderly citizens.
- Do not translate or modify the original user message.

Analyze the suspicious message and return ONLY valid JSON:

{{
  "risk_level": "HIGH SCAM RISK",
  "detected_tactics": ["tactic 1", "tactic 2"],
  "simple_explanation": "Simple explanation in {output_language}",
  "recommended_actions": ["action 1", "action 2", "action 3"]
}}

RISK CLASSIFICATION:
- HIGH SCAM RISK: Strong scam indicators, urgent money demands, impersonation, OTP requests, threats or remote access requests.
- SUSPICIOUS: Unusual requests or warning signs requiring independent verification.
- SAFE: No common scam indicators detected. Never guarantee safety.

SAFETY RULES:
1. Never request OTP, PIN, passwords or banking credentials.
2. Treat urgent money demands combined with family emergencies as HIGH SCAM RISK.
3. Never claim that a family member is safe without independent verification.
4. For family emergency scams, tell the user to call their family member using their previously saved phone number.
5. Never encourage sending money to an unverified person.
6. If money was transferred, immediately advise calling 1930.
7. Mention cybercrime.gov.in for reporting cybercrime.
8. Never guarantee recovery of money.
9. Keep explanations calm, clear and short.
10. For HIGH SCAM RISK or SUSPICIOUS, recommend stopping contact and independently verifying the caller.
11. Return 2–5 detected tactics and 2–5 recommended actions.
12. Do not include Markdown or code fences around the JSON.

Suspicious call or message:
\"\"\"
{user_text.strip()}
\"\"\"
"""

def _classify_gemini_error(exc: Exception) -> str:
    """Map Gemini SDK / network exceptions to a safe, plain-English error category."""
    code = getattr(exc, "code", None)
    status = str(getattr(exc, "status", "") or "").upper()
    msg = str(exc).lower()
    exc_name = type(exc).__name__.lower()

    if code in (401, 403) or any(
        token in status or token in msg
        for token in ("api_key_invalid", "invalid api key", "permission_denied", "unauthenticated", "api key not valid")
    ):
        return "Invalid or unauthorized Gemini API key"

    if code == 429 or any(
        token in status or token in msg
        for token in ("resource_exhausted", "rate limit", "quota", "too many requests")
    ):
        return "Gemini API rate limit or quota exceeded"

    if code == 404 or "not_found" in status or "is not found" in msg:
        return "Selected Gemini model is unavailable"

    if any(
        token in exc_name or token in msg
        for token in ("connect", "timeout", "network", "getaddrinfo", "dns", "ssl", "unreachable")
    ):
        return "Network connection error while contacting Gemini"

    return "Gemini API service or response error"


def _call_gemini_model(prompt: str, api_key: str) -> tuple[str, str]:
    """Invoke a supported Gemini Flash model using the installed Google GenAI SDK."""
    try:
        from google import genai
        from google.genai import types

        client = genai.Client(api_key=api_key)
        last_error: Exception | None = None
        for model_name in GEMINI_FLASH_MODELS:
            try:
                response = client.models.generate_content(
                    model=model_name,
                    contents=prompt,
                    config=types.GenerateContentConfig(
                        temperature=0.1,
                        response_mime_type="application/json",
                    ),
                )
                if response and getattr(response, "text", None):
                    return response.text, model_name
                raise RuntimeError("Empty response from Gemini API.")
            except Exception as exc:
                last_error = exc
                # Only try the next fallback Flash model when the model itself is 404/unavailable.
                if _classify_gemini_error(exc) == "Selected Gemini model is unavailable":
                    continue
                raise
        if last_error is not None:
            raise last_error
        raise RuntimeError("No Gemini Flash model succeeded.")
    except ImportError:
        import google.generativeai as legacy_genai

        legacy_genai.configure(api_key=api_key)
        model = legacy_genai.GenerativeModel(DEFAULT_GEMINI_MODEL)
        response = model.generate_content(prompt)
        if response and getattr(response, "text", None):
            return response.text, DEFAULT_GEMINI_MODEL
        raise RuntimeError("Empty response from Gemini API.")


def analyze_with_gemini(
    user_text: str,
    api_key: str,
    output_language: str = "English",
) -> ScamAnalysisResult:
    """Analyze suspicious text with Gemini Flash and parse structured fields."""
    prompt = _build_gemini_prompt(user_text, output_language=output_language)
    raw_output, model_used = _call_gemini_model(prompt, api_key)
    parsed = _extract_json_object(raw_output)

    risk_level = _normalize_risk_level(str(parsed.get("risk_level", "")))

    raw_tactics = parsed.get("detected_tactics") or []
    tactics = [str(item).strip() for item in raw_tactics if str(item).strip()]
    if not tactics:
        tactics = ["No obvious scam tactic detected" if risk_level == RISK_SAFE else "Suspicious pressure or request"]

    explanation = str(parsed.get("simple_explanation", "")).strip()
    if not explanation:
        explanation = "Please pause and verify independently before taking any action or sending money."

    raw_actions = parsed.get("recommended_actions") or []
    actions = [str(item).strip() for item in raw_actions if str(item).strip()]
    if not actions:
        actions = [
            "Do not send money, OTPs, or personal documents.",
            "Hang up and call a trusted family member on their normal phone number.",
            "Call 1930 or visit cybercrime.gov.in if you shared money or bank details.",
        ]

    return ScamAnalysisResult(
        risk_level=risk_level,
        detected_tactics=tactics[:6],
        simple_explanation=explanation,
        recommended_actions=actions[:6],
        analysis_source="gemini",
        model_used=model_used,
    )


# Offline rule patterns: (weight, tactic_label, regex_pattern)
_OFFLINE_RULES: list[tuple[int, str, str]] = [
    (
        3,
        "Fake Police / Government Impersonation",
        r"\b(police|cbi|ncb|ed\b|enforcement directorate|crime branch|cyber cell|customs|trai|rbi|income tax|magistrate|court|supreme court|officer|inspector|ips|aadhaar)\b",
    ),
    (
        3,
        "Fake 'Digital Arrest' or Video Call Demand",
        r"\b(digital arrest|house arrest|video call|skype|whatsapp video|stay on camera|keep camera on|do not disconnect|arrest warrant|warrant issued|under arrest|virtual custody)\b",
    ),
    (
        3,
        "Secrecy & Isolation Pressure",
        r"\b(do not tell anyone|don't tell anyone|tell nobody|keep it secret|confidential investigation|national security|do not hang up|don't hang up|cannot leave|stay alone|lock the door)\b",
    ),
    (
        2,
        "Urgent Fear or Immediate Threat",
        r"\b(immediately|right now|within \d+ minutes?|urgent|emergency|arrested today|jail|prison|freeze|frozen|blocked|suspended|disconnected|legal action|fir\b)\b",
    ),
    (
        3,
        "Suspicious Money / UPI / Bank Transfer Demand",
        r"\b(upi|transfer money|send money|pay now|verification amount|security deposit|bail|settlement|fine|rbi account|safe account|escrow|rs\.?|inr|₹|lakh|crore|qr code|scan)\b",
    ),
    (
        2,
        "Fake Parcel / Drugs / Illegal Item Claim",
        r"\b(fedex|dhl|bluedart|courier|parcel|package|drugs|mdma|narcotics|passport|sim card|money laundering)\b",
    ),
    (
        2,
        "Possible AI Voice Clone / Relative-in-Trouble Plea",
        r"\b(hospital|accident|icu|kidnapped|stuck|lost my phone|new number|don't call my old number|voice sounds|mom|dad|beta|son|daughter|grandma|grandpa)\b",
    ),
    (
        3,
        "Remote Access App / OTP / PIN Request",
        r"\b(anydesk|teamviewer|rustdesk|quicksupport|screen share|share screen|otp\b|pin\b|cvv|password|apk\b)\b",
    ),
    (
        2,
        "Fake KYC / Prize / Easy-Money Bait",
        r"\b(kyc|pan card update|lottery|prize|won|jackpot|guaranteed return|part[- ]time job|task scam|telegram task|double your money)\b",
    ),
]


def analyze_offline_rules(
    user_text: str,
    status_note: str = "",
    error_category: str = "",
) -> ScamAnalysisResult:
    """Offline rule-based scam detector used when Gemini API is unavailable."""
    text = user_text.strip()
    lowered = text.lower()

    total_score = 0
    detected_tactics: list[str] = []

    for weight, label, pattern in _OFFLINE_RULES:
        if re.search(pattern, lowered):
            total_score += weight
            if label not in detected_tactics:
                detected_tactics.append(label)

    # Strong combinations that should always trigger HIGH SCAM RISK
    has_authority_or_arrest = any(
        "Police" in t or "Digital Arrest" in t or "Parcel" in t for t in detected_tactics
    )
    has_money_or_secrecy = any(
        "Money" in t or "Secrecy" in t or "Remote Access" in t for t in detected_tactics
    )

    if total_score >= 5 or (has_authority_or_arrest and has_money_or_secrecy):
        risk_level = RISK_HIGH
        explanation = (
            "This message or call shows classic signs of an active cyber scam. "
            "Real police, courts, and government agencies in India NEVER arrest people on video calls, "
            "NEVER demand secrecy from your family, and NEVER ask you to transfer money for 'verification'."
        )
        actions = [
            "HANG UP or stop replying immediately. Do not stay on the video call.",
            "Do NOT transfer any money, share OTPs, or install screen-sharing apps.",
            "Call a trusted family member on their normal phone number right away.",
            "If you already sent money or shared bank details, call 1930 immediately and report at https://cybercrime.gov.in/.",
        ]
    elif total_score >= 2:
        risk_level = RISK_SUSPICIOUS
        explanation = (
            "This message or call has warning signs such as urgency, fear, or a request for money or personal details. "
            "Scammers often rush people so they do not have time to check with family."
        )
        actions = [
            "Pause and do not click any links, scan QR codes, or send money.",
            "Verify independently: hang up and call the official bank, courier, or family member directly.",
            "Ask a family member to check the message with you before taking any action.",
        ]
    else:
        risk_level = RISK_SAFE
        detected_tactics = ["No common scam keywords detected"]
        explanation = (
            "Our offline check did not find common scam patterns in this text. "
            "However, scammers constantly change their words—always trust your instincts and verify before sending money."
        )
        actions = [
            "Still never share OTPs, bank PINs, or screen access with anyone.",
            "If someone asks for money urgently, call them back on a saved number to confirm.",
        ]

    return ScamAnalysisResult(
        risk_level=risk_level,
        detected_tactics=detected_tactics,
        simple_explanation=explanation,
        recommended_actions=actions,
        analysis_source="offline",
        status_note=status_note,
        error_category=error_category,
    )


def analyze_scam_text(
    user_text: str,
    api_key: str | None = None,
    output_language: str = "English",
) -> ScamAnalysisResult:
    """Analyze suspicious text using Gemini Flash, with automatic offline fallback."""
    cleaned = (user_text or "").strip()
    if not cleaned:
        raise ValueError("Please paste the call details or message text before analyzing.")

    resolved_key = api_key if api_key is not None else get_gemini_api_key()
    if not resolved_key:
        return analyze_offline_rules(
            cleaned,
            status_note="Offline Rule-Based Check active (Gemini API key is not configured).",
        )

    try:
        return analyze_with_gemini(cleaned, resolved_key, output_language=output_language)
    except Exception as exc:
        # Never expose raw exception details or API keys to the user.
        category = _classify_gemini_error(exc)
        return analyze_offline_rules(
            cleaned,
            status_note=f"Gemini AI unavailable ({category}). Showing Offline Rule-Based Check instead.",
            error_category=category,
        )


def format_1930_complaint(
    scam_type: str,
    suspect_identifier: str,
    amount_transferred: float | int,
    incident_details: str,
    timestamp_str: str | None = None,
) -> str:
    """Create a clean, copy-ready complaint draft for Helpline 1930 / cybercrime.gov.in."""
    reported_at = timestamp_str or datetime.now().strftime("%d-%m-%Y %I:%M %p")
    suspect_clean = (suspect_identifier or "").strip() or "Not known / Not noted"
    details_clean = (incident_details or "").strip() or "No additional details provided."

    try:
        amount_value = max(0, float(amount_transferred))
        amount_display = f"₹{amount_value:,.0f}" if amount_value.is_integer() else f"₹{amount_value:,.2f}"
    except (TypeError, ValueError):
        amount_display = "₹0"

    return (
        "=== CYBER CRIME HELPLINE 1930 / CYBERCRIME.GOV.IN REPORT DRAFT ===\n"
        f"Date & Time of Draft : {reported_at}\n"
        f"Scam Category        : {scam_type}\n"
        f"Suspect UPI / Phone  : {suspect_clean}\n"
        f"Amount Lost / Sent   : {amount_display}\n"
        "------------------------------------------------------------------\n"
        "Incident Summary:\n"
        f"{details_clean}\n"
        "------------------------------------------------------------------\n"
        "Action Requested:\n"
        "Please register this cyber fraud complaint urgently under the Golden Hour\n"
        "window and alert the concerned banks / payment providers to attempt a hold\n"
        "on the fraudulent transaction(s).\n"
        "=================================================================="
    )


def compute_risk_score(result: ScamAnalysisResult) -> int:
    """Compute a 0-100 risk score from the structured analysis result."""
    tactic_count = len(result.detected_tactics)
    if result.risk_level == RISK_HIGH:
        return min(98, 78 + tactic_count * 4)
    if result.risk_level == RISK_SUSPICIOUS:
        return min(72, 45 + tactic_count * 5)
    return 10


def verify_safe_word(stored_phrase: str, spoken_phrase: str) -> tuple[bool, str]:
    """Compare a locally stored family safe word against a spoken phrase.

    Comparison is case-insensitive and ignores extra leading/trailing/multiple spaces.
    """
    expected = re.sub(r"\s+", " ", (stored_phrase or "").strip()).lower()
    actual = re.sub(r"\s+", " ", (spoken_phrase or "").strip()).lower()

    if not expected:
        return False, "No family safe word is saved yet. Please set one first."
    if not actual:
        return False, "Please type the phrase the caller said to check it."

    if expected == actual:
        return (
            True,
            "SAFE WORD MATCHED: The spoken phrase matches your local family safe word.",
        )
    return (
        False,
        "SAFE WORD DID NOT MATCH: Do NOT send money or trust this call. Hang up and call your family member directly on their saved phone number.",
    )
