"""Unit tests for Fraud Shield scam analysis, 1930 formatting, and safe-word logic."""

from __future__ import annotations

import os
import unittest
from unittest.mock import patch

from scam_analyzer import (
    RISK_HIGH,
    RISK_SAFE,
    RISK_SUSPICIOUS,
    analyze_offline_rules,
    analyze_scam_text,
    format_1930_complaint,
    get_gemini_api_key,
    verify_safe_word,
)


class ScamAnalyzerTests(unittest.TestCase):
    def test_digital_arrest_offline_high_risk(self) -> None:
        text = (
            "Inspector from Mumbai Crime Branch CBI says you are under Digital Arrest. "
            "Stay on WhatsApp video call, do not tell anyone, and transfer ₹50,000 via UPI."
        )
        result = analyze_offline_rules(text)
        self.assertEqual(result.risk_level, RISK_HIGH)
        self.assertEqual(result.analysis_source, "offline")
        self.assertTrue(len(result.detected_tactics) >= 2)
        self.assertTrue(len(result.recommended_actions) >= 2)

    def test_voice_clone_and_upi_high_risk(self) -> None:
        text = (
            "Mom I had an accident and am in the hospital! Do not call my old number. "
            "Send ₹20,000 on this UPI ID immediately!"
        )
        result = analyze_offline_rules(text)
        self.assertEqual(result.risk_level, RISK_HIGH)

    def test_suspicious_kyc_message(self) -> None:
        text = "Urgent! Update your bank KYC immediately or your account will be blocked."
        result = analyze_offline_rules(text)
        self.assertIn(result.risk_level, {RISK_SUSPICIOUS, RISK_HIGH})

    def test_safe_normal_message(self) -> None:
        text = "Hi, I reached home safely. Let us have dinner at 8 PM tonight."
        result = analyze_offline_rules(text)
        self.assertEqual(result.risk_level, RISK_SAFE)

    def test_empty_input_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            analyze_scam_text("   ", api_key="")

    def test_analyze_scam_text_uses_offline_fallback_without_key(self) -> None:
        result = analyze_scam_text(
            "Stay on video call for digital arrest and pay fine now.",
            api_key="",
        )
        self.assertEqual(result.risk_level, RISK_HIGH)
        self.assertEqual(result.analysis_source, "offline")
        self.assertIn("Offline Rule-Based Check", result.status_note)

    def test_gemini_failure_falls_back_cleanly_without_leaking_key(self) -> None:
        fake_secret = "AIzaFAKE_SECRET_SHOULD_NEVER_APPEAR"
        with patch("scam_analyzer.analyze_with_gemini", side_effect=RuntimeError(fake_secret)):
            result = analyze_scam_text(
                "CBI officer video call arrest warrant send money",
                api_key=fake_secret,
            )
        self.assertEqual(result.analysis_source, "offline")
        self.assertEqual(result.risk_level, RISK_HIGH)
        self.assertEqual(result.error_category, "Gemini API service or response error")
        self.assertNotIn(fake_secret, result.status_note)
        self.assertNotIn(fake_secret, result.simple_explanation)

    def test_gemini_rate_limit_and_invalid_key_categories(self) -> None:
        class FakeRateLimitError(Exception):
            code = 429
            status = "RESOURCE_EXHAUSTED"

        class FakeAuthError(Exception):
            code = 403
            status = "PERMISSION_DENIED"

        with patch("scam_analyzer.analyze_with_gemini", side_effect=FakeRateLimitError("quota exceeded")):
            rate_res = analyze_scam_text("CBI video call digital arrest", api_key="dummy")
        self.assertEqual(rate_res.analysis_source, "offline")
        self.assertEqual(rate_res.error_category, "Gemini API rate limit or quota exceeded")

        with patch("scam_analyzer.analyze_with_gemini", side_effect=FakeAuthError("API_KEY_INVALID")):
            auth_res = analyze_scam_text("CBI video call digital arrest", api_key="dummy")
        self.assertEqual(auth_res.analysis_source, "offline")
        self.assertEqual(auth_res.error_category, "Invalid or unauthorized Gemini API key")

    def test_get_gemini_api_key_reads_env(self) -> None:
        with patch.dict(os.environ, {"GEMINI_API_KEY": "test-key-123"}, clear=False):
            self.assertEqual(get_gemini_api_key(), "test-key-123")

    def test_format_1930_complaint(self) -> None:
        draft = format_1930_complaint(
            scam_type='Fake Police / "Digital Arrest" Video Call',
            suspect_identifier="scammer@upi",
            amount_transferred=25000,
            incident_details="Caller demanded money on video call.",
            timestamp_str="05-12-2026 11:25 AM",
        )
        self.assertIn("1930", draft)
        self.assertIn("scammer@upi", draft)
        self.assertIn("₹25,000", draft)
        self.assertIn("Caller demanded money on video call.", draft)

    def test_verify_safe_word_case_and_space_insensitive(self) -> None:
        matched, msg = verify_safe_word("Blue Mango 42", "  blue   mango 42 ")
        self.assertTrue(matched)
        self.assertIn("MATCHED", msg)

    def test_verify_safe_word_mismatch(self) -> None:
        matched, msg = verify_safe_word("Blue Mango 42", "Red Apple 99")
        self.assertFalse(matched)
        self.assertIn("DID NOT MATCH", msg)


if __name__ == "__main__":
    unittest.main()
