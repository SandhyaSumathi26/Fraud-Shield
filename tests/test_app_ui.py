"""End-to-end Streamlit AppTest verification for Fraud Shield."""

from __future__ import annotations

import unittest
from pathlib import Path

from streamlit.testing.v1 import AppTest

APP_PATH = str(Path(__file__).resolve().parent.parent / "app.py")


class FraudShieldAppTests(unittest.TestCase):
    def test_app_renders_top_banners_and_all_tabs(self) -> None:
        at = AppTest.from_file(APP_PATH)
        at.run(timeout=10)
        self.assertFalse(at.exception)

        markdown_blob = "\n".join(m.value for m in at.markdown)
        self.assertIn("1930", markdown_blob)
        self.assertIn("https://cybercrime.gov.in/", markdown_blob)
        self.assertIn("CANNOT be guaranteed", markdown_blob)
        self.assertIn(
            "A video call is NOT a lawful arrest process under Indian law (BNSS). Independently verify any police or government official's identity.",
            " ".join(markdown_blob.split()),
        )
        self.assertIn("NOT verified legal advice", markdown_blob)

    def test_1930_complaint_form_generates_draft(self) -> None:
        at = AppTest.from_file(APP_PATH)
        at.session_state["current_page"] = "Emergency Rescue"
        at.run(timeout=10)

        # Fill out Auto-Draft 1930 Complaint form (Tab 1)
        at.text_input[0].set_value("9876543210@upi")
        at.number_input[0].set_value(15000)
        at.text_area[0].set_value("Fake CBI officer demanded money on video call.")
        at.form_submit_button[0].click()
        at.run(timeout=10)

        self.assertFalse(at.exception)
        code_blocks = [c.value for c in at.code]
        self.assertTrue(any("9876543210@upi" in c and "₹15,000" in c for c in code_blocks))

    def test_ai_scam_analysis_offline_fallback(self) -> None:
        at = AppTest.from_file(APP_PATH)
        at.session_state["current_page"] = "AI Scam Analyzer"
        at.run(timeout=10)

        # Load sample via button in Tab 2 and analyze
        load_btn = next(b for b in at.button if "Fake Police Video Call" in b.label)
        load_btn.click()
        at.run(timeout=10)

        analyze_btn = next(b for b in at.button if "ANALYZE FOR SCAM RISK" in b.label)
        analyze_btn.click()
        at.run(timeout=10)

        self.assertFalse(at.exception)
        markdown_blob = "\n".join(m.value for m in at.markdown)
        self.assertIn("HIGH SCAM RISK", markdown_blob)

    def test_local_family_safe_word_set_and_verify(self) -> None:
        at = AppTest.from_file(APP_PATH)
        at.session_state["current_page"] = "Family Safe Word"
        at.run(timeout=10)

        # Set safe word
        setup_input = next(t for t in at.text_input if t.key == "safe_word_setup_input")
        setup_input.set_value("Mango Tree 77")
        save_btn = next(b for b in at.button if "Save Safe Word Locally" in b.label)
        save_btn.click()
        at.run(timeout=10)

        self.assertEqual(at.session_state["family_safe_word"], "Mango Tree 77")

        # Verify matching phrase
        verify_input = next(t for t in at.text_input if t.key == "safe_word_verify_input")
        verify_input.set_value("mango tree 77")
        check_btn = next(b for b in at.button if "Check Safe Word" in b.label)
        check_btn.click()
        at.run(timeout=10)

        self.assertFalse(at.exception)
        self.assertTrue(any("SAFE WORD MATCHED" in s.value for s in at.success))

    def test_demo_panic_alert_and_copyable_message(self) -> None:
        at = AppTest.from_file(APP_PATH)
        at.session_state["current_page"] = "Demo Panic Alert"
        at.run(timeout=10)

        panic_btn = next(b for b in at.button if b.label == "TRIGGER DEMO PANIC ALERT")
        panic_btn.click()
        at.run(timeout=10)

        self.assertFalse(at.exception)
        self.assertTrue(
            any("No live SMS or network message has actually been sent." in w.value for w in at.warning)
        )
        expected_msg = (
            "EMERGENCY: I am on a suspicious call demanding money/video arrest. "
            "Please call me back on my normal phone number immediately to help me verify!"
        )
        self.assertTrue(any(expected_msg == c.value for c in at.code))


if __name__ == "__main__":
    unittest.main()
