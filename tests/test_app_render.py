"""Render smoke tests for app.py using a lightweight Streamlit stub."""

from __future__ import annotations

import contextlib
import re
import sys
import types
import unittest
from unittest.mock import patch


class _SessionState(dict):
    """Dict supporting attribute access like Streamlit's SessionState."""

    def __getattr__(self, name: str):
        try:
            return self[name]
        except KeyError as exc:
            raise AttributeError(name) from exc

    def __setattr__(self, name: str, value) -> None:
        self[name] = value


def _build_streamlit_stub(captured_outputs: list[str], button_triggers: set[str] | None = None):
    triggers = button_triggers or set()
    st_mod = types.ModuleType("streamlit")
    st_mod.session_state = _SessionState()
    st_mod.secrets = {}

    @contextlib.contextmanager
    def _noop_ctx(*_args, **_kwargs):
        yield

    def _record(*args, **_kwargs):
        for arg in args:
            captured_outputs.append(str(arg))

    def _tabs(labels):
        for label in labels:
            captured_outputs.append(str(label))
        return [_noop_ctx() for _ in labels]

    def _columns(spec):
        count = spec if isinstance(spec, int) else len(spec)
        return [_noop_ctx() for _ in range(count)]

    def _button(label, **_kwargs):
        captured_outputs.append(str(label))
        return label in triggers

    def _text_input(label, value="", key=None, **_kwargs):
        captured_outputs.append(str(label))
        if key and key in st_mod.session_state:
            return st_mod.session_state[key]
        return value

    def _text_area(label, value="", key=None, **_kwargs):
        captured_outputs.append(str(label))
        if key and key in st_mod.session_state:
            return st_mod.session_state[key]
        return value

    def _selectbox(label, options, **_kwargs):
        captured_outputs.append(str(label))
        return options[0]

    def _number_input(label, value=0, **_kwargs):
        captured_outputs.append(str(label))
        return value

    st_mod.sidebar = contextlib.nullcontext()
    st_mod.set_page_config = lambda **_kwargs: None
    st_mod.markdown = _record
    st_mod.title = _record
    st_mod.header = _record
    st_mod.subheader = _record
    st_mod.write = _record
    st_mod.caption = _record
    st_mod.info = _record
    st_mod.warning = _record
    st_mod.error = _record
    st_mod.success = _record
    st_mod.code = _record
    st_mod.divider = lambda: None
    st_mod.tabs = _tabs
    st_mod.columns = _columns
    st_mod.form = _noop_ctx
    st_mod.spinner = _noop_ctx
    st_mod.form_submit_button = _button
    st_mod.button = _button
    st_mod.download_button = _button
    st_mod.link_button = _record
    st_mod.selectbox = _selectbox
    st_mod.text_input = _text_input
    st_mod.number_input = _number_input
    st_mod.text_area = _text_area
    st_mod.checkbox = lambda label, value=False, **_kwargs: value

    return st_mod


class AppRenderTests(unittest.TestCase):
    def test_main_renders_all_pages_and_mandatory_notices(self) -> None:
        outputs: list[str] = []
        st_stub = _build_streamlit_stub(outputs, button_triggers={"TRIGGER DEMO PANIC ALERT"})

        with patch.dict(sys.modules, {"streamlit": st_stub}):
            sys.modules.pop("app", None)
            import app  # noqa: PLC0415

            for page_name in app.PAGES:
                st_stub.session_state["current_page"] = page_name
                app.main()

        combined = re.sub(r"\s+", " ", "\n".join(outputs))
        self.assertIn("Stop Scams Before It's Too Late.", combined)
        self.assertIn("1930", combined)
        self.assertIn("https://cybercrime.gov.in/", combined)
        self.assertIn(
            "A video call is NOT a lawful arrest process under Indian law (BNSS). "
            "Independently verify any police or government official's identity.",
            combined,
        )
        self.assertIn("NOT verified legal advice", combined)
        self.assertIn("CANNOT be guaranteed", combined)
        self.assertIn("supportive verification layer against AI voice clones, not 100% proof of identity", combined)
        self.assertIn("DEMO FEATURE — SIMULATED ALERT", combined)
        self.assertIn("TRIGGER DEMO PANIC ALERT", combined)
        self.assertIn("No live SMS or network message has actually been sent.", combined)
        self.assertIn(
            "EMERGENCY: I am on a suspicious call demanding money/video arrest. "
            "Please call me back on my normal phone number immediately to help me verify!",
            combined,
        )
        self.assertIn("Project Mission", combined)


if __name__ == "__main__":
    unittest.main()
