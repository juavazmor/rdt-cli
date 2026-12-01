from __future__ import annotations

import base64
import json
import time
from unittest.mock import patch

import pytest

from rdt_cli import auth
from rdt_cli.auth import Credential, session_expiry
from rdt_cli.commands import _common
from rdt_cli.exceptions import ForbiddenError, SessionExpiredError


def make_jwt(exp: float | None) -> str:
    def enc(obj: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")

    payload = {"iat": 1} if exp is None else {"exp": exp}
    return f"{enc({'alg': 'none'})}.{enc(payload)}.sig"


def cred_with_exp(delta_days: float | None, **kwargs) -> Credential:
    exp = None if delta_days is None else time.time() + delta_days * 86400
    return Credential(cookies={"reddit_session": make_jwt(exp)}, **kwargs)


def test_session_expiry_decodes_exp() -> None:
    assert session_expiry({"reddit_session": make_jwt(1234.0)}) == 1234.0


@pytest.mark.parametrize("cookies", [{}, {"reddit_session": "opaque"}, {"reddit_session": "a.b.c"}])
def test_session_expiry_unknown(cookies: dict) -> None:
    assert session_expiry(cookies) is None
    assert Credential(cookies=cookies).is_expired is False


def test_credential_expiry_properties() -> None:
    assert cred_with_exp(-1).is_expired is True
    assert cred_with_exp(30).is_expired is False
    assert 29 < cred_with_exp(30).days_left < 30
    assert cred_with_exp(None).is_expired is False


def test_load_credential_refreshes_expired_saved_from_browser(tmp_path) -> None:
    saved = tmp_path / "credential.json"
    saved.write_text(json.dumps(cred_with_exp(-1, saved_at=time.time()).to_dict()))
    fresh = cred_with_exp(100, source="browser:test")
    with (
        patch.object(auth, "CREDENTIAL_FILE", saved),
        patch.object(auth, "extract_browser_credential", return_value=fresh),
    ):
        assert auth.load_credential() is fresh


def test_load_credential_keeps_expired_when_browser_also_expired(tmp_path) -> None:
    saved = tmp_path / "credential.json"
    saved.write_text(json.dumps(cred_with_exp(-1, saved_at=time.time()).to_dict()))
    with patch.object(auth, "CREDENTIAL_FILE", saved), patch.object(
        auth, "extract_browser_credential", return_value=cred_with_exp(-2, source="browser:test")
    ):
        cred = auth.load_credential()
    assert cred is not None and cred.is_expired


def test_load_credential_valid_does_not_touch_browser(tmp_path) -> None:
    saved = tmp_path / "credential.json"
    saved.write_text(json.dumps(cred_with_exp(100, saved_at=time.time()).to_dict()))
    with patch.object(auth, "CREDENTIAL_FILE", saved), patch.object(auth, "extract_browser_credential") as extract:
        assert auth.load_credential() is not None
    extract.assert_not_called()


def test_expired_message_is_actionable() -> None:
    msg = auth.expired_message(cred_with_exp(-1, source="browser:chrome"))
    assert "expired on" in msg and "rdt login" in msg and "wait a few seconds" in msg


def test_optional_auth_exits_on_expired() -> None:
    with patch.object(_common, "get_credential", return_value=cred_with_exp(-1)), pytest.raises(SystemExit):
        _common.optional_auth()


def test_require_auth_exits_on_expired() -> None:
    with patch.object(_common, "get_credential", return_value=cred_with_exp(-1)), pytest.raises(SystemExit):
        _common.require_auth()


def test_expiring_session_warns_on_stderr(capsys) -> None:
    with patch.object(_common, "get_credential", return_value=cred_with_exp(5)):
        assert _common.optional_auth() is not None
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "expires in" in captured.err


def test_forbidden_with_expired_credential_becomes_session_expired() -> None:
    def action(_client):
        raise ForbiddenError()

    with pytest.raises(SessionExpiredError, match="rdt login"):
        _common.run_client_action(cred_with_exp(-1), action)
