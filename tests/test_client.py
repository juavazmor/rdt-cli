from __future__ import annotations

from unittest.mock import patch

import pytest

from rdt_cli.auth import Credential
from rdt_cli.client import RedditClient, _api_fallback_url
from rdt_cli.exceptions import ForbiddenError, RedditApiError


def test_validate_session_success_updates_username_and_capabilities() -> None:
    cred = Credential(cookies={"reddit_session": "abc"})
    with RedditClient(cred) as client:
        with patch.object(client, "_get", return_value={"name": "spez", "modhash": "mh"}):
            result = client.validate_session()

    assert result["authenticated"] is True
    assert result["username"] == "spez"
    assert "write" in result["capabilities"]


def test_validate_session_failure_preserves_read_capability() -> None:
    cred = Credential(cookies={"reddit_session": "abc"})
    with RedditClient(cred) as client:
        with patch.object(client, "_get", side_effect=RedditApiError("boom")):
            result = client.validate_session()

    assert result["authenticated"] is False
    assert result["capabilities"] == ["read"]
    assert result["error"] == "boom"


def test_get_user_saved_uses_saved_endpoint() -> None:
    cred = Credential(cookies={"reddit_session": "abc"})
    with RedditClient(cred) as client:
        with patch.object(client, "_get", return_value={"ok": True}) as mock_get:
            data = client.get_user_saved("spez", limit=5, after="t3_next")

    assert data == {"ok": True}
    mock_get.assert_called_once_with("/user/spez/saved.json", params={"limit": 5, "raw_json": 1, "after": "t3_next"})


def test_get_user_upvoted_uses_upvoted_endpoint() -> None:
    cred = Credential(cookies={"reddit_session": "abc"})
    with RedditClient(cred) as client:
        with patch.object(client, "_get", return_value={"ok": True}) as mock_get:
            data = client.get_user_upvoted("spez", limit=7)

    assert data == {"ok": True}
    mock_get.assert_called_once_with("/user/spez/upvoted.json", params={"limit": 7, "raw_json": 1})


def test_get_more_comments_uses_api_morechildren() -> None:
    cred = Credential(cookies={"reddit_session": "abc"})
    with RedditClient(cred) as client:
        with patch.object(client, "_get", return_value={"json": {"data": {"things": []}}}) as mock_get:
            data = client.get_more_comments("abc123", ["c3", "c4"], sort="top")

    assert data["json"]["data"]["things"] == []
    mock_get.assert_called_once_with(
        "/api/morechildren.json",
        params={
            "api_type": "json",
            "link_id": "t3_abc123",
            "children": "c3,c4",
            "sort": "top",
            "limit_children": False,
            "raw_json": 1,
        },
    )


def test_search_uses_api_host_for_global_and_subreddit_queries() -> None:
    cred = Credential(cookies={"reddit_session": "abc"})
    with RedditClient(cred) as client:
        with patch.object(client, "_get", return_value={"data": {"children": []}}) as mock_get:
            client.search("homebrew", limit=5)
            client.search("asyncio", subreddit="python", sort="top", time_filter="year", limit=3)

    assert mock_get.call_args_list[0].args == ("https://api.reddit.com/search",)
    assert mock_get.call_args_list[1].args == ("https://api.reddit.com/r/python/search",)


def test_subreddit_and_all_use_api_host() -> None:
    cred = Credential(cookies={"reddit_session": "abc"})
    with RedditClient(cred) as client:
        with patch.object(client, "_get", return_value={"data": {"children": []}}) as mock_get:
            client.get_subreddit("python", sort="hot", limit=5)
            client.get_subreddit("python", sort="new", limit=5)
            client.get_all(limit=5)

    assert mock_get.call_args_list[0].args == ("https://api.reddit.com/r/python",)
    assert mock_get.call_args_list[1].args == ("https://api.reddit.com/r/python/new",)
    assert mock_get.call_args_list[2].args == ("https://api.reddit.com/r/all.json",)


def test_get_falls_back_to_api_host_on_forbidden() -> None:
    cred = Credential(cookies={"reddit_session": "abc"})
    with RedditClient(cred) as client:
        with patch.object(
            client,
            "_request",
            side_effect=[ForbiddenError(), {"data": {"children": []}}],
        ) as mock_req:
            result = client._get("/r/popular.json", params={"limit": 2, "raw_json": 1})

    assert result == {"data": {"children": []}}
    assert mock_req.call_count == 2
    assert mock_req.call_args_list[0].args == ("GET", "/r/popular.json")
    assert mock_req.call_args_list[1].args == ("GET", "https://api.reddit.com/r/popular")


def test_get_does_not_fallback_on_non_forbidden_or_morechildren() -> None:
    cred = Credential(cookies={"reddit_session": "abc"})
    with RedditClient(cred) as client:
        with patch.object(client, "_request", side_effect=RedditApiError("boom")) as mock_req:
            with pytest.raises(RedditApiError, match="boom"):
                client._get("/r/popular.json")
            assert mock_req.call_count == 1

        with patch.object(client, "_request", side_effect=ForbiddenError()) as mock_req:
            with pytest.raises(ForbiddenError):
                client._get("/api/morechildren.json")
            assert mock_req.call_count == 1


def test_api_fallback_url_mappings() -> None:
    assert _api_fallback_url("/r/popular.json") == "https://api.reddit.com/r/popular"
    assert _api_fallback_url("/comments/abc123.json") == "https://api.reddit.com/comments/abc123"
    assert _api_fallback_url("/r/all.json") == "https://api.reddit.com/r/all.json"
    assert _api_fallback_url("/api/me.json") == "https://api.reddit.com/api/me.json"
    assert _api_fallback_url("/.json") == "https://api.reddit.com/"
    assert _api_fallback_url("/api/morechildren.json") is None
    assert _api_fallback_url("https://api.reddit.com/search") is None


def test_transport_host_allowlist_and_cookie_domain() -> None:
    cred = Credential(cookies={"reddit_session": "abc"})
    with RedditClient(cred) as client:
        transport = client._read_transport
        assert transport is not None
        transport._validate_request_target("/api/me.json")
        transport._validate_request_target("https://api.reddit.com/search")
        with pytest.raises(RedditApiError, match="Refusing request"):
            transport._validate_request_target("https://example.invalid/steal")
        with pytest.raises(RedditApiError, match="Refusing request"):
            transport._validate_request_target("http://api.reddit.com/search")
        domains = [c.domain for c in transport.client.cookies.jar if c.name == "reddit_session"]
        assert ".reddit.com" in domains
