"""Minimal Gmail OAuth and read-only REST client using the standard library."""

from __future__ import annotations

import base64
import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .config import gmail_client_id, gmail_client_secret

AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URL = "https://oauth2.googleapis.com/token"
USERINFO_URL = "https://openidconnect.googleapis.com/v1/userinfo"
GMAIL_API = "https://gmail.googleapis.com/gmail/v1/users/me"
SCOPES = "openid email profile https://www.googleapis.com/auth/gmail.readonly"


class GmailError(RuntimeError):
    """A Google request failed or Gmail is not configured."""


def _extract_error(raw: str) -> str:
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return raw[:300] or "Unknown error"
    error = parsed.get("error")
    if isinstance(error, dict):
        message = parsed.get("error_description") or error.get("message")
        if message:
            return str(message)[:300]
        if error.get("status"):
            return str(error["status"])[:300]
    if isinstance(error, str):
        description = parsed.get("error_description")
        return f"{error}: {description}"[:300] if description else error[:300]
    return raw[:300] or "Unknown error"


def _request_json(
    url: str,
    *,
    method: str = "GET",
    form: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout: int = 20,
) -> dict[str, Any]:
    data = None
    request_headers = {"Accept": "application/json", "User-Agent": "PhishLens/1.0"}
    if form is not None:
        data = urllib.parse.urlencode(form).encode("utf-8")
        request_headers["Content-Type"] = "application/x-www-form-urlencoded"
    if headers:
        request_headers.update(headers)

    request = urllib.request.Request(url, data=data, headers=request_headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read().decode("utf-8")
    except urllib.error.HTTPError as error:
        raw = error.read().decode("utf-8", "replace")
        raise GmailError(
            f"Google request failed ({error.code}): {_extract_error(raw)}"
        ) from error
    except urllib.error.URLError as error:
        raise GmailError(f"Could not reach Google: {error.reason}") from error

    if not raw:
        return {}
    try:
        return json.loads(raw)
    except json.JSONDecodeError as error:
        raise GmailError("Google returned an unexpected response.") from error


def build_auth_url(redirect_uri: str, state: str) -> str:
    params = {
        "client_id": gmail_client_id(),
        "redirect_uri": redirect_uri,
        "response_type": "code",
        "scope": SCOPES,
        "access_type": "offline",
        "prompt": "consent",
        "include_granted_scopes": "true",
        "state": state,
    }
    return f"{AUTH_URL}?{urllib.parse.urlencode(params)}"


def exchange_code(code: str, redirect_uri: str) -> dict[str, Any]:
    return _request_json(
        TOKEN_URL,
        method="POST",
        form={
            "code": code,
            "client_id": gmail_client_id(),
            "client_secret": gmail_client_secret(),
            "redirect_uri": redirect_uri,
            "grant_type": "authorization_code",
        },
    )


def refresh_access_token(refresh_token: str) -> dict[str, Any]:
    return _request_json(
        TOKEN_URL,
        method="POST",
        form={
            "client_id": gmail_client_id(),
            "client_secret": gmail_client_secret(),
            "refresh_token": refresh_token,
            "grant_type": "refresh_token",
        },
    )


def get_userinfo(access_token: str) -> dict[str, Any]:
    return _request_json(
        USERINFO_URL,
        headers={"Authorization": f"Bearer {access_token}"},
    )


def _gmail_get(access_token: str, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    url = f"{GMAIL_API}/{path}"
    if params:
        url = f"{url}?{urllib.parse.urlencode(params)}"
    return _request_json(url, headers={"Authorization": f"Bearer {access_token}"})


def list_message_ids(access_token: str, *, limit: int = 50) -> list[str]:
    data = _gmail_get(
        access_token,
        "messages",
        {"maxResults": limit, "q": "in:inbox"},
    )
    return [message["id"] for message in data.get("messages", []) if message.get("id")]


def _decode_part(data: str) -> str:
    padded = data + "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8", "replace")


def parse_gmail_message(message: dict[str, Any]) -> dict[str, Any]:
    payload = message.get("payload") or {}
    raw_headers = payload.get("headers") or []
    headers = {
        str(header.get("name", "")).lower(): str(header.get("value", ""))
        for header in raw_headers
        if header.get("name")
    }

    plain_parts: list[str] = []
    html_parts: list[str] = []

    def walk(part: dict[str, Any]) -> None:
        mime_type = str(part.get("mimeType", "")).lower()
        body_data = (part.get("body") or {}).get("data")
        if body_data:
            decoded = _decode_part(str(body_data))
            if mime_type == "text/html":
                html_parts.append(decoded)
            elif mime_type == "text/plain":
                plain_parts.append(decoded)
        for child in part.get("parts") or []:
            if isinstance(child, dict):
                walk(child)

    walk(payload)
    return {
        "id": str(message.get("id", "")),
        "from": headers.get("from", ""),
        "to": headers.get("to", ""),
        "subject": headers.get("subject", ""),
        "date": headers.get("date", ""),
        "internal_date": message.get("internalDate"),
        "snippet": str(message.get("snippet", "")),
        "plain": "\n\n".join(part.strip() for part in plain_parts if part.strip()),
        "html": "\n".join(part for part in html_parts if part),
    }


def get_message(access_token: str, message_id: str) -> dict[str, Any]:
    encoded_id = urllib.parse.quote(message_id, safe="")
    return _gmail_get(access_token, f"messages/{encoded_id}", {"format": "full"})
