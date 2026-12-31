"""FastAPI application for the PhishLens email security dashboard."""

from __future__ import annotations

import json
import logging
import secrets
import time
import urllib.parse
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from phish_loop import load_split, run_closed_loop

from . import database, gmail
from .analyzer import build_record, get_model, iso_from_milliseconds
from .config import (
    REPORT_PATH,
    WEB_DIR,
    app_base_url,
    gmail_client_id,
    gmail_client_secret,
    gmail_configured,
    gmail_redirect_uri,
    gmail_sync_limit,
)
from .demo_data import DEMO_EMAILS

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
logger = logging.getLogger("phishlens")

OAUTH_STATE_COOKIE = "phishlens_oauth_state"


def seed_demo_emails() -> None:
    """Rebuild the synthetic demo inbox so its relative times stay fresh."""

    database.delete_emails_by_source("demo")
    now = datetime.now(timezone.utc)
    for item in DEMO_EMAILS:
        received_at = (
            (now - timedelta(minutes=item["minutes_ago"]))
            .isoformat(timespec="seconds")
            .replace("+00:00", "Z")
        )
        sender = f'{item["from_name"]} <{item["from_email"]}>'
        record = build_record(
            email_id=item["id"],
            source="demo",
            sender=sender,
            subject=item["subject"],
            body=item["body"],
            received_at=received_at,
            to_email="you@northstar.studio",
        )
        database.insert_email(record)


@asynccontextmanager
async def lifespan(_: FastAPI):
    database.init_db()
    seed_demo_emails()
    get_model()
    logger.info("PhishLens is ready")
    yield


app = FastAPI(title="PhishLens", version="1.0.0", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")


def _public_account(account: dict[str, Any] | None) -> dict[str, Any] | None:
    if account is None:
        return None
    return {
        "email": account["email"],
        "name": account["name"],
        "picture": account["picture"],
        "connected_at": account["connected_at"],
    }


def _base_url(request: Request) -> str:
    return app_base_url(str(request.base_url))


def _source_and_account() -> tuple[str, dict[str, Any] | None]:
    account = database.get_account()
    return ("gmail" if account else "demo"), account


def _ensure_access_token(account: dict[str, Any]) -> str:
    if float(account.get("token_expiry") or 0) > time.time() + 60:
        return str(account["access_token"])
    if not account.get("refresh_token"):
        raise gmail.GmailError("Gmail session expired. Reconnect your inbox.")

    tokens = gmail.refresh_access_token(str(account["refresh_token"]))
    access_token = str(tokens.get("access_token") or "")
    if not access_token:
        raise gmail.GmailError("Google did not return a new access token.")
    expiry = time.time() + int(tokens.get("expires_in", 3600))
    refresh_token = str(tokens.get("refresh_token") or account["refresh_token"])
    database.update_account_tokens(
        access_token=access_token,
        refresh_token=refresh_token,
        token_expiry=expiry,
    )
    return access_token


def _sync_gmail(account: dict[str, Any]) -> int:
    access_token = _ensure_access_token(account)
    message_ids = gmail.list_message_ids(access_token, limit=gmail_sync_limit())
    added = 0

    for message_id in message_ids:
        if database.email_exists(message_id):
            continue
        raw_message = gmail.get_message(access_token, message_id)
        parsed = gmail.parse_gmail_message(raw_message)
        body = parsed["plain"] or parsed["html"] or parsed["snippet"]
        record = build_record(
            email_id=message_id,
            source="gmail",
            sender=parsed["from"],
            subject=parsed["subject"],
            body=body,
            received_at=iso_from_milliseconds(parsed["internal_date"]),
            to_email=parsed["to"],
            html=parsed["html"],
        )
        database.insert_email(record)
        added += 1

    return added


def _gmail_failure_redirect(reason: str) -> RedirectResponse:
    query = urllib.parse.urlencode({"gmail": "error", "reason": reason})
    response = RedirectResponse(f"/?{query}#/command", status_code=303)
    response.delete_cookie(OAUTH_STATE_COOKIE, path="/")
    return response


@app.get("/", include_in_schema=False)
def index() -> FileResponse:
    return FileResponse(
        WEB_DIR / "index.html",
        headers={"Cache-Control": "no-cache"},
    )


@app.get("/healthz")
def healthz() -> dict[str, Any]:
    return {"ok": True, "service": "phishlens"}


@app.get("/api/status")
def api_status() -> dict[str, Any]:
    mode, account = _source_and_account()
    return {
        "mode": mode,
        "gmail_configured": gmail_configured(),
        "connected": account is not None,
        "account": _public_account(account),
        "email_count": database.count_emails(mode),
        "last_synced_at": database.last_scanned_at(mode),
        "poll_seconds": 25,
    }


@app.get("/api/emails")
def api_emails() -> dict[str, Any]:
    mode, _ = _source_and_account()
    return {"mode": mode, "emails": database.list_emails(mode)}


@app.get("/api/emails/{email_id}")
def api_email_detail(email_id: str) -> dict[str, Any]:
    mode, _ = _source_and_account()
    email = database.get_email_detail(email_id)
    if email is None or email["source"] != mode:
        raise HTTPException(status_code=404, detail="Email not found.")
    return email


@app.post("/api/sync")
def api_sync() -> dict[str, Any]:
    mode, account = _source_and_account()
    if mode == "demo" or account is None:
        return {
            "ok": True,
            "mode": "demo",
            "new_emails": 0,
            "total": database.count_emails("demo"),
            "message": "Demo inbox is already up to date.",
        }
    try:
        added = _sync_gmail(account)
    except gmail.GmailError as error:
        logger.warning("Gmail sync failed: %s", error)
        raise HTTPException(
            status_code=502,
            detail="Could not read Gmail right now. Check the server log or reconnect Gmail.",
        ) from error
    return {
        "ok": True,
        "mode": "gmail",
        "new_emails": added,
        "total": database.count_emails("gmail"),
        "message": "Inbox checked. 1 new email scanned." if added == 1 else f"Inbox checked. {added} new emails scanned.",
    }


@app.post("/api/disconnect")
def api_disconnect() -> dict[str, Any]:
    database.delete_account()
    database.delete_emails_by_source("gmail")
    return {"ok": True, "mode": "demo", "message": "Gmail disconnected. Demo inbox restored."}


@app.get("/api/lab")
def api_lab() -> dict[str, Any]:
    if REPORT_PATH.is_file():
        try:
            return json.loads(REPORT_PATH.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            logger.warning("Could not read cached lab report; running a new drill.")
    return _run_lab()


def _run_lab() -> dict[str, Any]:
    split = load_split(seed=7)
    report = run_closed_loop(
        split,
        rounds=5,
        budget=24,
        restarts=3,
        seed=7,
    ).as_dict()
    try:
        REPORT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    except OSError:
        logger.warning("Could not save the lab report to %s", REPORT_PATH)
    return report


@app.post("/api/lab/run")
def api_lab_run() -> dict[str, Any]:
    return _run_lab()


@app.get("/auth/google")
def google_login(request: Request) -> RedirectResponse:
    if not gmail_configured():
        return RedirectResponse("/?gmail=not_configured#/command", status_code=303)
    if not gmail_client_id() or not gmail_client_secret():
        return RedirectResponse("/?gmail=not_configured#/command", status_code=303)

    state = secrets.token_urlsafe(32)
    base_url = _base_url(request)
    auth_url = gmail.build_auth_url(gmail_redirect_uri(base_url), state)
    response = RedirectResponse(auth_url, status_code=302)
    response.set_cookie(
        OAUTH_STATE_COOKIE,
        state,
        max_age=600,
        httponly=True,
        samesite="lax",
        secure=base_url.startswith("https://"),
        path="/",
    )
    return response


@app.get("/auth/google/callback")
def google_callback(
    request: Request,
    code: str | None = None,
    state: str | None = None,
    error: str | None = None,
) -> RedirectResponse:
    if error:
        return _gmail_failure_redirect(error)
    cookie_state = request.cookies.get(OAUTH_STATE_COOKIE)
    if (
        not gmail_configured()
        or not code
        or not state
        or not cookie_state
        or not secrets.compare_digest(state, cookie_state)
    ):
        return _gmail_failure_redirect("invalid_state")

    base_url = _base_url(request)
    try:
        tokens = gmail.exchange_code(code, gmail_redirect_uri(base_url))
        access_token = str(tokens.get("access_token") or "")
        if not access_token:
            raise gmail.GmailError("Google did not return an access token.")
        refresh_token = str(tokens.get("refresh_token") or "")
        expiry = time.time() + int(tokens.get("expires_in", 3600))
        user = gmail.get_userinfo(access_token)
        database.save_account(
            email=str(user.get("email") or "Gmail account"),
            name=str(user.get("name") or ""),
            picture=str(user.get("picture") or ""),
            access_token=access_token,
            refresh_token=refresh_token,
            token_expiry=expiry,
        )
        account = database.get_account()
        if account is not None:
            _sync_gmail(account)
    except gmail.GmailError as failure:
        logger.warning("Gmail OAuth callback failed: %s", failure)
        return _gmail_failure_redirect("google")

    response = RedirectResponse("/?gmail=connected#/command", status_code=303)
    response.delete_cookie(OAUTH_STATE_COOKIE, path="/")
    return response


@app.exception_handler(500)
async def internal_error(_: Request, error: Exception) -> JSONResponse:
    logger.exception("Unhandled server error: %s", error)
    return JSONResponse(status_code=500, content={"detail": "Something went wrong on the server."})
