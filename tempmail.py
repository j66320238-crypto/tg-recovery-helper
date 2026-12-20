"""v2.64: disposable mailbox for the owner-driven LOGIN-email change.

Only three fixed HTTPS hosts are ever contacted (mail.tm, mail.gw and Guerrilla
Mail); no address, code, subject or message text is logged or written to disk
here. One mailbox is created for one change: Telegram emails the verification
code to it, the code is read once and handed to the caller, and the mailbox
credentials are sealed by the caller so the owner can read later login emails
from the bot. This module never talks to Telegram and holds no account data.
"""
from __future__ import annotations

import asyncio
import html
import json
import logging
import re
import secrets
import ssl
import string
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime

from storage import SafeError

log = logging.getLogger(__name__)

HTTP_TIMEOUT = 20
POLL_SECONDS = 5
WAIT_SECONDS = 150
MAX_BODY = 2_000_000
USER_AGENT = "tg-recovery-helper/2.64 (login-email change)"
MAILTM = {"mail.tm": "https://api.mail.tm", "mail.gw": "https://api.mail.gw"}
GUERRILLA = "https://api.guerrillamail.com/ajax.php"
PROVIDERS = ("mail.tm", "mail.gw", "guerrilla")
_ID = re.compile(r"[A-Za-z0-9_=-]{1,64}\Z")
_ADDRESS = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")


@dataclass(frozen=True)
class TempMailbox:
    provider: str
    address: str
    secret: str  # mail.tm password or Guerrilla session token; never logged
    created_at: int


def extract_code(subject: str, body: str, length: int = 0) -> str:
    """First code-like token: exact length when Telegram reported one (digits
    before letters), otherwise any run of 4-8 digits. Empty when there is none."""
    if isinstance(length, int) and 3 <= length <= 16:
        found = _candidates(subject, body, length)
        return found[0] if found else ""
    for text in (subject, body):
        if isinstance(text, str):
            found = re.search(r"(?<![0-9A-Za-z])[0-9]{4,8}(?![0-9A-Za-z])", text)
            if found:
                return found.group(0)
    return ""


def _candidates(subject: str, body: str, length: int) -> list:
    """Every exact-length token of one message: digits first (subject before
    body), then mixed letter+digit codes; plain words are never candidates."""
    if not isinstance(length, int) or not 3 <= length <= 16:
        return []
    texts = [text for text in (subject, body) if isinstance(text, str)]
    found: list = []
    for pattern in (rf"(?<![0-9A-Za-z])[0-9]{{{length}}}(?![0-9A-Za-z])",
                    rf"(?<![0-9A-Za-z])[A-Za-z0-9]{{{length}}}(?![0-9A-Za-z])"):
        for text in texts:
            for token in re.findall(pattern, text):
                if token not in found and (token.isdigit() or (any(c.isdigit() for c in token) and any(c.isalpha() for c in token))):
                    found.append(token)
    return found


def _plain(text) -> str:
    """HTML body -> plain text (tags removed, entities decoded)."""
    if not isinstance(text, str):
        return ""
    text = re.sub(r"(?is)<(style|script)\b.*?</\1>", " ", text)
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"(?s)<[^>]+>", " ", text))).strip()


def _when(value) -> int:
    if isinstance(value, (int, float)) and not isinstance(value, bool) and 0 < value < 2**40:
        return int(value)
    if isinstance(value, str) and value:
        try:
            return int(datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp())
        except (ValueError, OverflowError, OSError):
            return 0
    return 0


def _request(url: str, *, data=None, token: str = "", form: bool = False):
    """One bounded HTTPS request to one of the fixed hosts above; JSON in, JSON out."""
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    body = None
    if data is not None:
        if form:
            body = urllib.parse.urlencode(data).encode("ascii")
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        else:
            body = json.dumps(data).encode("utf-8")
            headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = "Bearer " + token
    request = urllib.request.Request(url, data=body, headers=headers, method="POST" if data is not None else "GET")
    try:
        with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT, context=ssl.create_default_context()) as response:
            raw = response.read(MAX_BODY).decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        raise SafeError(f"the mailbox service answered HTTP {int(error.code)}") from None
    except (urllib.error.URLError, TimeoutError, ssl.SSLError, OSError, ValueError) as error:
        raise SafeError("the mailbox service could not be reached (" + type(error).__name__ + ")") from None
    try:
        return json.loads(raw) if raw.strip() else None
    except ValueError:
        raise SafeError("the mailbox service answered something that is not JSON") from None


class TempMail:
    """Client for the disposable-mailbox services. `request` is replaceable in tests."""

    def __init__(self, *, clock=time.time, providers=PROVIDERS, request=_request):
        self.clock, self.providers, self._request = clock, tuple(providers), request
        self._tokens: dict = {}

    async def _call(self, url: str, **kwargs):
        return await asyncio.to_thread(self._request, url, **kwargs)

    # ---- mailbox creation -------------------------------------------------

    async def create(self, provider: str | None = None) -> TempMailbox:
        """A fresh mailbox from the named provider, or from the next one that answers."""
        refused = []
        for name in ((provider,) if provider else self.providers):
            try:
                if name in MAILTM:
                    return await self._create_mailtm(name)
                if name == "guerrilla":
                    return await self._create_guerrilla()
                raise SafeError("unknown mailbox provider")
            except asyncio.CancelledError:
                raise
            except Exception as error:  # SafeError from the service, or any transport failure
                refused.append(name + (": " + str(error) if isinstance(error, SafeError) else " unavailable"))
                # The reason is a fixed service sentence (HTTP status or exception class), never a value.
                log.info("Temporary mailbox provider skipped (%s): %s", type(error).__name__,
                         str(error)[:160] if isinstance(error, SafeError) else "unavailable")
        raise SafeError("No temporary mailbox could be created (" + "; ".join(refused)[:300] + "). Nothing was sent to Telegram.")

    async def _create_mailtm(self, name: str) -> TempMailbox:
        base = MAILTM[name]
        domains = await self._call(base + "/domains")
        members = domains if isinstance(domains, list) else (domains.get("hydra:member") if isinstance(domains, dict) else None)
        if not isinstance(members, list):
            raise SafeError("unexpected domain list")
        usable = sorted({str(item.get("domain") or "").lower() for item in members
                         if isinstance(item, dict) and item.get("isActive") and not item.get("isPrivate")})
        usable = [domain for domain in usable if _ADDRESS.fullmatch("a@" + domain)]
        if not usable:
            raise SafeError("no active domain")
        for _ in range(3):
            local = "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(12))
            address = local + "@" + usable[0]
            password = secrets.token_urlsafe(18)
            try:
                await self._call(base + "/accounts", data={"address": address, "password": password})
            except SafeError as error:
                if "HTTP 409" in str(error) or "HTTP 422" in str(error):
                    continue  # the random name is taken; another one is tried
                raise
            return TempMailbox(name, address, password, int(self.clock()))
        raise SafeError("no free address")

    async def _create_guerrilla(self) -> TempMailbox:
        data = await self._call(GUERRILLA + "?f=get_email_address")
        address = str(data.get("email_addr") or "").lower() if isinstance(data, dict) else ""
        secret = str(data.get("sid_token") or "") if isinstance(data, dict) else ""
        if not _ADDRESS.fullmatch(address) or not _ID.fullmatch(secret):
            raise SafeError("unexpected mailbox answer")
        return TempMailbox("guerrilla", address, secret, int(self.clock()))

    # ---- reading ----------------------------------------------------------

    async def _mailtm_token(self, box: TempMailbox) -> str:
        key = (box.provider, box.address)
        token = self._tokens.get(key)
        if not token:
            data = await self._call(MAILTM[box.provider] + "/token", data={"address": box.address, "password": box.secret})
            token = str(data.get("token") or "") if isinstance(data, dict) else ""
            if not token or len(token) > 4000:
                raise SafeError("mailbox login refused")
            self._tokens[key] = token
        return token

    async def _mailtm_messages(self, box: TempMailbox) -> list:
        base = MAILTM[box.provider]
        token = await self._mailtm_token(box)
        try:
            listed = await self._call(base + "/messages", token=token)
        except SafeError as error:
            if "HTTP 401" in str(error):
                self._tokens.pop((box.provider, box.address), None)  # expired token: sign in again next time
            raise
        items = listed if isinstance(listed, list) else (listed.get("hydra:member") if isinstance(listed, dict) else None)
        if not isinstance(items, list):
            raise SafeError("unexpected message list")
        out = []
        for item in items[:20]:
            if not isinstance(item, dict) or not _ID.fullmatch(str(item.get("id") or "")):
                continue
            sender = item.get("from") if isinstance(item.get("from"), dict) else {}
            detail = await self._call(base + "/messages/" + str(item["id"]), token=token)
            detail = detail if isinstance(detail, dict) else {}
            body = detail.get("text") if isinstance(detail.get("text"), str) else ""
            if not body:
                parts = detail.get("html")
                body = _plain(" ".join(parts)) if isinstance(parts, list) else _plain(detail.get("html"))
            out.append({"id": str(item["id"]), "sender": str(sender.get("address") or sender.get("name") or ""),
                        "subject": str(item.get("subject") or detail.get("subject") or ""),
                        "text": body or str(item.get("intro") or ""),
                        "at": _when(item.get("createdAt") or detail.get("createdAt"))})
        return out

    async def _guerrilla_messages(self, box: TempMailbox) -> list:
        listed = await self._call(GUERRILLA, data={"f": "check_email", "seq": 0, "sid_token": box.secret}, form=True)
        items = listed.get("list") if isinstance(listed, dict) else None
        out = []
        for item in (items if isinstance(items, list) else [])[:20]:
            if not isinstance(item, dict) or not _ID.fullmatch(str(item.get("mail_id") or "")):
                continue
            detail = await self._call(GUERRILLA, data={"f": "fetch_email", "email_id": str(item["mail_id"]),
                                                       "sid_token": box.secret}, form=True)
            detail = detail if isinstance(detail, dict) else {}
            out.append({"id": str(item["mail_id"]), "sender": str(item.get("mail_from") or ""),
                        "subject": str(item.get("mail_subject") or detail.get("mail_subject") or ""),
                        "text": _plain(detail.get("mail_body")) or str(item.get("mail_excerpt") or ""),
                        "at": _when(item.get("mail_timestamp"))})
        return out

    async def messages(self, box: TempMailbox) -> list:
        """Every message of the mailbox, oldest first: id, sender, subject, text, at."""
        if box.provider in MAILTM:
            out = await self._mailtm_messages(box)
        elif box.provider == "guerrilla":
            out = await self._guerrilla_messages(box)
        else:
            raise SafeError("unknown mailbox provider")
        return sorted(out, key=lambda item: (item["at"], item["id"]))

    async def wait_code(self, box: TempMailbox, *, length: int, timeout: float = WAIT_SECONDS,
                        interval: float = POLL_SECONDS) -> list:
        """Poll until Telegram's email arrives; return its code candidates, best first."""
        deadline = time.monotonic() + max(1.0, float(timeout))
        seen: set = set()
        while True:
            found: list = []
            for message in await self.messages(box):
                if message["id"] in seen:
                    continue
                seen.add(message["id"])
                if "telegram" not in (message["sender"] + " " + message["subject"]).lower():
                    continue
                found += [code for code in _candidates(message["subject"], message["text"], length) if code not in found]
            if found:
                return found
            if time.monotonic() >= deadline:
                raise SafeError("Telegram's verification email did not arrive in the temporary mailbox in time.")
            await asyncio.sleep(max(0.5, float(interval)))

    async def latest(self, box: TempMailbox, limit: int = 5) -> list:
        """The newest messages for the owner: sender, subject, time and any code."""
        out = []
        for message in (await self.messages(box))[-max(1, int(limit)):]:
            out.append({"sender": message["sender"][:120], "subject": message["subject"][:160], "at": message["at"],
                        "code": extract_code(message["subject"], message["text"], 0)})
        return list(reversed(out))
