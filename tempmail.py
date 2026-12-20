"""v2.64: disposable mailbox for the owner-driven LOGIN-email change.

Six fixed HTTPS hosts are ever contacted (best-tempmail.com, mail.tm, mail.gw,
Guerrilla Mail, maildrop.cc, emailbin.net); no address, code, subject or message
text is logged or written to disk here. One mailbox is created for one change:
Telegram emails the verification code to it, the code is read once and handed to
the caller, and the mailbox credentials (where a service has any) are sealed by
the caller so the owner can read later login emails from the bot. This module
never talks to Telegram and holds no account data.

v2.65: three more providers (best-tempmail on its own domains, the public
inboxes of maildrop.cc and emailbin.net) and a read-only `probe()` that reports
which providers answer from this host.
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
from email.utils import parsedate_to_datetime

from storage import SafeError

log = logging.getLogger(__name__)

HTTP_TIMEOUT = 20
POLL_SECONDS = 5
WAIT_SECONDS = 150
MAX_BODY = 2_000_000
USER_AGENT = "tg-recovery-helper/2.65 (login-email change)"
BEST = "https://api.best-tempmail.com/v1"
MAILTM = {"mail.tm": "https://api.mail.tm", "mail.gw": "https://api.mail.gw"}
GUERRILLA = "https://api.guerrillamail.com/ajax.php"
MAILDROP = "https://api.maildrop.cc/graphql"
EMAILBIN = "https://emailbin.net"
# Order of attempts: a public inbox whose address stays valid, then best-tempmail (two-hour
# inboxes on domains that are not on the most widely used blocklist), then the other services.
PROVIDERS = ("emailbin", "best-tempmail", "maildrop", "mail.tm", "mail.gw", "guerrilla")
PUBLIC_DOMAINS = {"maildrop": "maildrop.cc", "emailbin": "emailbin.net"}  # any name is a live inbox
_ID = re.compile(r"[A-Za-z0-9_=-]{1,64}\Z")
_LOCAL = re.compile(r"[a-z0-9]{1,64}\Z")
_ANY_ID = re.compile(r"[^\x00-\x1f\x7f]{1,200}\Z")
_ADDRESS = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")


@dataclass(frozen=True)
class TempMailbox:
    provider: str
    address: str
    secret: str  # mail.tm password or Guerrilla session token; empty for a public inbox; never logged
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


def _mime_text(data) -> str:
    """Text of a raw message: headers dropped and quoted-printable soft line
    breaks removed (a break could fall inside a code)."""
    if not isinstance(data, str) or not data:
        return ""
    text = data.replace("\r\n", "\n")
    head, blank, rest = text.partition("\n\n")
    if blank and re.match(r"(?m)^[A-Za-z][A-Za-z0-9-]{1,40}: ", head):
        text = rest
    return re.sub(r"=\n", "", text)


def _when(value) -> int:
    """Unix time of a provider's date field (ISO 8601 or RFC 2822); 0 when unknown."""
    if isinstance(value, (int, float)) and not isinstance(value, bool) and 0 < value < 2**40:
        return int(value)
    if isinstance(value, str) and value:
        try:
            return int(datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp())
        except (ValueError, OverflowError, OSError):
            pass
        try:
            stamp = parsedate_to_datetime(value)
            return int(stamp.timestamp()) if stamp.tzinfo else 0
        except (TypeError, ValueError, OverflowError, OSError):
            return 0
    return 0


def _local() -> str:
    return "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(12))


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
                if name == "best-tempmail":
                    return await self._create_best()
                if name in MAILTM:
                    return await self._create_mailtm(name)
                if name == "guerrilla":
                    return await self._create_guerrilla()
                if name in PUBLIC_DOMAINS:
                    return await self._create_public(name)
                raise SafeError("unknown mailbox provider")
            except asyncio.CancelledError:
                raise
            except Exception as error:  # SafeError from the service, or any transport failure
                refused.append(name + (": " + str(error) if isinstance(error, SafeError) else " unavailable"))
                # The reason is a fixed service sentence (HTTP status or exception class), never a value.
                log.info("Temporary mailbox provider skipped (%s): %s", type(error).__name__,
                         str(error)[:160] if isinstance(error, SafeError) else "unavailable")
        raise SafeError("No temporary mailbox could be created (" + "; ".join(refused)[:300] + "). Nothing was sent to Telegram.")

    async def _create_best(self) -> TempMailbox:
        body = {}
        try:
            listed = await self._call(BEST + "/domains")
            names = listed.get("domains") if isinstance(listed, dict) else None
            names = sorted({str(item).lower() for item in names}) if isinstance(names, list) else []
            names = [name for name in names if _ADDRESS.fullmatch("a@" + name)]
            if names:
                body["domain"] = names[0]  # one fixed domain, so a refusal can be reported by name
        except SafeError:
            pass  # the domain list is a preference only; the service then picks a domain itself
        data = await self._call(BEST + "/inboxes", data=body)
        address = str(data.get("address") or "").lower() if isinstance(data, dict) else ""
        if not _ADDRESS.fullmatch(address):
            raise SafeError("unexpected mailbox answer")
        return TempMailbox("best-tempmail", address, "", int(self.clock()))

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
            address = _local() + "@" + usable[0]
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

    async def _create_public(self, name: str) -> TempMailbox:
        """A public inbox: any unclaimed name is live. It is read once while it
        is empty, so a blocked or unreachable service is skipped before Telegram
        sends a code to it."""
        box = TempMailbox(name, _local() + "@" + PUBLIC_DOMAINS[name], "", int(self.clock()))
        await self.messages(box)
        return box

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

    async def _best_messages(self, box: TempMailbox) -> list:
        base = BEST + "/inboxes/" + urllib.parse.quote(box.address, safe="@")
        listed = await self._call(base + "/messages?limit=20")
        items = listed.get("messages") if isinstance(listed, dict) else None
        if not isinstance(items, list):
            raise SafeError("unexpected message list")
        out = []
        for item in items[:20]:
            if not isinstance(item, dict) or not _ID.fullmatch(str(item.get("id") or "")):
                continue
            detail = await self._call(base + "/messages/" + str(item["id"]))
            message = detail.get("message") if isinstance(detail, dict) and isinstance(detail.get("message"), dict) else {}
            body = message.get("text") if isinstance(message.get("text"), str) else ""
            if not body:
                body = _plain(message.get("html"))
            out.append({"id": str(item["id"]), "sender": str(item.get("from") or message.get("from") or ""),
                        "subject": str(item.get("subject") or message.get("subject") or ""),
                        "text": body, "at": _when(item.get("date") or message.get("date"))})
        return out

    def _public_local(self, box: TempMailbox) -> str:
        """Local part of a public-inbox address, when it really is <local>@<the
        provider's own domain>; anything else is refused before a request."""
        local, _, domain = box.address.partition("@")
        if domain != PUBLIC_DOMAINS.get(box.provider) or not _LOCAL.fullmatch(local):
            raise SafeError("unexpected mailbox address")
        return local

    async def _maildrop_messages(self, box: TempMailbox) -> list:
        local = self._public_local(box)
        data = await self._call(MAILDROP, data={"query": '{ inbox(mailbox: "' + local + '") { id date headerfrom subject data html } }'})
        inner = data.get("data") if isinstance(data, dict) and isinstance(data.get("data"), dict) else {}
        items = inner.get("inbox")
        if not isinstance(items, list):
            raise SafeError("unexpected message list")
        out = []
        for item in items[:20]:
            if not isinstance(item, dict) or not _ANY_ID.fullmatch(str(item.get("id") or "")):
                continue  # the id is only a key here; it never becomes part of a URL
            out.append({"id": str(item["id"]), "sender": str(item.get("headerfrom") or ""),
                        "subject": str(item.get("subject") or ""),
                        "text": (_plain(item.get("html")) + " " + _mime_text(item.get("data"))).strip(),
                        "at": _when(item.get("date"))})
        return out

    async def _emailbin_messages(self, box: TempMailbox) -> list:
        local = self._public_local(box)
        listed = await self._call(EMAILBIN + "/r/" + local)
        if isinstance(listed, dict):
            raise SafeError("the mailbox is blocked")  # {"banned": true} or an error object instead of a list
        if not isinstance(listed, list):
            raise SafeError("unexpected message list")
        out = []
        for item in listed[:20]:
            if not isinstance(item, dict):
                continue
            ident = str(item.get("shortlink") or item.get("id") or "")
            if not _ID.fullmatch(ident):
                continue
            body = item.get("body") if isinstance(item.get("body"), dict) else {}
            text = body.get("text_plain") if isinstance(body.get("text_plain"), str) else ""
            if not text:
                text = _plain(body.get("text_html"))
            if not text:  # a list entry without its body: the single-message route has it
                detail = await self._call(EMAILBIN + "/s/" + ident)
                body = detail.get("body") if isinstance(detail, dict) and isinstance(detail.get("body"), dict) else {}
                text = body.get("text_plain") if isinstance(body.get("text_plain"), str) else _plain(body.get("text_html"))
            out.append({"id": ident, "sender": str(item.get("sender") or ""), "subject": str(item.get("subject") or ""),
                        "text": text, "at": _when(item.get("date"))})
        return out

    async def messages(self, box: TempMailbox) -> list:
        """Every message of the mailbox, oldest first: id, sender, subject, text, at."""
        if box.provider == "best-tempmail":
            out = await self._best_messages(box)
        elif box.provider in MAILTM:
            out = await self._mailtm_messages(box)
        elif box.provider == "guerrilla":
            out = await self._guerrilla_messages(box)
        elif box.provider == "maildrop":
            out = await self._maildrop_messages(box)
        elif box.provider == "emailbin":
            out = await self._emailbin_messages(box)
        else:
            raise SafeError("unknown mailbox provider")
        return sorted(out, key=lambda item: (item["at"], item["id"]))

    async def wait_code(self, box: TempMailbox, *, length: int, timeout: float = WAIT_SECONDS,
                        interval: float = POLL_SECONDS) -> list:
        """Poll until Telegram's email arrives; return its code candidates, best first."""
        deadline = time.monotonic() + max(1.0, float(timeout))
        seen: set = set()
        while True:
            try:
                messages = await self.messages(box)
            except SafeError as error:
                if "HTTP 429" in str(error) and time.monotonic() < deadline:
                    await asyncio.sleep(max(0.5, float(interval)) * 2)  # rate-limited: keep polling until the deadline
                    continue
                raise
            found: list = []
            for message in messages:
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

    # ---- read-only reachability --------------------------------------------

    async def probe(self) -> list:
        """Which providers answer from this host (no Telegram, no account): one
        row per provider with a short fixed detail or the service's reason."""
        rows = []
        for name in self.providers:
            row = {"provider": name, "ok": False, "detail": ""}
            try:
                row["detail"] = await self._probe_one(name)
                row["ok"] = True
            except asyncio.CancelledError:
                raise
            except Exception as error:
                row["detail"] = str(error)[:120] if isinstance(error, SafeError) else type(error).__name__
            rows.append(row)
        return rows

    async def _probe_one(self, name: str) -> str:
        if name == "best-tempmail":
            data = await self._call(BEST + "/domains")
            domains = data.get("domains") if isinstance(data, dict) else None
            if not isinstance(domains, list):
                raise SafeError("unexpected domain list")
            return "domains " + ", ".join(sorted(str(item) for item in domains)[:8])
        if name in MAILTM:
            data = await self._call(MAILTM[name] + "/domains")
            members = data if isinstance(data, list) else (data.get("hydra:member") if isinstance(data, dict) else None)
            if not isinstance(members, list):
                raise SafeError("unexpected domain list")
            return "domains " + ", ".join(sorted(str(item.get("domain")) for item in members if isinstance(item, dict))[:8])
        if name == "guerrilla":
            data = await self._call(GUERRILLA + "?f=get_email_address")
            address = str(data.get("email_addr") or "").lower() if isinstance(data, dict) else ""
            if not _ADDRESS.fullmatch(address):
                raise SafeError("unexpected mailbox answer")
            return "domain " + address.split("@", 1)[1]
        if name == "maildrop":
            data = await self._call(MAILDROP, data={"query": "{ status }"})
            status = data.get("data", {}).get("status") if isinstance(data, dict) and isinstance(data.get("data"), dict) else None
            if not isinstance(status, str):
                raise SafeError("unexpected answer")
            return status[:40]
        if name == "emailbin":
            listed = await self._call(EMAILBIN + "/r/" + _local())
            if not isinstance(listed, list):
                raise SafeError("unexpected message list")
            return "list ok"
        raise SafeError("unknown mailbox provider")
