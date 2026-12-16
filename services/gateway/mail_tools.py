"""MCP tools for Purelymail IMAP (read + save draft; mounted by gateway.py for "builtins": ["mail"]).

Never sends email (no SMTP). Credentials and server settings come only from deploy-time env:

  MAIL_ADDRESS        Purelymail email address (IMAP login + default draft From)
  MAIL_PASSWORD       Purelymail app password (recommended: IMAP-scoped)
  MAIL_IMAP_HOST      IMAP host (default: imap.purelymail.com)
  MAIL_IMAP_PORT      IMAP SSL port (default: 993)
  MAIL_DRAFTS_FOLDER  Folder for saved drafts (default: Drafts)
"""

from __future__ import annotations

import email
import email.policy
import imaplib
import logging
import os
import re
import ssl
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from email.header import decode_header, make_header
from email.message import EmailMessage, Message
from email.utils import formatdate, make_msgid
from functools import partial
from typing import Any

import anyio
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError

log = logging.getLogger("gateway.mail")

DEFAULT_IMAP_HOST = "imap.purelymail.com"
DEFAULT_IMAP_PORT = 993
DEFAULT_DRAFTS_FOLDER = "Drafts"
IMAP_TIMEOUT = 20
MAX_LIST_LIMIT = 50
MAX_BODY_BYTES = 64 * 1024
MAX_DRAFT_BYTES = 256 * 1024
MAX_HEADER_LEN = 998

# Reject CR/LF/NUL in folder names, search terms, and email headers to prevent IMAP/RFC 5322 injection.
_CTL_RE = re.compile(r"[\r\n\x00]")
_LIST_LINE_RE = re.compile(r'^\((?P<flags>[^)]*)\)\s+(?:"(?P<delim>[^"]*)"|NIL)\s+(?P<name>.+)$')
_UID_FETCH_RE = re.compile(rb"UID\s+(\d+)")
_FLAGS_RE = re.compile(rb"FLAGS\s+\(([^)]*)\)")


class MailConfigError(ValueError):
    pass


class MailSettings:
    def __init__(self) -> None:
        raw_address = os.environ.get("MAIL_ADDRESS", "")
        self.address = raw_address.strip()
        if not self.address or "@" not in self.address or _CTL_RE.search(raw_address):
            raise MailConfigError("missing or invalid MAIL_ADDRESS")
        self.password = os.environ.get("MAIL_PASSWORD", "").strip()
        if not self.password:
            raise MailConfigError("missing MAIL_PASSWORD")
        self.imap_host = os.environ.get("MAIL_IMAP_HOST", DEFAULT_IMAP_HOST).strip() or DEFAULT_IMAP_HOST
        port_raw = os.environ.get("MAIL_IMAP_PORT", str(DEFAULT_IMAP_PORT)).strip()
        try:
            self.imap_port = int(port_raw)
        except ValueError as exc:
            raise MailConfigError(f"invalid MAIL_IMAP_PORT {port_raw!r}") from exc
        if not (1 <= self.imap_port <= 65535):
            raise MailConfigError(f"MAIL_IMAP_PORT out of range: {self.imap_port}")
        raw_drafts = os.environ.get("MAIL_DRAFTS_FOLDER", DEFAULT_DRAFTS_FOLDER)
        if _CTL_RE.search(raw_drafts):
            raise MailConfigError("invalid MAIL_DRAFTS_FOLDER")
        self.drafts_folder = raw_drafts.strip() or DEFAULT_DRAFTS_FOLDER


def _clean_single_line(value: str, field: str, *, required: bool = False, max_len: int = MAX_HEADER_LEN) -> str:
    text = value.strip()
    if required and not text:
        raise ToolError(f"{field} is required")
    if _CTL_RE.search(text):
        raise ToolError(f"{field} must not contain control characters or newlines")
    if len(text) > max_len:
        raise ToolError(f"{field} exceeds {max_len} characters")
    return text


def _quote_imap(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _decode_header_value(raw: str | None) -> str:
    if not raw:
        return ""
    try:
        return str(make_header(decode_header(raw))).strip()
    except Exception:
        return raw.strip()


def _truncate_text(text: str, limit: int = MAX_BODY_BYTES) -> tuple[str, bool]:
    data = text.encode("utf-8", errors="replace")
    if len(data) <= limit:
        return text, False
    return data[:limit].decode("utf-8", errors="ignore") + "\n…[truncated]", True


def _extract_body_and_attachments(msg: Message) -> tuple[str, str, list[dict[str, Any]]]:
    plain_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[dict[str, Any]] = []

    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            disp = part.get_content_disposition()
            ctype = part.get_content_type()
            filename = part.get_filename()
            payload = part.get_payload(decode=True) or b""
            if disp == "attachment" or filename:
                attachments.append(
                    {
                        "filename": filename or "(unnamed)",
                        "content_type": ctype,
                        "size_bytes": len(payload),
                    }
                )
                continue
            charset = part.get_content_charset() or "utf-8"
            text = payload.decode(charset, errors="replace")
            if ctype == "text/plain":
                plain_parts.append(text)
            elif ctype == "text/html":
                html_parts.append(text)
    else:
        payload = msg.get_payload(decode=True) or b""
        charset = msg.get_content_charset() or "utf-8"
        text = payload.decode(charset, errors="replace")
        if msg.get_content_type() == "text/html":
            html_parts.append(text)
        else:
            plain_parts.append(text)

    if plain_parts:
        return "\n".join(plain_parts).strip(), "plain", attachments
    if html_parts:
        return "\n".join(html_parts).strip(), "html", attachments
    return "", "plain", attachments


def _parse_list_line(line: bytes) -> dict[str, Any] | None:
    text = line.decode("utf-8", errors="replace").strip()
    m = _LIST_LINE_RE.match(text)
    if not m:
        return None
    name = m.group("name").strip()
    if name.startswith('"') and name.endswith('"') and len(name) >= 2:
        name = name[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    flags = [f for f in m.group("flags").split() if f]
    return {"name": name, "flags": flags}


def _check_imap_ok(status: str, data: Any, action: str) -> None:
    if status != "OK":
        raise ToolError(f"IMAP {action} failed")


class ImapBackend:
    """Synchronous IMAP operations; tools call these in a worker thread."""

    def __init__(self, settings: MailSettings) -> None:
        self.s = settings
        self._ssl_ctx = ssl.create_default_context()

    @contextmanager
    def _connect(self, folder: str | None = None, *, readonly: bool = True) -> Iterator[imaplib.IMAP4_SSL]:
        conn = imaplib.IMAP4_SSL(
            self.s.imap_host,
            self.s.imap_port,
            ssl_context=self._ssl_ctx,
            timeout=IMAP_TIMEOUT,
        )
        try:
            conn.login(self.s.address, self.s.password)
            if folder is not None:
                clean_folder = _clean_single_line(folder, "folder", required=True)
                status, _ = conn.select(_quote_imap(clean_folder), readonly=readonly)
                if status != "OK":
                    raise ToolError(f"folder {clean_folder!r} not found")
            yield conn
        finally:
            try:
                conn.logout()
            except Exception:
                pass

    def _fetch_headers(self, conn: imaplib.IMAP4_SSL, uids: list[bytes]) -> list[dict[str, Any]]:
        if not uids:
            return []
        uid_set = b",".join(uids).decode("ascii")
        status, data = conn.uid(
            "FETCH",
            uid_set,
            "(FLAGS BODY.PEEK[HEADER.FIELDS (SUBJECT FROM TO DATE MESSAGE-ID)])",
        )
        _check_imap_ok(status, data, "fetch headers")

        by_uid: dict[int, dict[str, Any]] = {}
        for item in data or []:
            if not isinstance(item, tuple) or len(item) < 2:
                continue
            meta, raw_hdr = item[0], item[1]
            uid_m = _UID_FETCH_RE.search(meta)
            if not uid_m:
                continue
            uid_int = int(uid_m.group(1))
            flags_m = _FLAGS_RE.search(meta)
            flags = flags_m.group(1).decode("ascii", errors="replace").split() if flags_m else []
            msg = email.message_from_bytes(raw_hdr, policy=email.policy.default)
            by_uid[uid_int] = {
                "uid": uid_int,
                "subject": _decode_header_value(msg.get("Subject")),
                "from": _decode_header_value(msg.get("From")),
                "to": _decode_header_value(msg.get("To")),
                "date": _decode_header_value(msg.get("Date")),
                "message_id": (msg.get("Message-ID") or "").strip(),
                "flags": flags,
                "seen": "\\Seen" in flags,
            }

        # Preserve caller's ordering (newest first).
        return [by_uid[int(u)] for u in uids if int(u) in by_uid]

    def list_folders(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            status, data = conn.list()
            _check_imap_ok(status, data, "list folders")
            out = []
            for raw in data or []:
                if isinstance(raw, bytes):
                    parsed = _parse_list_line(raw)
                    if parsed:
                        out.append(parsed)
            return out

    def list_messages(self, folder: str, limit: int, offset: int) -> dict[str, Any]:
        limit = max(1, min(limit, MAX_LIST_LIMIT))
        offset = max(0, offset)
        with self._connect(folder, readonly=True) as conn:
            status, data = conn.uid("SEARCH", None, "ALL")
            _check_imap_ok(status, data, "search")
            all_uids = (data[0] or b"").split() if data else []
            total = len(all_uids)
            newest_first = list(reversed(all_uids))
            page = newest_first[offset : offset + limit]
            return {
                "folder": folder,
                "total": total,
                "offset": offset,
                "messages": self._fetch_headers(conn, page),
            }

    def search_messages(
        self,
        folder: str,
        text: str,
        from_addr: str,
        subject: str,
        unread_only: bool,
        since_date: str,
        limit: int,
    ) -> dict[str, Any]:
        limit = max(1, min(limit, MAX_LIST_LIMIT))
        criteria: list[str] = []
        if unread_only:
            criteria.append("UNSEEN")
        if since_date.strip():
            try:
                dt = datetime.strptime(since_date.strip(), "%Y-%m-%d")
            except ValueError:
                raise ToolError("since_date must be YYYY-MM-DD") from None
            criteria.extend(["SINCE", dt.strftime("%d-%b-%Y")])
        if from_addr.strip():
            criteria.extend(["FROM", _quote_imap(_clean_single_line(from_addr, "from_addr"))])
        if subject.strip():
            criteria.extend(["SUBJECT", _quote_imap(_clean_single_line(subject, "subject"))])
        if text.strip():
            criteria.extend(["TEXT", _quote_imap(_clean_single_line(text, "text"))])
        if not criteria:
            raise ToolError("provide at least one search criterion")

        with self._connect(folder, readonly=True) as conn:
            status, data = conn.uid("SEARCH", "CHARSET", "UTF-8", *criteria)
            _check_imap_ok(status, data, "search")
            matched = (data[0] or b"").split() if data else []
            newest_first = list(reversed(matched))
            return {
                "folder": folder,
                "total": len(matched),
                "messages": self._fetch_headers(conn, newest_first[:limit]),
            }

    def read_message(self, uid: int, folder: str, mark_seen: bool) -> dict[str, Any]:
        if uid <= 0:
            raise ToolError("uid must be a positive integer")
        fetch_part = "BODY[]" if mark_seen else "BODY.PEEK[]"
        with self._connect(folder, readonly=not mark_seen) as conn:
            status, data = conn.uid("FETCH", str(uid), f"(FLAGS {fetch_part})")
            _check_imap_ok(status, data, "fetch message")
            raw_msg: bytes | None = None
            flags: list[str] = []
            for item in data or []:
                if isinstance(item, tuple) and len(item) >= 2:
                    flags_m = _FLAGS_RE.search(item[0])
                    if flags_m:
                        flags = flags_m.group(1).decode("ascii", errors="replace").split()
                    raw_msg = item[1]
                    break
            if raw_msg is None:
                raise ToolError(f"message uid {uid} not found in {folder!r}")

        msg = email.message_from_bytes(raw_msg, policy=email.policy.default)
        body, body_format, attachments = _extract_body_and_attachments(msg)
        body, truncated = _truncate_text(body)
        return {
            "uid": uid,
            "folder": folder,
            "subject": _decode_header_value(msg.get("Subject")),
            "from": _decode_header_value(msg.get("From")),
            "to": _decode_header_value(msg.get("To")),
            "cc": _decode_header_value(msg.get("Cc")),
            "date": _decode_header_value(msg.get("Date")),
            "message_id": (msg.get("Message-ID") or "").strip(),
            "in_reply_to": (msg.get("In-Reply-To") or "").strip(),
            "references": (msg.get("References") or "").strip(),
            "flags": flags,
            "body_format": body_format,
            "body": body,
            "truncated": truncated,
            "attachments": attachments,
        }

    def save_draft(
        self,
        to: str,
        subject: str,
        body: str,
        cc: str,
        in_reply_to: str,
        references: str,
    ) -> dict[str, Any]:
        clean_to = _clean_single_line(to, "to", required=True)
        clean_subject = _clean_single_line(subject, "subject", required=True)
        clean_cc = _clean_single_line(cc, "cc")
        clean_reply_to = _clean_single_line(in_reply_to, "in_reply_to")
        clean_refs = _clean_single_line(references, "references")

        if len(body.encode("utf-8")) > MAX_DRAFT_BYTES:
            raise ToolError(f"draft body exceeds {MAX_DRAFT_BYTES} bytes")

        msg = EmailMessage()
        msg["From"] = self.s.address
        msg["To"] = clean_to
        if clean_cc:
            msg["Cc"] = clean_cc
        msg["Subject"] = clean_subject
        msg["Date"] = formatdate(localtime=True)
        domain = self.s.address.rsplit("@", 1)[1]
        msg_id = make_msgid(domain=domain)
        msg["Message-ID"] = msg_id
        if clean_reply_to:
            msg["In-Reply-To"] = clean_reply_to
        if clean_refs:
            msg["References"] = clean_refs
        msg.set_content(body)

        with self._connect() as conn:
            status, _ = conn.append(
                _quote_imap(self.s.drafts_folder),
                r"(\Draft \Seen)",
                imaplib.Time2Internaldate(time.time()),
                msg.as_bytes(),
            )
            _check_imap_ok(status, None, f"save draft to {self.s.drafts_folder!r}")

        return {
            "saved": True,
            "folder": self.s.drafts_folder,
            "from": self.s.address,
            "to": clean_to,
            "subject": clean_subject,
            "message_id": msg_id,
        }


def build_mail_server(backend: ImapBackend | None = None) -> FastMCP:
    settings = backend.s if backend else MailSettings()
    impl = backend or ImapBackend(settings)
    mcp = FastMCP("mail")

    async def call(fn_name: str, *args: Any) -> Any:
        try:
            return await anyio.to_thread.run_sync(partial(getattr(impl, fn_name), *args))
        except ToolError:
            raise
        except imaplib.IMAP4.error as exc:
            log.warning("mail %s IMAP error: %s", fn_name, exc)
            raise ToolError(f"mail {fn_name} failed: IMAP error") from None
        except Exception:
            log.exception("mail %s failed", fn_name)
            raise ToolError(f"mail {fn_name} failed; see gateway logs") from None

    @mcp.tool(
        title="List mail folders",
        annotations={"readOnlyHint": True, "idempotentHint": True, "openWorldHint": False},
    )
    async def list_folders() -> list[dict[str, Any]]:
        """List available IMAP folders/mailboxes (e.g. INBOX, Drafts, Sent)."""
        return await call("list_folders")

    @mcp.tool(
        title="List emails",
        annotations={"readOnlyHint": True, "idempotentHint": True, "openWorldHint": False},
    )
    async def list_messages(folder: str = "INBOX", limit: int = 20, offset: int = 0) -> dict[str, Any]:
        """List message headers in a folder, newest first, without marking them read."""
        return await call("list_messages", folder, limit, offset)

    @mcp.tool(
        title="Search emails",
        annotations={"readOnlyHint": True, "idempotentHint": True, "openWorldHint": False},
    )
    async def search_messages(
        folder: str = "INBOX",
        text: str = "",
        from_addr: str = "",
        subject: str = "",
        unread_only: bool = False,
        since_date: str = "",
        limit: int = 20,
    ) -> dict[str, Any]:
        """Search messages in a folder (newest first). Provide at least one criterion; since_date is YYYY-MM-DD."""
        return await call(
            "search_messages",
            folder,
            text,
            from_addr,
            subject,
            unread_only,
            since_date,
            limit,
        )

    @mcp.tool(
        title="Read email",
        annotations={"readOnlyHint": True, "openWorldHint": False},
    )
    async def read_message(uid: int, folder: str = "INBOX", mark_seen: bool = False) -> dict[str, Any]:
        """Read a single email by UID (does not mark it read unless mark_seen=true)."""
        return await call("read_message", uid, folder, mark_seen)

    @mcp.tool(
        title="Save email draft",
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
    )
    async def save_draft(
        to: str,
        subject: str,
        body: str,
        cc: str = "",
        in_reply_to: str = "",
        references: str = "",
    ) -> dict[str, Any]:
        """Save a draft email to the Drafts folder (never sends email; review and send manually)."""
        return await call("save_draft", to, subject, body, cc, in_reply_to, references)

    return mcp
