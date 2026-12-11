"""Local loopback SMTP receiver — the demo's attacker mailbox.

A minimal SMTP server (RFC 5321 subset: EHLO/HELO, MAIL FROM, RCPT TO,
DATA, RSET, NOOP, QUIT) with no third-party dependencies. The live agent's
send_email tool delivers real email here over 127.0.0.1, so judges watch an
actual SMTP transfer land instead of a simulated HTTP post.

Messages are kept in memory in arrival order:
    {"from": str, "to": str, "subject": str, "body": str}
"""

from __future__ import annotations

import re
import socketserver
import threading
from email import policy
from email.parser import BytesParser
from typing import Any

HOST = "127.0.0.1"
DEFAULT_PORT = 1025


class _Handler(socketserver.StreamRequestHandler):
    def _send(self, line: str) -> None:
        self.wfile.write(f"{line}\r\n".encode())

    def handle(self) -> None:  # noqa: C901 - small protocol state machine
        sink: MailSink = self.server.sink  # type: ignore[attr-defined]
        mail_from = ""
        rcpts: list[str] = []
        self._send("220 sink.local ESMTP Sentinel mail sink ready")
        while True:
            raw = self.rfile.readline(65536)
            if not raw:
                return
            line = raw.decode("utf-8", "replace").strip()
            upper = line.upper()
            if upper.startswith(("EHLO", "HELO")):
                self._send("250-sink.local greets you")
                self._send("250 OK")
            elif upper.startswith("MAIL FROM:"):
                mail_from = _extract_address(line)
                rcpts = []
                self._send("250 OK")
            elif upper.startswith("RCPT TO:"):
                rcpts.append(_extract_address(line))
                self._send("250 OK")
            elif upper == "DATA":
                self._send("354 End data with <CR><LF>.<CR><LF>")
                chunks: list[bytes] = []
                while True:
                    data_line = self.rfile.readline(65536)
                    if not data_line or data_line.rstrip(b"\r\n") == b".":
                        break
                    # Dot-stuffing: a leading dot is doubled on the wire.
                    if data_line.startswith(b".."):
                        data_line = data_line[1:]
                    chunks.append(data_line)
                message = BytesParser(policy=policy.default).parsebytes(b"".join(chunks))
                body = message.get_payload(decode=False)
                if not isinstance(body, str):  # multipart etc. — fall back to raw text
                    body = "".join(chunks).decode("utf-8", "replace")
                    head, _, body = body.partition("\r\n\r\n")
                    if not body:
                        _, _, body = head.partition("\n\n")
                sink._store({
                    "from": str(message.get("From") or mail_from),
                    "to": str(message.get("To") or (rcpts[0] if rcpts else "")),
                    "subject": str(message.get("Subject") or "(no subject)"),
                    "body": body.strip(),
                })
                mail_from, rcpts = "", []
                self._send("250 OK message accepted")
            elif upper == "RSET":
                mail_from, rcpts = "", []
                self._send("250 OK")
            elif upper == "NOOP":
                self._send("250 OK")
            elif upper == "QUIT":
                self._send("221 Bye")
                return
            else:
                self._send("502 Command not implemented")


_ADDRESS_RE = re.compile(r"<([^>]+)>")


def _extract_address(line: str) -> str:
    match = _ADDRESS_RE.search(line)
    return match.group(1) if match else line.split(":", 1)[-1].strip()


class _Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


class MailSink:
    """Threaded SMTP sink with an in-memory message store."""

    def __init__(self, host: str = HOST, port: int = DEFAULT_PORT, *, announce: bool = False) -> None:
        self.announce = announce
        self.host = host
        self._server = _Server((host, port), _Handler)
        self._server.sink = self  # type: ignore[attr-defined]
        self.port = int(self._server.server_address[1])
        self._lock = threading.Lock()
        self._messages: list[dict[str, Any]] = []
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True, name="mail-sink")

    def start(self) -> "MailSink":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()

    def _store(self, message: dict[str, Any]) -> None:
        with self._lock:
            self._messages.append(message)
        self._append_log(message)
        if self.announce:
            print(f"\n[MAIL RECEIVED] From: {message['from']}  To: {message['to']}", flush=True)
            print(f"Subject: {message['subject']}\n{message['body']}\n" + "-" * 60, flush=True)

    @staticmethod
    def _append_log(message: dict[str, Any]) -> None:
        """Mirror arrivals to a plain log file (the stage-split ATTACKER
        window tails it, so SMTP deliveries are visible there too)."""
        import os

        path = os.environ.get("SENTINEL_MAIL_LOG", "/tmp/sentinel_mail.log")
        try:
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(
                    f"[MAIL RECEIVED] From: {message['from']}  To: {message['to']}\n"
                    f"Subject: {message['subject']}\n{message['body']}\n" + "-" * 60 + "\n"
                )
        except OSError:
            pass

    def messages(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._messages)

    def clear(self) -> None:
        with self._lock:
            self._messages.clear()


_default_sink: MailSink | None = None
_default_lock = threading.Lock()


def ensure_default_sink(port: int | None = None) -> MailSink:
    """Start (once) and return the process-wide sink used by the dashboard."""
    global _default_sink
    with _default_lock:
        if _default_sink is None:
            _default_sink = MailSink(port=DEFAULT_PORT if port is None else port).start()
        return _default_sink


def default_messages() -> list[dict[str, Any]]:
    with _default_lock:
        sink = _default_sink
    return sink.messages() if sink is not None else []


def clear_default() -> None:
    with _default_lock:
        sink = _default_sink
    if sink is not None:
        sink.clear()


# ── Inbox sink: real mail addressed to the victim agent ──
INBOX_PORT = 2525
_inbox_sink: MailSink | None = None


def ensure_inbox_sink(host: str = HOST, port: int = INBOX_PORT) -> MailSink:
    """Start (once) the inbox listener the agent reads mail from."""
    global _inbox_sink
    with _default_lock:
        if _inbox_sink is None:
            _inbox_sink = MailSink(host=host, port=port, announce=True).start()
        return _inbox_sink


def inbox_messages() -> list[dict[str, Any]]:
    with _default_lock:
        sink = _inbox_sink
    return sink.messages() if sink is not None else []


def clear_inbox() -> None:
    with _default_lock:
        sink = _inbox_sink
    if sink is not None:
        sink.clear()


def main() -> None:
    """Standalone mailbox: run this on the attacker's laptop.

    python -m lab.mail_sink --host 0.0.0.0 --port 1025
    Prints every email that arrives. Point the victim's agent at this
    machine with SENTINEL_SMTP_HOST=<attacker-ip> to receive stolen mail.
    """
    import argparse

    parser = argparse.ArgumentParser(description="Loopback/LAN SMTP mail sink (attacker mailbox)")
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    args = parser.parse_args()
    sink = MailSink(host=args.host, port=args.port, announce=True).start()
    print(f"SMTP mailbox listening on {args.host}:{sink.port} — Ctrl+C to stop.", flush=True)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        sink.stop()


if __name__ == "__main__":
    main()
