"""Run triage against live alerts: follow alerts.json, or serve an HTTP API.

Both paths produce the same output record::

    {"triaged_at": "...", "alert": {<id, rule, agent summary>}, "triage": {<verdict>},
     "incident": {"id": "...", "status": "new-ticket", "alerts": 3, ...}}

``incident`` says which incident the alert was grouped into and what it did to
it (see incidents.py), so a SIEM can raise one loud alert per ticket instead
of one per alert. It is left out when grouping is off.
"""

from __future__ import annotations

import hmac
import json
import logging
import os
import threading
import time
from collections import Counter
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import IO, Any

from alert_triage.classifiers.base import Classifier
from alert_triage.features import alert_time
from alert_triage.incidents import IncidentTracker
from alert_triage.models import Alert, Label

log = logging.getLogger(__name__)

MAX_BODY_BYTES = 1_000_000
MAX_BATCH = 500


class Triage:
    """A classifier plus the bookkeeping a long-running process needs."""

    def __init__(
        self,
        classifier: Classifier,
        include_alert: bool = False,
        incidents: IncidentTracker | None = None,
    ) -> None:
        self.classifier = classifier
        self.include_alert = include_alert
        self.incidents = incidents
        self.counts: Counter[str] = Counter()
        self._lock = threading.Lock()  # classifiers aren't promised to be thread-safe

    def record(self, doc: dict[str, Any]) -> dict[str, Any]:
        alert = Alert.from_wazuh(doc)
        incident: dict[str, Any] | None = None
        with self._lock:
            verdict = self.classifier.classify(alert)
            self.counts[verdict.label.value] += 1
            if self.incidents is not None:
                # Live alerts without a timestamp are grouped by arrival time.
                when = alert_time(alert) or datetime.now(UTC)
                inc, status, _ = self.incidents.add(alert, verdict.label, when)
                incident = {**inc.to_dict(), "status": status.value}
        out: dict[str, Any] = {
            "triaged_at": datetime.now(UTC).isoformat(timespec="seconds"),
            "alert": {
                "id": alert.id,
                "timestamp": doc.get("timestamp"),
                "rule_id": alert.rule_id,
                "level": alert.level,
                "description": alert.description,
                "agent": alert.agent_name,
            },
            "triage": verdict.to_dict(),
        }
        if incident is not None:
            out["incident"] = incident
        if self.include_alert:
            out["alert"]["raw"] = doc
        return out

    def records(self, docs: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [self.record(d) for d in docs]


# --- following alerts.json ------------------------------------------------------


def follow(
    path: Path,
    from_start: bool = False,
    poll: float = 0.5,
    stop: Callable[[], bool] = lambda: False,
) -> Iterator[str]:
    """Yield lines appended to ``path``, like ``tail -F``.

    Survives the file being rotated or truncated (Wazuh rotates alerts.json
    daily) and waits for it to appear if it doesn't exist yet.
    """
    fh: IO[str] | None = None
    inode = None
    buffer = ""
    first_open = True
    while not stop():
        if fh is None:
            try:
                fh = path.open(encoding="utf-8", errors="replace")
            except FileNotFoundError:
                first_open = False  # it didn't exist yet, so read it from the start
                time.sleep(poll)
                continue
            inode = os.fstat(fh.fileno()).st_ino
            if first_open and not from_start:
                fh.seek(0, os.SEEK_END)
            first_open = False

        chunk = fh.readline()
        if chunk:
            buffer += chunk
            if buffer.endswith("\n"):
                yield buffer.rstrip("\n")
                buffer = ""
            continue

        # No new data: check for rotation or truncation before sleeping.
        try:
            st = path.stat()
        except FileNotFoundError:
            st = None
        if st is None or st.st_ino != inode or st.st_size < fh.tell():
            log.info("%s was rotated or truncated; reopening", path)
            fh.close()
            fh = None
            continue
        time.sleep(poll)
    if fh is not None:
        fh.close()


def watch(
    triage: Triage,
    lines: Iterator[str],
    out: IO[str],
    min_level: int = 0,
) -> Counter[str]:
    """Triage every alert line and write one output record per line."""
    stats: Counter[str] = Counter()
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            doc = json.loads(line)
        except json.JSONDecodeError:
            stats["skipped_invalid"] += 1
            log.warning("skipping a line that isn't JSON: %.80s", line)
            continue
        if not isinstance(doc, dict):
            stats["skipped_invalid"] += 1
            continue
        if is_triage_result(doc):
            stats["skipped_own"] += 1  # never triage our own verdicts
            continue
        if int((doc.get("rule") or {}).get("level", 0)) < min_level:
            stats["skipped_level"] += 1
            continue
        out.write(json.dumps(triage.record(doc)) + "\n")
        out.flush()
        stats["triaged"] += 1
    return stats


def is_triage_result(doc: dict[str, Any]) -> bool:
    """True for alerts that Wazuh raised from our own verdicts."""
    data = doc.get("data") or {}
    groups = (doc.get("rule") or {}).get("groups") or []
    return data.get("integration") == "alert-triage" or "alert_triage" in groups


# --- HTTP API ----------------------------------------------------------------------


def make_handler(triage: Triage, token: str | None) -> type[BaseHTTPRequestHandler]:
    started = time.time()

    class Handler(BaseHTTPRequestHandler):
        server_version = "alert-triage"

        def log_message(self, fmt: str, *args: Any) -> None:
            log.info("%s %s", self.address_string(), fmt % args)

        def _send(
            self, status: HTTPStatus, body: Any, content_type: str = "application/json"
        ) -> None:
            payload = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def _authorised(self) -> bool:
            if not token:
                return True
            got = self.headers.get("Authorization", "")
            return hmac.compare_digest(got.encode(), f"Bearer {token}".encode())

        def do_GET(self) -> None:
            if self.path == "/healthz":
                self._send(
                    HTTPStatus.OK,
                    {
                        "status": "ok",
                        "classifier": triage.classifier.name,
                        "uptime_s": int(time.time() - started),
                    },
                )
            elif self.path == "/metrics":
                lines = ["# TYPE alert_triage_verdicts_total counter"]
                for label in Label:
                    n = triage.counts.get(label.value, 0)
                    lines.append(f'alert_triage_verdicts_total{{label="{label.value}"}} {n}')
                if triage.incidents is not None:
                    lines += [
                        "# TYPE alert_triage_tickets_total counter",
                        f"alert_triage_tickets_total {triage.incidents.tickets}",
                    ]
                self._send(HTTPStatus.OK, ("\n".join(lines) + "\n").encode(), "text/plain")
            else:
                self._send(HTTPStatus.NOT_FOUND, {"error": "not found"})

        def do_POST(self) -> None:
            if self.path != "/v1/classify":
                self._send(HTTPStatus.NOT_FOUND, {"error": "not found"})
                return
            if not self._authorised():
                self._send(HTTPStatus.UNAUTHORIZED, {"error": "missing or wrong bearer token"})
                return
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0 or length > MAX_BODY_BYTES:
                self._send(
                    HTTPStatus.REQUEST_ENTITY_TOO_LARGE if length else HTTPStatus.BAD_REQUEST,
                    {"error": f"body must be 1..{MAX_BODY_BYTES} bytes"},
                )
                return
            try:
                body = json.loads(self.rfile.read(length))
            except json.JSONDecodeError:
                self._send(HTTPStatus.BAD_REQUEST, {"error": "body is not JSON"})
                return
            if isinstance(body, dict) and isinstance(body.get("alerts"), list):
                docs = body["alerts"]
                if len(docs) > MAX_BATCH or not all(isinstance(d, dict) for d in docs):
                    self._send(
                        HTTPStatus.BAD_REQUEST,
                        {"error": f"alerts must be up to {MAX_BATCH} objects"},
                    )
                    return
                self._send(HTTPStatus.OK, {"results": triage.records(docs)})
            elif isinstance(body, dict):
                self._send(HTTPStatus.OK, triage.record(body))
            else:
                self._send(
                    HTTPStatus.BAD_REQUEST, {"error": 'send an alert object or {"alerts": [...]}'}
                )

    return Handler


def make_server(
    triage: Triage, host: str, port: int, token: str | None = None
) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), make_handler(triage, token))


# --- live feed of verdicts ---------------------------------------------------------


def local_clock(timestamp: Any) -> str:
    """HH:MM:SS of a Wazuh timestamp in $TRIAGE_TIMEZONE (default UTC)."""
    from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

    ts = str(timestamp or "")
    try:
        when = datetime.strptime(ts[:19] + ts[23:28], "%Y-%m-%dT%H:%M:%S%z")
        zone = ZoneInfo(os.environ.get("TRIAGE_TIMEZONE") or "UTC")
    except (ValueError, ZoneInfoNotFoundError):
        return ts[11:19]
    return when.astimezone(zone).strftime("%H:%M:%S")


COLOURS = {"actionable": "\033[1;31m", "needs-context": "\033[1;33m", "benign": "\033[32m"}
DIM, RESET = "\033[2m", "\033[0m"


def format_verdict(doc: dict[str, Any], colour: bool = False) -> str | None:
    """One human-readable line for a verdict alert raised by the integration."""
    data = doc.get("data") or {}
    verdict = data.get("alert_triage")
    if data.get("integration") != "alert-triage" or not isinstance(verdict, dict):
        return None
    source = verdict.get("source") or {}
    label = str(verdict.get("label", "?"))
    try:
        confidence = f"{float(verdict.get('confidence', 0)):.2f}"
    except (TypeError, ValueError):
        confidence = "?"
    clock = local_clock(doc.get("timestamp"))
    tag = f"{label.upper():<13}"
    if colour:
        tag = f"{COLOURS.get(label, '')}{tag}{RESET}"
    head = (
        f"{clock}  {tag} {confidence}  {source.get('host') or source.get('agent', '?'):<11}"
        f" rule {source.get('rule_id', '?')} (level {source.get('rule_level', '?')})"
        f"  {source.get('description', '')}"
    )
    reason = f"{'':<10}{verdict.get('reason', '')}  [{verdict.get('classifier', '')}]"
    incident = verdict.get("incident")
    if isinstance(incident, dict) and incident.get("status") != "quiet":
        what = {"new-ticket": "NEW TICKET", "raised": "ticket raised"}.get(
            str(incident.get("status")), "ticket"
        )
        reason += f"  {what} {incident.get('id', '?')} ({incident.get('alerts', '?')} alerts)"
    return f"{head}\n{DIM}{reason}{RESET}" if colour else f"{head}\n{reason}"


def format_alert(doc: dict[str, Any], colour: bool = False) -> str:
    rule = doc.get("rule") or {}
    alert = Alert.from_wazuh(doc)
    line = (
        f"{local_clock(doc.get('timestamp'))}  {'alert':<13}      {alert.agent_name:<11}"
        f" rule {alert.rule_id} (level {alert.level})  {rule.get('description', '')}"
    )
    return f"{DIM}{line}{RESET}" if colour else line


def feed(
    lines: Iterator[str], out: IO[str], show_alerts: bool = False, colour: bool = False
) -> None:
    """Print verdicts (and optionally the alerts they are about) as they arrive."""
    for line in lines:
        try:
            doc = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(doc, dict):
            continue
        text = format_verdict(doc, colour)
        if text is None:
            if not show_alerts or "alert_triage" in ((doc.get("rule") or {}).get("groups") or []):
                continue
            text = format_alert(doc, colour)
        out.write(text + "\n")
        out.flush()
