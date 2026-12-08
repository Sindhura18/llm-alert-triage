"""Classifier backed by any OpenAI-compatible chat-completions endpoint.

Works with hosted APIs and with self-hosted servers that expose the same
``POST /chat/completions`` route. Nothing vendor-specific is assumed.

Configuration (environment variables):

``TRIAGE_LLM_BASE_URL``   base URL, e.g. ``http://localhost:8000/v1``
``TRIAGE_LLM_MODEL``      model name the server expects
``TRIAGE_LLM_API_KEY``    bearer token (optional for local servers)
``TRIAGE_LLM_REDACT``     ``1`` (default) to pseudonymise IPs, users and hosts
``TRIAGE_LLM_TIMEOUT``    request timeout in seconds (default 30)
"""

from __future__ import annotations

import json
import logging
import os
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from importlib import resources
from typing import Any

from alert_triage.classifiers.base import Classifier
from alert_triage.config import TriageContext
from alert_triage.models import Alert, Label, Verdict
from alert_triage.redaction import Redactor

log = logging.getLogger(__name__)

JSON_OBJECT = re.compile(r"\{.*\}", re.DOTALL)
RETRYABLE_STATUS = frozenset({408, 429, 500, 502, 503, 504})


class LLMError(RuntimeError):
    pass


@dataclass(frozen=True)
class LLMSettings:
    base_url: str
    model: str
    api_key: str | None = None
    redact: bool = True
    timeout: float = 30.0
    max_retries: int = 3
    temperature: float = 0.0

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> LLMSettings:
        env = dict(os.environ) if env is None else env
        try:
            base_url = env["TRIAGE_LLM_BASE_URL"]
            model = env["TRIAGE_LLM_MODEL"]
        except KeyError as exc:
            raise LLMError(f"{exc.args[0]} is not set; see README 'LLM classifier'") from exc
        return cls(
            base_url=base_url.rstrip("/"),
            model=model,
            api_key=env.get("TRIAGE_LLM_API_KEY") or None,
            redact=env.get("TRIAGE_LLM_REDACT", "1") != "0",
            timeout=float(env.get("TRIAGE_LLM_TIMEOUT", "30")),
        )


def load_prompt() -> str:
    return resources.files("alert_triage.prompts").joinpath("triage.txt").read_text()


class LLMClassifier(Classifier):
    name = "llm"

    def __init__(
        self,
        settings: LLMSettings,
        context: TriageContext | None = None,
        prompt_template: str | None = None,
    ) -> None:
        self.settings = settings
        self.context = context or TriageContext()
        self.prompt_template = prompt_template or load_prompt()

    def build_prompt(self, alert: Alert) -> str:
        ctx = self.context
        doc = alert.raw or {"rule": {"description": alert.description, "level": alert.level}}
        hints = {
            "srcip_trusted": ctx.is_trusted_ip(alert.srcip),
            "srcip_external": ctx.is_external_ip(alert.srcip),
            "user_is_service_account": alert.user in ctx.service_accounts,
            "user_is_admin": alert.user in ctx.admin_accounts,
        }
        if self.settings.redact:
            doc = Redactor().redact(doc)
            withheld = "(withheld; use hints)"
            networks = accounts = admins = withheld
        else:
            networks = ", ".join(str(n) for n in ctx.trusted_networks) or "none"
            accounts = ", ".join(sorted(ctx.service_accounts)) or "none"
            admins = ", ".join(sorted(ctx.admin_accounts)) or "none"
        payload = json.dumps({"alert": doc, "hints": hints}, indent=2, sort_keys=True)
        return self.prompt_template.format(
            trusted_networks=networks,
            service_accounts=accounts,
            admin_accounts=admins,
            alert_json=payload,
        )

    def classify(self, alert: Alert) -> Verdict:
        try:
            content = self._complete(self.build_prompt(alert))
            return parse_verdict(content, classifier=f"{self.name}:{self.settings.model}")
        except LLMError as exc:
            # Never drop an alert because the model failed: hand it to a human.
            log.warning("LLM triage failed for alert %s: %s", alert.id, exc)
            return Verdict(
                Label.NEEDS_CONTEXT, f"LLM unavailable: {exc}", 0.0, f"{self.name}:error"
            )

    def _complete(self, prompt: str) -> str:
        body = json.dumps(
            {
                "model": self.settings.model,
                "temperature": self.settings.temperature,
                "messages": [{"role": "user", "content": prompt}],
            }
        ).encode()
        headers = {"Content-Type": "application/json"}
        if self.settings.api_key:
            headers["Authorization"] = f"Bearer {self.settings.api_key}"
        url = f"{self.settings.base_url}/chat/completions"

        last_error: Exception | None = None
        for attempt in range(self.settings.max_retries):
            req = urllib.request.Request(url, data=body, headers=headers, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=self.settings.timeout) as resp:
                    data: dict[str, Any] = json.load(resp)
                return str(data["choices"][0]["message"]["content"])
            except urllib.error.HTTPError as exc:
                last_error = exc
                if exc.code not in RETRYABLE_STATUS:
                    break
            except (urllib.error.URLError, TimeoutError) as exc:
                last_error = exc
            except (KeyError, IndexError, json.JSONDecodeError) as exc:
                raise LLMError(f"unexpected response shape: {exc}") from exc
            if attempt + 1 < self.settings.max_retries:
                time.sleep(min(2**attempt, 8))
        raise LLMError(str(last_error))


def parse_verdict(content: str, classifier: str = "llm") -> Verdict:
    """Parse the model's reply, tolerating prose or code fences around the JSON."""
    match = JSON_OBJECT.search(content)
    if not match:
        raise LLMError("reply contained no JSON object")
    try:
        obj = json.loads(match.group(0))
        label = Label.parse(str(obj["label"]))
    except (json.JSONDecodeError, KeyError, ValueError) as exc:
        raise LLMError(f"could not parse verdict: {exc}") from exc
    try:
        confidence = min(max(float(obj.get("confidence", 0.5)), 0.0), 1.0)
    except (TypeError, ValueError):
        confidence = 0.5
    reason = str(obj.get("reason", "")).strip() or "no reason given"
    return Verdict(label, reason, confidence, classifier)
