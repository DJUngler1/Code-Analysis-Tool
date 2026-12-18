"""A fake Ollama for the taint specification of step 3b."""

from __future__ import annotations

import json
import re
from pathlib import Path

from scheduler.evaluation.config import load_config
from scheduler.evaluation.ollama import OllamaClient, OllamaError

# The reasoning model of the repository's code-analysis.toml (the taint specification uses it).
MODEL = load_config(Path(__file__).resolve().parents[2] / "code-analysis.toml").reasoning_for("taint").model
# id,owner,method,arguments,called in
ROW = re.compile(r"^(\d+),(.*),([^,]+),(\d+),([^,]*)$")


class FakeTaintOllama:
    """Answers /api/chat like the reasoning model: the APIs of `labels` that are in the request's list.

    `labels`: "owner.method" -> (label, sink_args) for every CWE, or (label, sink_args, CWE ids) for some."""

    def __init__(self, labels: dict[str, tuple[str, list]] | None = None, installed: tuple[str, ...] = (MODEL,)):
        self.labels = labels or {}
        self.installed = list(installed)
        self.loaded: list[str] = []
        self.requests: list[dict] = []
        self.invalid_above = 0  # requests with more APIs than this get an answer that is no JSON
        self.fail = False  # HTTP 500 for every chat request
        self.unloaded: list[str] = []

    def post(self, endpoint: str, body: dict, timeout: float) -> dict:
        if endpoint == "/api/generate" and body.get("keep_alive") == 0:
            self.unloaded.append(body["model"])
            if body["model"] in self.loaded:
                self.loaded.remove(body["model"])
            return {"done": True}
        if endpoint != "/api/chat":
            raise OllamaError(f"{endpoint}: HTTP 404", 404)
        if self.fail:
            raise OllamaError("/api/chat: HTTP 500: llama runner process has terminated", 500)
        self.requests.append(body)
        if body["model"] not in self.loaded:
            self.loaded.append(body["model"])
        rows = [ROW.match(line) for line in body["messages"][1]["content"].splitlines()]
        rows = [row for row in rows if row]
        cwe = re.search(r"\((CWE-\d+)\)", body["messages"][1]["content"])
        if self.invalid_above and len(rows) > self.invalid_above:
            content = '{"relevant": [{"id": 1, "label": "sink"'  # cut off
        else:
            relevant = []
            for row in rows:
                key = f"{row.group(2)}.{row.group(3)}"
                if key in self.labels and (len(self.labels[key]) < 3 or cwe and cwe.group(1) in self.labels[key][2]):
                    label, sink_args = self.labels[key][:2]
                    relevant.append({"id": int(row.group(1)), "label": label, "sink_args": sink_args,
                                     "reason": f"{key} is a {label}."})
            content = json.dumps({"relevant": relevant})
        return {"message": {"role": "assistant", "content": content}, "done_reason": "stop",
                "prompt_eval_count": 100, "eval_count": 10}


class FakeTaintClient(OllamaClient):
    def __init__(self, fake: FakeTaintOllama, *, reachable: bool = True):
        super().__init__("http://ollama.invalid", post=fake.post, pause=0.0, retries=1, max_failures=3)
        self.fake = fake
        self.reachable = reachable

    def _get(self, path: str) -> dict:
        if not self.reachable:
            raise OllamaError(f"Ollama is not reachable at {self.base_url}: Connection refused")
        if path == "/api/tags":
            return {"models": [{"name": name, "digest": "sha256:0"} for name in self.fake.installed]}
        if path == "/api/ps":
            return {"models": [{"name": name} for name in self.fake.loaded]}
        raise OllamaError(path)
