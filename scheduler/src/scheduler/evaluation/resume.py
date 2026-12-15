"""Step 6, the log of every request, and --resume: answers of an earlier evaluation of the run are used again.

Every request and its answer is written to <area>/requests/NNN-<kind>.json (kind: prefilter, decision, report)
as soon as the answer is there, with the digest of the model.

With --resume, one rule decides what is reused: a request that would be exactly the same (endpoint, model with
its digest, prompts, options, schema) is answered from the log instead of Ollama. Everything else is asked. So
- an evaluation that stopped goes on with the first finding without an answer;
- after a change (a prompt, the threat model, [llm.input], a model or its settings), only the requests it
  changes are asked again. Only keep_alive, the time limit and the repetitions of failed requests do not count:
  they change no answer.
Failed requests are asked again. An answer that was not valid is reused, too: the same request with the same seed
would give it again; a higher `retries` asks with further seeds.

The logs of the earlier evaluation stay where they are, new ones are numbered after them. When an area is
finished, the logs this evaluation did not use are removed (finish). An evaluation that stops early removes
nothing, so it can be resumed again.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Mapping
from pathlib import Path

from scheduler.evaluation.config import AREAS
from scheduler.evaluation.ollama import Exchange

REPORT = "report.json"
REQUESTS = "requests"
_LOG_NUMBER = re.compile(r"^(\d+)-")


def of_earlier_version(step_dir: Path) -> bool:
    """An evaluation by an earlier version of the tool: its logs have no digest, so none of its answers would be
    reused, and finish() would remove them."""
    logs = (next(iter(sorted((step_dir / area / REQUESTS).glob("*.json"))), None) for area in AREAS)
    return any(isinstance(logged := _read(path), dict) and "digest" not in logged for path in logs if path)


def prepare_resume(step_dir: Path) -> None:
    """Before a resumed evaluation: remove the results that are written again; the requests stay."""
    for area in AREAS:
        (step_dir / area / REPORT).unlink(missing_ok=True)
    for path in step_dir.glob("internal-error-*.txt") if step_dir.is_dir() else ():
        path.unlink()
    (step_dir / "summary.json").unlink(missing_ok=True)


class RequestLog:
    """The requests of one area: writes them and, with `resume`, finds the answers of an earlier evaluation."""

    def __init__(self, folder: Path, digests: Mapping[str, str], *, resume: bool = False):
        self.folder = folder / REQUESTS
        self.digests = digests  # model name as in the requests -> digest
        self.count = 0  # number of the last log
        self._current: set[Path] = set()  # logs that belong to this evaluation: written or reused
        self._earlier: dict[str, Path] = {}
        if resume:
            self._index()

    @property
    def reusable(self) -> int:
        """How many answers of the earlier evaluation could be used again."""
        return len(self._earlier)

    def find(self, endpoint: str, body: dict) -> Exchange | None:
        """The earlier exchange of exactly this request (OllamaClient.reuse)."""
        path = self._earlier.get(_key(endpoint, self.digests.get(body.get("model", "")), body))
        logged = _read(path) if path else None
        if not isinstance(logged, dict) or not isinstance(logged.get("response"), dict):
            return None
        self._current.add(path)
        return Exchange(endpoint, body, logged["response"], float(logged.get("duration_seconds") or 0.0),
                        attempts=int(logged.get("attempts") or 1), reused=True)

    def writer(self, kind: str) -> Callable[[Exchange], None]:
        def write(exchange: Exchange) -> None:
            if exchange.reused:  # its log is already there
                return
            self.count += 1
            path = self.folder / f"{self.count:03d}-{kind}.json"
            write_json(path, {
                "endpoint": exchange.endpoint, "digest": self.digests.get(exchange.request.get("model", "")),
                "attempts": exchange.attempts, "duration_seconds": exchange.duration_seconds,
                "error": exchange.error, "request": exchange.request, "response": exchange.response})
            self._current.add(path)
        return write

    def finish(self) -> None:
        """Remove the logs of the earlier evaluation this one did not use."""
        for path in self._logs():
            if path not in self._current:
                path.unlink()

    def _index(self) -> None:
        for path in self._logs():
            self.count = max(self.count, int(_LOG_NUMBER.match(path.name).group(1)))
            logged = _read(path)
            # Without a digest: the log of an earlier version of the tool. Its questions were others.
            if isinstance(logged, dict) and logged.get("digest") and isinstance(logged.get("response"), dict) \
                    and isinstance(logged.get("request"), dict):
                self._earlier[_key(str(logged.get("endpoint")), logged["digest"], logged["request"])] = path

    def _logs(self) -> list[Path]:
        return [path for path in sorted(self.folder.glob("*.json")) if _LOG_NUMBER.match(path.name)] \
            if self.folder.is_dir() else []


def _key(endpoint: str, digest: str | None, body: dict) -> str:
    asked = {name: value for name, value in body.items() if name != "keep_alive"}
    text = json.dumps([endpoint, digest, asked], ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(text.encode()).hexdigest()


def _read(path: Path) -> object:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def write_json(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
