"""Execution trace: one JSON line per event, written the moment the harness reports it.

The file is flushed after every line, so a crash or a power cut keeps the record up to that point.
File name: <case_id>_<investigation_id>.jsonl in the given folder.
"""
import hashlib
import json
from pathlib import Path

from config import ROOT


def file_sha256(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def code_sha256():
    """One hash over the agent's source code and model configuration, to show which version ran."""
    digest = hashlib.sha256()
    for path in sorted([*(ROOT / "src").rglob("*.py"), ROOT / "configs" / "models.json"]):
        digest.update(path.relative_to(ROOT).as_posix().encode() + b"\0" + path.read_bytes())
    return digest.hexdigest()


class TraceRecorder:
    def __init__(self, folder, echo=None):
        self.folder, self.echo = Path(folder), echo
        self.path, self.file = None, None

    def __call__(self, event):
        if self.file is None:  # the investigation ID is known only from the first event
            self.folder.mkdir(parents=True, exist_ok=True)
            self.path = self.folder / f"{event.get('case_id', 'case')}_{event['investigation_id']}.jsonl"
            self.file = open(self.path, "x", encoding="utf-8")
        self.file.write(json.dumps(event, ensure_ascii=False) + "\n")
        self.file.flush()
        if self.echo:
            self.echo(event)

    def close(self):
        if self.file:
            self.file.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def read_trace(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]
