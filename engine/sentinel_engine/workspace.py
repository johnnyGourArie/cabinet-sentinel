"""Where everything lives on disk. One cabinet directory, no database."""
from __future__ import annotations

from pathlib import Path


class Workspace:
    """Resolves every path the engine reads or writes, relative to the cabinet root."""

    def __init__(self, root):
        self.root = Path(root).resolve()
        self.company = self.root / "company"
        self.config = self.root / "config"
        self.sentinel = self.root / "sentinel"
        self.state = self.sentinel / "state"
        self.proposals = self.sentinel / "proposals"
        self.approvals = self.sentinel / "approvals"
        self.audit = self.sentinel / "audit"
        self.reports = self.sentinel / "reports"
        self.analysis = self.sentinel / "analysis"
        self.incidents = self.sentinel / "incidents"

    @property
    def ledger_path(self) -> Path:
        return self.audit / "ledger.jsonl"

    def ensure(self) -> None:
        for folder in (
            self.state, self.proposals, self.approvals, self.audit,
            self.reports, self.analysis, self.incidents,
        ):
            folder.mkdir(parents=True, exist_ok=True)

    def rel(self, path) -> str:
        return Path(path).resolve().relative_to(self.root).as_posix()
