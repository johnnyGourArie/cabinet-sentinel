"""Directory snapshot: users, groups, AI agents, resources, documents, events.

The one non-trivial piece here is effective access. Active Directory
permissions are layered (AGDLP): accounts sit in global groups, global groups
sit in domain-local groups, and domain-local groups sit on resource ACLs.
`grants()` walks that graph and, for every resource a principal can reach,
records the exact path and which *direct* memberships it depends on. That
last part is what lets remediation remove the smallest set of memberships.
"""
from __future__ import annotations

from collections import deque

from .common import PERM_RANK, parse_date, require_json, write_json

DIRECT_ACL = "<direct-acl>"


class Snapshot:
    def __init__(self, ws):
        self.ws = ws
        company = ws.company
        self.meta = require_json(company / "meta.json")
        self.date = parse_date(self.meta["snapshot_date"])
        self.users = {u["id"]: u for u in require_json(company / "directory" / "users.json")}
        self.groups = {g["name"]: g for g in require_json(company / "directory" / "groups.json")}
        self.agents = {a["id"]: a for a in require_json(company / "directory" / "agents.json")}
        self.exceptions = require_json(company / "directory" / "exceptions.json")
        self.resources = {r["id"]: r for r in require_json(company / "resources" / "resources.json")}
        self.documents = {d["id"]: d for d in require_json(company / "resources" / "documents.json")}
        self.events = require_json(company / "logs" / "access-events.json")
        policies = require_json(company / "policies" / "policies.json")["policies"]
        self.policies = {p["id"]: p for p in policies}
        self._build_indexes()

    # ------------------------------------------------------------------ index
    def _build_indexes(self) -> None:
        self._parents = {}
        for name, group in self.groups.items():
            for member in group["members"]:
                self._parents.setdefault(member, []).append(name)
        self._reach_cache = {}
        self._grant_cache = {}

    def invalidate(self) -> None:
        self._build_indexes()

    # --------------------------------------------------------------- identity
    def kind(self, pid):
        if pid in self.users:
            return "user"
        if pid in self.agents:
            return "agent"
        if pid in self.groups:
            return "group"
        return None

    def name(self, pid) -> str:
        if pid in self.users:
            return self.users[pid]["name"]
        if pid in self.agents:
            return self.agents[pid]["name"]
        return pid

    def is_active(self, pid) -> bool:
        if pid in self.users:
            return self.users[pid]["status"] == "active"
        if pid in self.agents:
            return self.agents[pid]["status"] == "active"
        return False

    def direct_groups(self, principal):
        return sorted(self._parents.get(principal, []))

    # ----------------------------------------------------------- group graph
    def _reach(self, principal):
        """For every group reachable upward from `principal`:
        the set of direct memberships it depends on, and one example path."""
        if principal in self._reach_cache:
            return self._reach_cache[principal]
        first_hops = {}
        paths = {}
        frontier = deque()
        for group in sorted(self._parents.get(principal, [])):
            first_hops[group] = {group}
            paths[group] = [principal, group]
            frontier.append(group)
        while frontier:
            node = frontier.popleft()
            for parent in sorted(self._parents.get(node, [])):
                before = set(first_hops.get(parent, set()))
                first_hops.setdefault(parent, set()).update(first_hops[node])
                if parent not in paths:
                    paths[parent] = paths[node] + [parent]
                if first_hops[parent] != before:
                    frontier.append(parent)  # only re-queue when new info arrived: cycle safe
        self._reach_cache[principal] = (first_hops, paths)
        return self._reach_cache[principal]

    def grants(self, principal):
        """Effective access: {resource_id: grant}. See module docstring."""
        if principal in self._grant_cache:
            return self._grant_cache[principal]
        first_hops, paths = self._reach(principal)
        out = {}
        for rid in sorted(self.resources):
            for entry in self.resources[rid]["acl"]:
                acl_principal = entry["principal"]
                if acl_principal == principal:
                    hops, path = {DIRECT_ACL}, [principal]
                elif acl_principal in first_hops:
                    hops, path = first_hops[acl_principal], paths[acl_principal]
                else:
                    continue
                grant = out.setdefault(rid, {"resource": rid, "permission": entry["permission"], "entries": []})
                if PERM_RANK[entry["permission"]] > PERM_RANK[grant["permission"]]:
                    grant["permission"] = entry["permission"]
                grant["entries"].append({
                    "acl_principal": acl_principal,
                    "permission": entry["permission"],
                    "path": list(path),
                    "first_hops": sorted(hops),
                })
        for grant in out.values():
            hops = set()
            for entry in grant["entries"]:
                hops.update(entry["first_hops"])
            grant["first_hops"] = sorted(hops)
        self._grant_cache[principal] = out
        return out

    def principals_with_access(self, resource_id):
        """Active users and agents that can reach a resource: {id: permission}."""
        found = {}
        for pid in list(self.users) + list(self.agents):
            if not self.is_active(pid):
                continue
            grant = self.grants(pid).get(resource_id)
            if grant:
                found[pid] = grant["permission"]
        return found

    # ------------------------------------------------------------- exceptions
    def find_exception(self, principal, policy, resource=None, groups=()):
        """Return (exception, 'active'|'expired') or None. Active wins over expired."""
        best = None
        for exc in self.exceptions:
            if exc["principal"] != principal or policy not in exc["policies"]:
                continue
            scope = exc.get("scope", {})
            matches = (scope.get("resource") == resource and resource is not None) or (
                scope.get("group") is not None and scope.get("group") in set(groups)
            )
            if not matches:
                continue
            state = "active" if parse_date(exc["expires"]) >= self.date else "expired"
            if state == "active":
                return exc, state
            best = (exc, state)
        return best

    # ----------------------------------------------------------------- events
    def usage(self, principal, resource_ids=None, document_id=None, after=None):
        """Access events by `principal`, optionally limited by resource or document,
        strictly after the date `after`."""
        resource_ids = set(resource_ids) if resource_ids is not None else None
        out = []
        for event in self.events:
            if event["principal"] != principal:
                continue
            if resource_ids is not None and event["resource"] not in resource_ids:
                continue
            if document_id is not None and event.get("document") != document_id:
                continue
            if after is not None and parse_date(event["ts"]) <= after:
                continue
            out.append(event)
        return out

    # ------------------------------------------------------------------- save
    def save(self) -> None:
        company = self.ws.company
        write_json(company / "directory" / "groups.json", list(self.groups.values()))
        write_json(company / "directory" / "agents.json", list(self.agents.values()))
        write_json(company / "resources" / "documents.json", list(self.documents.values()))
