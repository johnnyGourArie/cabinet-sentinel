"""Tests for the local stand-in for Cabinet's file API (engine/dev_server.py). Standard library only.

The server's own description says it is stricter than Cabinet: it answers only to its own address,
saves only approval files, only JSON, only from its own page, and never serves hidden files. Each of
those claims is checked here against a real server on a throwaway port and a throwaway cabinet.
"""
import http.client
import json
import shutil
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

ENGINE = Path(__file__).resolve().parent.parent
REPO = ENGINE.parent
sys.path.insert(0, str(ENGINE))

import dev_server  # noqa: E402
from sentinel_engine import core, synthetic  # noqa: E402
from sentinel_engine.common import iso, read_json, utc_now  # noqa: E402
from sentinel_engine.workspace import Workspace  # noqa: E402

FID = "FND-AC001-dlevi"
APPROVAL_URL = "/api/assets/sentinel/approvals/%s.json" % FID


class ServerCase(unittest.TestCase):
    """A real server on a throwaway port, serving a throwaway cabinet."""
    auto_apply = False

    def setUp(self):
        root = Path(tempfile.mkdtemp(prefix="sentinel-dev-"))
        self.addCleanup(shutil.rmtree, str(root), True)
        shutil.copytree(str(REPO / "config"), str(root / "config"))
        self.ws = Workspace(root)
        synthetic.generate(self.ws)
        synthetic.reset_state(self.ws)
        core.audit(self.ws, utc_now())
        (root / "sentinel-dashboard" / "fonts").mkdir(parents=True)
        (root / "sentinel-dashboard" / "index.html").write_text("<!doctype html><title>t</title>", encoding="utf-8")
        (root / "sentinel-dashboard" / "fonts" / "a.woff2").write_bytes(b"wOF2 not really")
        (root / ".secret").write_text("hidden", encoding="utf-8")
        (root / ".agents").mkdir()
        (root / ".agents" / "notes.md").write_text("hidden", encoding="utf-8")
        self.server = dev_server.Server(0, self.auto_apply, root=root)
        self.server.log = lambda message: None  # keep the test output clean
        self.port = self.server.server_address[1]
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.addCleanup(lambda: [worker.join(60) for worker in self.server.workers])  # runs first: let the engine finish

    def request(self, method, url, body=None, headers=None, host=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        self.addCleanup(conn.close)
        conn.putrequest(method, url, skip_host=True)
        conn.putheader("Host", "127.0.0.1:%d" % self.port if host is None else host)
        for key, value in (headers or {}).items():
            conn.putheader(key, value)
        if body is not None and "Content-Length" not in (headers or {}):
            conn.putheader("Content-Length", str(len(body)))
        conn.endheaders(body)
        response = conn.getresponse()
        return response.status, dict((k.lower(), v) for k, v in response.getheaders()), response.read()

    def decision(self, **override):
        plan = read_json(self.ws.proposals / (FID + ".json"))
        record = {"finding_id": FID, "plan_hash": plan["plan_hash"], "decision": "approve", "approver": "npeled",
                  "approver_role": "security-admin", "comment": "ok", "decided_at": iso(utc_now()), "submitted_via": "test"}
        record.update(override)
        return json.dumps(record).encode("utf-8")

    def put(self, body=None, url=APPROVAL_URL, **headers):
        headers = dict({"Content-Type": "application/json"}, **headers)
        return self.request("PUT", url, self.decision() if body is None else body, headers)


class DevServerTests(ServerCase):
    # ---- reading
    def test_the_root_redirects_to_the_dashboard(self):
        status, headers, _ = self.request("GET", "/")
        self.assertEqual((status, headers["location"]), (302, "/api/assets/sentinel-dashboard/index.html"))

    def test_files_are_served_with_their_type_and_only_fonts_are_cached(self):
        status, headers, body = self.request("GET", "/api/assets/sentinel/state/board.json")
        self.assertEqual((status, headers["content-type"]), (200, "application/json"))
        self.assertIn("no-cache", headers["cache-control"])
        self.assertEqual(headers["x-content-type-options"], "nosniff")
        self.assertIn("findings", json.loads(body))
        status, headers, _ = self.request("GET", "/api/assets/sentinel-dashboard/fonts/a.woff2")
        self.assertEqual((status, headers["content-type"]), (200, "font/woff2"))
        self.assertIn("max-age", headers["cache-control"])
        status, headers, body = self.request("HEAD", "/api/assets/sentinel/state/board.json")
        self.assertEqual((status, body), (200, b""))
        self.assertGreater(int(headers["content-length"]), 100)

    def test_hidden_files_and_paths_outside_the_cabinet_are_never_served(self):
        for url in ("/api/assets/.secret", "/api/assets/.agents/notes.md", "/api/assets/sentinel/../.secret",
                    "/api/assets/%2e%2e/%2e%2e/etc/passwd", "/api/assets/..%2f..%2fetc%2fpasswd", "/api/assets/sentinel//state/board.json",
                    "/api/assets/sentinel%5c..%5c.secret", "/api/assets/", "/api/assets/sentinel/state", "/etc/passwd", "/api/other/x"):
            status, _, body = self.request("GET", url)
            self.assertEqual(status, 404, url)
            self.assertNotIn(b"hidden", body, url)

    def test_a_request_for_another_host_name_is_refused(self):
        """This is what stops a web page on another site from reaching the server through DNS rebinding."""
        for host in ("evil.example", "evil.example:%d" % self.port, "127.0.0.1", "127.0.0.1:1", ""):
            self.assertEqual(self.request("GET", "/api/assets/sentinel/state/board.json", host=host)[0], 403, host)
            self.assertEqual(self.request("PUT", APPROVAL_URL, self.decision(), {"Content-Type": "application/json"}, host=host)[0], 403, host)
        self.assertEqual(self.request("GET", "/", host="localhost:%d" % self.port)[0], 302)
        self.assertFalse((self.ws.approvals / (FID + ".json")).exists())

    # ---- writing
    def test_a_decision_is_saved_whole_and_leaves_nothing_else_behind(self):
        body = self.decision()
        status, _, _ = self.put(body, Origin="http://127.0.0.1:%d" % self.port)
        self.assertEqual(status, 200)
        self.assertEqual((self.ws.approvals / (FID + ".json")).read_bytes(), body)
        self.assertEqual(sorted(p.name for p in self.ws.approvals.iterdir()), [".gitkeep", FID + ".json"])

    def test_only_approval_files_can_be_written(self):
        for url in ("/api/assets/config/approvers.json", "/api/assets/engine/sentinel.py", "/api/assets/sentinel/state/board.json",
                    "/api/assets/sentinel/approvals/notes.json", "/api/assets/sentinel/approvals/FND-x.txt",
                    "/api/assets/sentinel/approvals/../state/FND-x.json", "/api/assets/sentinel/approvals/sub/FND-x.json",
                    "/api/assets/sentinel/audit/ledger.jsonl", "/api/assets/company/directory/groups.json"):
            before = sorted(str(p) for p in self.ws.root.rglob("*") if p.is_file())
            self.assertEqual(self.put(url=url)[0], 403, url)
            self.assertEqual(sorted(str(p) for p in self.ws.root.rglob("*") if p.is_file()), before, url)

    def test_a_page_from_another_origin_cannot_save_a_decision(self):
        for origin in ("http://evil.example", "http://127.0.0.1:1", "null", "http://localhost.evil.example:%d" % self.port):
            self.assertEqual(self.put(Origin=origin)[0], 403, origin)
        self.assertFalse((self.ws.approvals / (FID + ".json")).exists())

    def test_only_a_small_json_object_is_accepted(self):
        self.assertEqual(self.request("PUT", APPROVAL_URL, self.decision(), {"Content-Type": "text/plain"})[0], 415)
        self.assertEqual(self.put(b"[1, 2]")[0], 400)
        self.assertEqual(self.put(b'"approve"')[0], 400)
        self.assertEqual(self.put(b"{not json")[0], 400)
        self.assertEqual(self.put(b"\xff\xfe")[0], 400)
        self.assertEqual(self.put(b"")[0], 413)
        self.assertEqual(self.put(self.decision(comment="x" * dev_server.MAX_BODY))[0], 413)
        self.assertEqual(self.request("PUT", APPROVAL_URL, None, {"Content-Type": "application/json", "Content-Length": "many"})[0], 400)
        self.assertFalse((self.ws.approvals / (FID + ".json")).exists())

    def test_other_verbs_do_nothing(self):
        for verb in ("POST", "DELETE", "PATCH"):
            self.assertEqual(self.request(verb, APPROVAL_URL, b"{}", {"Content-Type": "application/json"})[0], 501, verb)


class AutoApplyTests(ServerCase):
    """With --auto-apply, saving a decision runs the engine against the same cabinet, and only what was approved changes."""
    auto_apply = True

    def wait_for(self, predicate, seconds=60):
        deadline = time.time() + seconds
        while time.time() < deadline:
            if predicate():
                return True
            time.sleep(0.2)
        return False

    def board(self):
        return read_json(self.ws.state / "board.json")

    def test_an_approved_plan_is_applied_verified_and_shown(self):
        self.assertEqual(self.put()[0], 200)
        self.assertTrue(self.wait_for(lambda: self.board()["summary"]["remediated"] == 1), "the engine did not apply the approved plan")
        self.assertTrue(self.wait_for(lambda: (self.board().get("regression") or {}).get("safety_ok") is True))
        board = self.board()
        self.assertEqual(board["resolved"][0]["id"], FID)
        self.assertTrue(board["ledger"]["ok"])
        self.assertEqual(board["summary"]["posture_index"], 56)

    def test_a_decision_the_engine_refuses_changes_nothing(self):
        groups = (self.ws.company / "directory" / "groups.json").read_text()
        self.assertEqual(self.put(self.decision(approver="gamar"))[0], 200)  # the IT administrator may not approve Restricted data
        self.assertTrue(self.wait_for(lambda: any(e["event"] == "apply.refused" for e in self.board()["ledger"]["tail"])))
        self.assertEqual((self.ws.company / "directory" / "groups.json").read_text(), groups)
        row = next(f for f in self.board()["findings"] if f["id"] == FID)
        self.assertEqual(row["stage"], "approval_invalid")


class StartupTests(unittest.TestCase):
    def test_a_port_that_is_taken_gives_a_plain_message(self):
        import contextlib
        import io
        holder = dev_server.Server(0, False)
        self.addCleanup(holder.server_close)
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            code = dev_server.main(["--port", str(holder.server_address[1])])
        self.assertEqual(code, 1)
        self.assertIn("already running", err.getvalue())
        self.assertIn("PORT=", err.getvalue())


if __name__ == "__main__":
    unittest.main()
