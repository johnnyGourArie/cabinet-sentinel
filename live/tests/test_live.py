"""Offline tests for the live agent run. No network, no API key, no model.

A scripted stand-in plays the model: the lead lists findings and dispatches, the analyst reads
the engine output, makes one mistake, then submits a report built from the evidence it was shown.
Everything else is real: the engine, the citation check, the files and the dashboard data.

    python3 -m unittest discover -s live/tests

The last test also drives the real Anthropic SDK against a local stand-in server, and is skipped
when the SDK is not installed.
"""
from __future__ import annotations

import io
import json
import re
import shutil
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

LIVE = Path(__file__).resolve().parent.parent
REPO = LIVE.parent
sys.path.insert(0, str(LIVE))

import engine_tools  # noqa: E402
import sentinel_live  # noqa: E402
from engine_tools import EngineTools, ToolError, parse_frontmatter  # noqa: E402

GOOD = "FND-AC001-dlevi"
MISROUTED = "FND-AC002-ybar"


# ---- the scripted stand-in model, on plain JSON requests and responses -------------------------
def _tool_results(messages):
    out = []
    for m in messages:
        if m["role"] == "user" and isinstance(m["content"], list):
            out += [b for b in m["content"] if b.get("type") == "tool_result"]
    return out


def _call(name, **inp):
    _call.n += 1
    return {"type": "tool_use", "id": "toolu_%04d" % _call.n, "name": name, "input": inp}


_call.n = 0


def brain(request):
    """Decide the next response from the request alone, like a model would."""
    system, messages = request["system"], request["messages"]
    turn = sum(1 for m in messages if m["role"] == "assistant")
    if "# Sentinel Lead" in system:
        script = [
            [_call("list_findings")],
            [_call("dispatch_analyst", agent="identity-analyst", item_id=GOOD, note="Focus on the payroll group."),
             _call("dispatch_analyst", agent="data-protection-analyst", item_id=MISROUTED, note="Wrong on purpose.")],
            [_call("check_all_reports")],
        ]
        if turn < len(script):
            return _response(script[turn], "tool_use")
        return _response([{"type": "text", "text": "Lead summary: %s has a passing report." % GOOD}], "end_turn")
    fid = re.search(r"(FND-[A-Z]{2}\d{3}-[a-z0-9-]+)", messages[0]["content"]).group(1)
    if turn == 0:
        return _response([{"type": "text", "text": "Reading the finding."}, _call("show_finding", finding_id=fid)], "tool_use")
    if turn == 1:
        return _response([_call("timeline", finding_id=fid)], "tool_use")
    seen = " ".join(r["content"] for r in _tool_results(messages) if isinstance(r["content"], str))
    ids = sorted(set(re.findall(r"EV-[0-9a-f]{6,}", seen)))[:3]
    if turn == 2:  # first try claims to be a hand-written sample; the tool must refuse it
        return _response([_call("submit_report", markdown=_report(fid, ids, "reference-example"))], "tool_use")
    if turn == 3:
        return _response([_call("submit_report", markdown=_report(fid, ids, "identity-analyst"))], "tool_use")
    return _response([{"type": "text", "text": "Report submitted for %s." % fid}], "end_turn")


def _report(fid, ids, author):
    cites = " ".join("[%s]" % i for i in ids)
    return ("---\ntype: analysis\nfinding: %s\ngenerated_by: %s\ndate: 2026-11-06\n---\n\n# Stale access\n\n"
            "## What happened\nStill in the old group. %s\n" % (fid, author, cites))


def _response(content, stop_reason):
    return {"id": "msg_test", "type": "message", "role": "assistant", "model": "claude-opus-5-5",
            "content": content, "stop_reason": stop_reason, "stop_sequence": None,
            "usage": {"input_tokens": 100, "output_tokens": 20, "cache_read_input_tokens": 0,
                      "cache_creation_input_tokens": 0}}


# ---- a stand-in client with the same shape as the SDK's ----------------------------------------
def _obj(d):
    if isinstance(d, dict):
        ns = SimpleNamespace(**{k: (v if k == "input" else _obj(v)) for k, v in d.items()})
        ns.model_dump = lambda mode=None, exclude_none=None, _d=d: _d
        return ns
    if isinstance(d, list):
        return [_obj(x) for x in d]
    return d


class FakeClient:
    def __init__(self):
        self.requests = []
        self.lock = threading.Lock()
        self.messages = SimpleNamespace(create=self.create)

    def create(self, **kw):
        plain = json.loads(json.dumps(sentinel_live._plain(kw)))
        with self.lock:
            self.requests.append(plain)
        return _obj(brain(plain))


def fresh_cabinet():
    tmp = Path(tempfile.mkdtemp(prefix="sentinel-live-test-"))
    shutil.copytree(str(REPO / "config"), str(tmp / "config"))
    tools = EngineTools(tmp)
    tools.engine("init-demo", check=True)
    tools.engine("audit", check=True)
    return tmp, tools


class LiveRunTest(unittest.TestCase):
    def setUp(self):
        self.tmp, self.tools = fresh_cabinet()
        self.client = FakeClient()
        self.out = io.StringIO()
        self.run_ = sentinel_live.LiveRun(self.client, self.tools, transcripts=self.tmp / "transcripts",
                                          console=sentinel_live.Console(self.out))

    def tearDown(self):
        shutil.rmtree(str(self.tmp), ignore_errors=True)

    def test_lead_dispatches_and_analyst_report_passes_the_engine_check(self):
        summary = self.run_.run_lead()
        self.assertIn("passing report", summary)
        path = self.tmp / "sentinel" / "analysis" / (GOOD + ".md")
        self.assertTrue(path.exists())
        self.assertEqual(parse_frontmatter(path.read_text())["generated_by"], "identity-analyst")
        self.assertTrue(self.tools.report_passes(GOOD))
        # The misrouted dispatch was refused, and nothing was written for it.
        self.assertFalse((self.tmp / "sentinel" / "analysis" / (MISROUTED + ".md")).exists())
        results = [r for req in self.client.requests for r in _tool_results(req["messages"])]
        self.assertTrue(any(r.get("is_error") and "goes to identity-analyst" in r["content"] for r in results))
        # The analyst's first try, posing as a hand-written sample, was refused.
        self.assertTrue(any(r.get("is_error") and "generated_by: identity-analyst" in r["content"] for r in results))
        # The dashboard shows it as AI-written once the board is rebuilt.
        self.tools.engine("board", check=True)
        board = json.loads((self.tmp / "sentinel" / "state" / "board.json").read_text())
        row = next(f for f in board["findings"] if f["id"] == GOOD)
        self.assertTrue(row["analysis_check"]["ok"])
        self.assertEqual(row["analysis_check"]["generated_by"], "identity-analyst")
        self.assertTrue((self.tmp / "transcripts" / "sentinel-lead.json").exists())

    def test_requests_follow_the_api_rules(self):
        self.run_.run_analyst("identity-analyst", GOOD, "")
        req = self.client.requests[0]
        self.assertEqual(req["model"], "claude-opus-5-5")
        self.assertEqual(req["output_config"], {"effort": "medium"})
        self.assertNotIn("tool_choice", req)  # forcing a tool is a 400 on this model
        self.assertNotIn("thinking", req)     # always on; disabling it is a 400
        for tool in req["tools"]:
            self.assertTrue(tool["strict"])
            self.assertFalse(tool["input_schema"]["additionalProperties"])
        self.assertEqual([t["name"] for t in req["tools"]], list(engine_tools.ANALYST_TOOLS))
        self.assertIn("This is a live run", req["system"])
        self.assertIn("# Identity Analyst", req["system"])

    def test_no_tool_can_change_access(self):
        names = set(engine_tools.TOOL_DEFS)
        for forbidden in ("apply", "approve", "audit", "regression", "board", "init_demo", "write_file", "bash"):
            self.assertNotIn(forbidden, names)

    def test_submit_report_only_writes_the_assignment(self):
        report = _report(GOOD, ["EV-000000", "EV-111111"], "identity-analyst")
        with self.assertRaises(ToolError):
            self.tools.submit_report(MISROUTED, "identity-analyst", report)  # front matter names another finding
        self.assertFalse((self.tmp / "sentinel" / "analysis" / (MISROUTED + ".md")).exists())
        out = self.tools.submit_report(GOOD, "identity-analyst", report)
        self.assertIn("FAIL", out)  # invented evidence ids are caught by the engine, not by the model
        with self.assertRaises(ToolError):
            self.tools.show_finding("../../etc/passwd")

    def test_unknown_tool_is_an_error_result_not_a_crash(self):
        call = SimpleNamespace(type="tool_use", id="toolu_x", name="apply", input={})
        [result] = self.run_._run_calls("t", [call], {})
        self.assertTrue(result["is_error"])


class RealSdkTest(unittest.TestCase):
    """The same run through the real SDK, against a local server that answers like the API."""

    def test_real_sdk_round_trip(self):
        try:
            import anthropic
        except ImportError:
            self.skipTest("anthropic SDK not installed")
        seen = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                seen.append(body)
                data = json.dumps(brain(body)).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *a):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        tmp, tools = fresh_cabinet()
        try:
            client = anthropic.Anthropic(api_key="test-key", base_url="http://127.0.0.1:%d" % server.server_port,
                                         max_retries=0)
            run = sentinel_live.LiveRun(client, tools, console=sentinel_live.Console(io.StringIO()))
            run.run_lead()
            self.assertTrue(tools.report_passes(GOOD))
            self.assertEqual(seen[0]["output_config"], {"effort": "medium"})
            self.assertEqual(seen[0]["cache_control"], {"type": "ephemeral"})
        finally:
            server.shutdown()
            server.server_close()
            shutil.rmtree(str(tmp), ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
