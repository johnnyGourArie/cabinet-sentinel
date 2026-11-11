"""Checks on the Cabinet layer (agents, jobs, skill, index) and on the dashboard file.

These are static checks. They do not run an agent and they do not open a browser. They exist so the
parts of the project that are prose and configuration cannot drift away from the engine unnoticed:
a renamed command, a missing skill, a persona that lost the core rule, a dashboard edit that was
not re-sealed, or an HTML-injection sink added to the page.

    python3 -m unittest discover -s engine/tests -v
"""
import argparse
import contextlib
import io
import re
import shlex
import sys
import unittest
from pathlib import Path

ENGINE = Path(__file__).resolve().parent.parent
REPO = ENGINE.parent
sys.path.insert(0, str(ENGINE))

import seal_dashboard  # noqa: E402
from sentinel_engine.cli import build_parser  # noqa: E402
from sentinel_engine.reports import parse_frontmatter  # noqa: E402

DASHBOARD = REPO / "sentinel-dashboard" / "index.html"
PERSONA_KEYS = ["name", "slug", "emoji", "type", "department", "role", "heartbeat", "budget", "active",
                "heartbeatEnabled", "workdir", "workspace", "focus", "tags", "channels", "setupComplete"]
JOB_KEYS = ["id", "name", "enabled", "schedule", "provider", "adapterType", "ownerAgent", "agentSlug", "timeout", "prompt"]
CORE_RULE = "The AI recommends and investigates. Deterministic security controls enforce permissions."
EM_DASH = "—"


def read(path):
    return Path(path).read_text(encoding="utf-8")


def personas():
    return {p.parent.name: p for p in sorted((REPO / ".agents").glob("*/persona.md"))}


def top_level_keys(text):
    """Keys of a simple YAML mapping, without a YAML library (the engine is standard library only)."""
    return {m.group(1): m.group(2).strip() for m in re.finditer(r"^([A-Za-z][A-Za-z0-9_-]*):[ \t]*(.*)$", text, re.M)}


def engine_commands():
    """The subcommands the command line really has, read from the parser itself."""
    for action in build_parser()._actions:
        if isinstance(action, argparse._SubParsersAction):
            return set(action.choices)
    return set()


class CabinetFilesTests(unittest.TestCase):
    def test_cabinet_manifest_is_complete_and_points_at_a_real_entry(self):
        keys = top_level_keys(read(REPO / ".cabinet"))
        for k in ("schemaVersion", "id", "name", "kind", "version", "description", "entry", "domain"):
            self.assertIn(k, keys, k)
        self.assertEqual(keys["kind"], "root")
        self.assertTrue((REPO / keys["entry"]).is_file())

    def test_there_is_one_lead_and_three_specialists_with_complete_front_matter(self):
        found = personas()
        self.assertEqual(set(found), {"sentinel-lead", "identity-analyst", "data-protection-analyst", "incident-investigator"})
        types = {}
        for slug, path in found.items():
            meta, _ = parse_frontmatter(read(path))
            for k in PERSONA_KEYS:
                self.assertTrue(k in meta or k in top_level_keys(read(path)), "%s lacks %s" % (slug, k))
            self.assertEqual(meta["slug"], slug)
            types[slug] = meta["type"]
        self.assertEqual(sorted(types.values()), ["lead", "specialist", "specialist", "specialist"])
        self.assertEqual(types["sentinel-lead"], "lead")

    def test_only_the_lead_can_dispatch_and_no_agent_runs_on_a_heartbeat(self):
        for slug, path in personas().items():
            meta, _ = parse_frontmatter(read(path))
            self.assertEqual(meta["heartbeatEnabled"], "false", slug)
            self.assertEqual(meta["heartbeat"], "", slug)
            if slug == "sentinel-lead":
                self.assertEqual(meta.get("canDispatch"), "true")
            else:
                self.assertNotIn("canDispatch", meta, "%s must not dispatch other agents" % slug)

    def test_every_attached_skill_exists_and_is_markdown_only(self):
        for slug, path in personas().items():
            block = re.search(r"^skills:\n((?:[ \t]+- .*\n)+)", read(path), re.M)
            self.assertIsNotNone(block, "%s attaches no skill" % slug)
            for key in re.findall(r"- (\S+)", block.group(1)):
                folder = REPO / ".agents" / "skills" / key
                self.assertTrue((folder / "SKILL.md").is_file(), "%s: skill %s missing" % (slug, key))
                extra = [p.name for p in folder.rglob("*") if p.is_file() and p.name != "SKILL.md"]
                self.assertEqual(extra, [], "skill %s must stay markdown-only so Cabinet needs no trust decision" % key)

    def test_skill_front_matter_names_itself_and_declares_tools(self):
        meta, body = parse_frontmatter(read(REPO / ".agents" / "skills" / "sentinel-engine" / "SKILL.md"))
        self.assertEqual(meta["name"], "sentinel-engine")
        for k in ("description", "allowed-tools"):
            self.assertTrue(meta.get(k), k)
        self.assertIn("check-report", body)

    def test_every_persona_and_the_skill_state_the_core_rule(self):
        for slug, path in personas().items():
            self.assertIn(CORE_RULE, read(path), slug)
        self.assertIn("Agents explain; the engine decides", read(REPO / ".agents" / "skills" / "sentinel-engine" / "SKILL.md"))

    def test_every_report_writer_runs_the_citation_check_on_its_own_work(self):
        for slug in ("identity-analyst", "data-protection-analyst", "incident-investigator"):
            self.assertIn("check-report", read(personas()[slug]), slug)

    def test_only_the_lead_is_told_to_apply(self):
        for slug, path in personas().items():
            runs_apply = re.search(r"engine/sentinel\.py apply\b", read(path)) is not None
            self.assertEqual(runs_apply, slug == "sentinel-lead", slug)

    def test_every_job_belongs_to_a_real_agent_and_has_a_valid_schedule(self):
        jobs = sorted((REPO / ".jobs").glob("*.yaml"))
        self.assertEqual({j.stem for j in jobs}, {"nightly-access-review", "apply-approved-changes", "weekly-posture-report"})
        for job in jobs:
            text = read(job)
            keys = top_level_keys(text)
            for k in JOB_KEYS:
                self.assertIn(k, keys, "%s lacks %s" % (job.name, k))
            self.assertEqual(keys["id"], job.stem)
            for k in ("ownerAgent", "agentSlug"):
                self.assertIn(keys[k], personas(), job.name)
            self.assertNotIn("cabinetPath", keys, "a root cabinet's jobs omit cabinetPath")
            schedule = keys["schedule"].strip("'\"")
            self.assertEqual(len(schedule.split()), 5, "%s schedule %r" % (job.name, schedule))

    def test_the_job_that_changes_permissions_is_off_until_a_person_turns_it_on(self):
        keys = top_level_keys(read(REPO / ".jobs" / "apply-approved-changes.yaml"))
        self.assertEqual(keys["enabled"], "false")

    def test_prompts_use_only_engine_commands_that_exist(self):
        known = engine_commands()
        self.assertTrue({"audit", "show", "timeline", "apply", "check-report", "regression", "verify-ledger", "report", "board"} <= known)
        files = list(personas().values()) + list((REPO / ".jobs").glob("*.yaml")) + [REPO / ".agents" / "skills" / "sentinel-engine" / "SKILL.md"]
        for path in files:
            for cmd in re.findall(r"engine/sentinel\.py\s+([a-z][a-z-]*)", read(path)):
                self.assertIn(cmd, known, "%s mentions unknown command %r" % (path.name, cmd))

    def test_every_engine_command_quoted_in_the_instructions_parses_with_its_options(self):
        """The agents copy these lines verbatim, so an option the parser rejects breaks a live run.

        This is the test that would have caught `show <finding-id> --json`, which the command line
        once accepted only before the subcommand.
        """
        parser = build_parser()
        files = list(personas().values()) + list((REPO / ".jobs").glob("*.yaml"))
        files += [REPO / ".agents" / "skills" / "sentinel-engine" / "SKILL.md", REPO / "index.md", REPO / "README.md"]
        checked = 0
        for path in files:
            for quoted in re.findall(r"`(python3 engine/sentinel\.py[^`\n]*)`", read(path)):
                line = re.sub(r"<[a-z-]+>", "FND-EXAMPLE", quoted)  # placeholders such as <finding-id>
                words = shlex.split(line)[2:]
                errors = io.StringIO()
                try:
                    with contextlib.redirect_stderr(errors):
                        parser.parse_args(words)
                except SystemExit:
                    self.fail("%s: the command line `%s` is rejected: %s" % (
                        path.relative_to(REPO), quoted, errors.getvalue().strip().splitlines()[-1]))
                checked += 1
        self.assertGreaterEqual(checked, 15, "expected to find the commands the agents are told to run")

    def test_index_links_resolve(self):
        text = read(REPO / "index.md")
        for target in re.findall(r"\[\[([^\]]+)\]\]", text):
            candidates = [REPO / target, REPO / (target + ".md"), REPO / (target + ".yaml"),
                          REPO / target / "persona.md", REPO / target / "index.html"]
            self.assertTrue(any(c.exists() for c in candidates), "index.md links to [[%s]], which does not exist" % target)

    def test_house_style_no_em_dashes_and_no_decorative_sparkles(self):
        files = [REPO / "index.md", REPO / ".cabinet", REPO / "README.md"]
        files += list(personas().values()) + list((REPO / ".jobs").glob("*.yaml"))
        files += list((REPO / ".agents" / "skills").rglob("SKILL.md")) + list((REPO / "docs").glob("*.md"))
        files += list((REPO / "examples").rglob("*.md"))
        for path in files:
            if not path.exists():
                continue
            text = read(path)
            self.assertNotIn(EM_DASH, text, "%s contains an em dash" % path.relative_to(REPO))
            self.assertNotIn("✨", text, "%s contains a sparkle" % path.relative_to(REPO))

    def test_the_first_run_seed_is_valid_and_is_not_ignored_by_git(self):
        import json
        import subprocess
        seed = REPO / ".agents" / ".config" / "company.json"
        data = json.loads(read(seed))
        self.assertTrue(data["company"]["name"])
        self.assertIn("setupDate", data)
        ignore = read(REPO / ".gitignore").splitlines()
        self.assertIn("!.agents/.config/company.json", ignore)
        self.assertNotIn(".agents/.config/", ignore, "the whole folder must not be ignored, or the seed is lost")
        if (REPO / ".git").exists():
            out = subprocess.run(["git", "check-ignore", "-q", str(seed)], cwd=str(REPO))
            self.assertNotEqual(out.returncode, 0, "git would ignore the seed")


class DoctorTests(unittest.TestCase):
    def test_doctor_passes_the_required_checks_in_this_folder(self):
        import doctor
        res = doctor.checks(str(REPO))
        required_failures = [r for r in res if r[0] == "required" and r[1] == doctor.FAIL]
        self.assertEqual(required_failures, [])
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(doctor.main(), 0)

    def test_doctor_fails_when_the_project_files_are_missing(self):
        import tempfile
        import doctor
        with tempfile.TemporaryDirectory() as empty:
            res = doctor.checks(empty)
        self.assertTrue([r for r in res if r[0] == "required" and r[1] == doctor.FAIL])

    def test_the_makefile_exposes_doctor(self):
        make = read(REPO / "Makefile")
        self.assertRegex(make, r"(?m)^doctor:\n\t\$\(PY\) engine/doctor.py")
        self.assertIn("doctor", re.search(r"\.PHONY:.*", make).group(0))


class DashboardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html = read(DASHBOARD)
        cls.script = seal_dashboard.SCRIPT.findall(cls.html)[0]

    def test_the_content_security_policy_matches_the_inline_code(self):
        """Fails when someone edits the page and forgets `make seal`."""
        self.assertEqual(seal_dashboard.current_policy(self.html), seal_dashboard.policy_for(self.html))

    def test_the_policy_allows_nothing_it_does_not_need(self):
        policy = seal_dashboard.current_policy(self.html)
        self.assertIn("default-src 'none'", policy)
        self.assertIn("connect-src 'self'", policy)
        self.assertIn("base-uri 'none'", policy)
        self.assertIn("form-action 'none'", policy)
        for bad in ("unsafe-inline", "unsafe-eval", "*", "http:", "https:"):
            self.assertNotIn(bad, policy.replace("sha256-", "").replace("'self'", ""), bad)

    def test_the_page_has_exactly_one_script_one_style_and_no_inline_handlers(self):
        self.assertEqual(len(seal_dashboard.SCRIPT.findall(self.html)), 1)
        self.assertEqual(len(seal_dashboard.STYLE.findall(self.html)), 1)
        self.assertIsNone(re.search(r"<script[^>]+src=", self.html))
        self.assertIsNone(re.search(r'\sstyle="', self.html))
        self.assertIsNone(re.search(r"\son[a-z]+=", self.html))

    def test_no_html_injection_sinks_in_the_script(self):
        """Agent-written text must only ever reach the page through text nodes."""
        sinks = ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function",
                 "srcdoc", "javascript:", "DOMParser", "createContextualFragment", "setAttribute('on", 'setAttribute("on']
        for sink in sinks:
            self.assertNotIn(sink, self.script, "dashboard script contains %s" % sink)
        self.assertIsNone(re.search(r"set(?:Timeout|Interval)\(\s*['\"`]", self.script), "string passed to a timer")

    def test_every_font_the_page_loads_ships_beside_it_with_its_licence(self):
        """The policy allows fonts from the page's own origin only, so each one must be in sentinel-dashboard/fonts."""
        fonts = re.findall(r'url\("(fonts/[^"]+)"\)', self.html)
        self.assertGreaterEqual(len(fonts), 1)
        for rel in fonts:
            self.assertTrue((DASHBOARD.parent / rel).is_file(), "missing font file %s" % rel)
        licences = list((DASHBOARD.parent / "fonts").glob("OFL-*.txt"))
        self.assertEqual(len(licences), len(fonts), "every bundled font needs its SIL Open Font License file")
        self.assertIn("font-src 'self'", seal_dashboard.current_policy(self.html))
        self.assertIsNone(re.search(r"url\((?!\"fonts/)", self.html), "the stylesheet may only load the bundled fonts")

    def test_the_script_only_talks_to_its_own_origin(self):
        urls = [u for u in re.findall(r"https?://[^\s'\"`)]+", self.script) if u != "http://www.w3.org/2000/svg"]
        self.assertEqual(urls, [])

    def test_every_control_the_page_lists_has_a_home_in_the_engine(self):
        """The 'Controls' table on the How-it-works tab names files and functions. Keep them honest."""
        sources = "\n".join(read(p) for p in (ENGINE / "sentinel_engine").glob("*.py"))
        for name in ("ACTION_TYPES", "grants_after_removals", "apply_approved", "eligible_approvers", "def validate",
                     "def check_report", "def verify", "verify_chain"):
            self.assertIn(name, sources, name)


if __name__ == "__main__":
    unittest.main()
