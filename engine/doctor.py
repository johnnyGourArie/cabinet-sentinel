#!/usr/bin/env python3
"""Checks whether this computer is ready to run Cabinet Sentinel. Standard library only.

    python3 engine/doctor.py        or        make doctor

Required to run the engine and the dashboard: Python 3.9+, make.
Needed only to run it inside Cabinet: Node.js 22+ (20 works with a warning), npx, an agent
command line tool (Claude Code or Codex CLI) that is logged in, and free ports 4000 and 4100.
Exit code is 1 only when a required check fails.
"""
import os
import platform
import re
import shutil
import socket
import subprocess
import sys

OK, WARN, FAIL = "ok", "warn", "FAIL"


def run(cmd):
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        return out.returncode, (out.stdout or out.stderr).strip()
    except (OSError, subprocess.TimeoutExpired):
        return 1, ""


def port_free(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", port)) != 0


def node_major():
    if not shutil.which("node"):
        return None, ""
    _, out = run(["node", "--version"])
    m = re.match(r"v(\d+)\.", out)
    return (int(m.group(1)) if m else None), out


def checks(root):
    mac = platform.system() == "Darwin"
    res = []

    v = sys.version_info
    res.append(("required", OK if v >= (3, 9) else FAIL, "Python 3.9 or newer", "found %d.%d.%d" % v[:3],
                "Install Python 3 from python.org, or run: xcode-select --install" if mac else "Install Python 3.9 or newer."))
    res.append(("required", OK if shutil.which("make") else FAIL, "make", shutil.which("make") or "not found",
                "Run: xcode-select --install" if mac else "Install make (build-essential)."))

    for rel in ("engine/sentinel.py", "config/risk-model.json", "sentinel-dashboard/index.html"):
        res.append(("required", OK if os.path.exists(os.path.join(root, rel)) else FAIL, "file " + rel,
                    "present" if os.path.exists(os.path.join(root, rel)) else "missing",
                    "Run this from the unzipped cabinet-sentinel folder."))

    major, text = node_major()
    if major is None:
        res.append(("cabinet", WARN, "Node.js 22 or newer", "not found",
                    "Install the LTS from nodejs.org. Needed only for the Cabinet part."))
    elif major >= 22:
        res.append(("cabinet", OK, "Node.js 22 or newer", text, ""))
    elif major == 20:
        res.append(("cabinet", WARN, "Node.js 22 or newer", text + " (20 works with a warning)", "Prefer 22 from nodejs.org."))
    else:
        res.append(("cabinet", WARN, "Node.js 22 or newer", text, "Install Node 22 from nodejs.org."))
    res.append(("cabinet", OK if shutil.which("npx") else WARN, "npx", shutil.which("npx") or "not found", "Comes with Node.js."))
    if mac:
        rc, out = run(["xcode-select", "-p"])
        res.append(("cabinet", OK if rc == 0 else WARN, "Xcode command line tools (Cabinet compiles a native part)",
                    out if rc == 0 else "not installed", "Run: xcode-select --install"))

    agent = [n for n in ("claude", "codex") if shutil.which(n)]
    res.append(("agents", OK if agent else WARN, "Agent command line tool (Claude Code or Codex CLI)",
                (", ".join(agent) + " (login is not checked)") if agent else "not found",
                "Without one, Cabinet opens and the dashboard works, but the four agents cannot run. "
                "Install Claude Code: npm install -g @anthropic-ai/claude-code, then run claude once to log in."))
    for port in (4000, 4100):
        res.append(("cabinet", OK if port_free(port) else WARN, "port %d free" % port,
                    "free" if port_free(port) else "in use",
                    "Cabinet may already be running, or another program uses it."))
    return res


def main():
    root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    res = checks(root)
    width = max(len(r[2]) for r in res)
    for need, status, name, detail, hint in res:
        print("  %-4s  %-*s  %s" % (status, width, name, detail))
        if status != OK and hint:
            print("        -> " + hint)
    failed = [r for r in res if r[1] == FAIL]
    warned = [r for r in res if r[1] == WARN]
    print()
    if failed:
        print("Not ready: fix the FAIL lines first.")
        return 1
    if warned:
        print("Ready for the terminal demo and the dashboard (make scripted-demo, make serve).")
        print("The warnings only affect running inside Cabinet. Optional deeper check: npx cabinetai doctor")
        return 0
    print("Ready for everything, including Cabinet. Optional deeper check: npx cabinetai doctor")
    return 0


if __name__ == "__main__":
    sys.exit(main())
