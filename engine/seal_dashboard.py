#!/usr/bin/env python3
"""Keep the dashboard's Content-Security-Policy in step with its inline code.

The dashboard is one HTML file with one inline script and one inline style. Cabinet serves it
from the same origin as the rest of the app, inside an iframe that allows scripts, so a script
injected into it could act as the user. The page therefore carries a policy that only runs the
exact script and style it shipped with. Change the code, run this tool, and the hashes follow.

    python3 engine/seal_dashboard.py          rewrite the policy in sentinel-dashboard/index.html
    python3 engine/seal_dashboard.py --check  exit 1 if the policy no longer matches (used by tests)
"""
import base64
import hashlib
import re
import sys
from pathlib import Path

DEFAULT = Path(__file__).resolve().parent.parent / "sentinel-dashboard" / "index.html"
META = re.compile(r'(<meta http-equiv="Content-Security-Policy" content=")([^"]*)(")')
SCRIPT = re.compile(r"<script>(.*?)</script>", re.S)
STYLE = re.compile(r"<style>(.*?)</style>", re.S)


def digest(text):
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode("ascii") + "'"


def policy_for(html):
    scripts, styles = SCRIPT.findall(html), STYLE.findall(html)
    if len(scripts) != 1 or len(styles) != 1:
        raise SystemExit("Expected exactly one inline <script> and one inline <style>, found %d and %d" % (len(scripts), len(styles)))
    if re.search(r'\sstyle="', html) or re.search(r"\son[a-z]+=", html):
        raise SystemExit("Inline style attributes or event-handler attributes are not allowed under this policy")
    # font-src 'self': the page's own fonts ship beside it in sentinel-dashboard/fonts. Nothing remote is allowed.
    return ("default-src 'none'; script-src %s; style-src %s; font-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'"
            % (digest(scripts[0]), digest(styles[0])))


def current_policy(html):
    m = META.search(html)
    return m.group(2) if m else None


def seal(html):
    if not META.search(html):
        raise SystemExit("No Content-Security-Policy meta tag found")
    return META.sub(lambda m: m.group(1) + policy_for(html) + m.group(3), html, count=1)


def main(argv):
    check = "--check" in argv
    paths = [Path(a) for a in argv if not a.startswith("--")] or [DEFAULT]
    code = 0
    for path in paths:
        html = path.read_text(encoding="utf-8")
        if check:
            ok = current_policy(html) == policy_for(html)
            print("%s %s" % ("OK  " if ok else "STALE", path))
            code = code or (0 if ok else 1)
        else:
            path.write_text(seal(html), encoding="utf-8")
            print("Sealed %s" % path)
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
