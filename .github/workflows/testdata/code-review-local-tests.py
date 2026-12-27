"""Tests for this repository's own changes to code-review.yml (its `LOCAL:`
marks), which the template's suites do not know.

  P  the hosted gate's token reads check runs, and gains nothing else
  H  the guard step's token header: there for the CI Gate lookup, which runs
     after the twin wait has removed it, and gone however the step ends

The guard's own lines are taken from the workflow and run in bash with a stub
curl that, as the real one, fails when the header file is missing.

Run: python3 -I .github/workflows/testdata/code-review-local-tests.py [code-review.yml]
"""
import os
import pathlib
import re
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
HEAD = "a" * 40
TOKEN = "job-token"
failures = 0

CURL = r"""#!/usr/bin/env python3
import os, sys
a = sys.argv[1:]
hdr = next((x[1:] for x in a if x.startswith("@")), "")
try:
    ok = open(hdr).read() == "Authorization: Bearer job-token\n"
    mode = os.stat(hdr).st_mode & 0o777
except OSError:
    sys.exit(26)
url = a[-1]
open(os.environ["LOG"], "a").write(f"{url.rsplit('/', 1)[-1]} auth={ok} mode={mode:o}\n")
if "/check-runs" in url:
    code, body = os.environ["CI_CODE"], os.environ["CI_BODY"]
else:
    code, body = os.environ["RUN_CODE"], '{"workflow_id": 5}'
if code == "unreachable":
    sys.exit(7)
open(a[a.index("-o") + 1], "w").write(body)
sys.stdout.write(code)
"""


def check(ok, what):
    global failures
    print(f"{'ok  ' if ok else 'FAIL'} {what}")
    if not ok:
        failures += 1


def cut(text, start, end):
    """The text from start up to end; each must be there, start only once."""
    if text.count(start) != 1:
        sys.exit(f"cannot read the workflow: {text.count(start)} of {start!r}")
    i = text.index(start)
    j = text.find(end, i + len(start))
    if j < 0:
        sys.exit(f"cannot read the workflow: no {end!r} after {start!r}")
    return text[i:j]


def main():
    path = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else HERE.parent / "code-review.yml"
    src = path.read_text()

    # ---- P: the hosted gate's permissions
    gate = re.search(r"\n  gate:\n(.*?)(?=\n  [a-z][a-z-]*:\n)", src, re.S).group(1)
    block = re.search(r"\n    permissions:\n((?:      [^\n]*\n)+)", gate).group(1)
    perms = dict(re.findall(r"^      ([a-z-]+): ([a-z]+)", block, re.M))
    check("/check-runs?check_name=CI%20Gate" in gate, "P1 the hosted gate reads CI Gate's check runs")
    want = {"contents": "read", "actions": "write", "checks": "read", "pull-requests": "read", "statuses": "write"}
    check(perms == want, f"P2 its token may read them, and holds no other new right ({perms})")

    # ---- H: the guard step's header
    guard = src[src.index("      - name: Check the container, the request, the head and any standing verdict\n"):]
    guard = guard[:guard.index("\n      - name: ")]
    entry = cut(guard, '          . "$WORK/lib.sh"\n', "          # THE CONTAINER IS THE BOUNDARY")
    entry = entry.replace('          . "$WORK/lib.sh"\n', "", 1)
    twin = cut(guard, "          twin_waited=0\n", "            wf=$(")
    lookup = cut(guard, '            ci=$(ci_gate_state < "$WORK/ci.json")', "            case ")
    before = guard[:guard.index(lookup)]
    lookup = before[before.rindex('          if [ "$FORGE" = github ]; then\n'):] + lookup

    def run(ci_code="200", run_code="200"):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "bin").mkdir(), (root / "work").mkdir()
            (root / "bin/curl").write_text(CURL)
            (root / "bin/curl").chmod(0o755)
            (root / "guard").write_text(
                "set -euo pipefail\numask 022\ndie() { echo \"DIE: $*\"; exit 7; }\nci_gate_state() { jq -r .state; }\n"
                + entry + twin
                + '          rm -f "$WORK/gha.hdr"\n          fi\n'  # the twin wait's end
                + lookup + '            echo "ci=$ci"\n            [ -e "$WORK/gha.hdr" ] && echo LEFT\n            true\n          fi\n')
            log = root / "log"
            log.write_text("")
            env = dict(os.environ, PATH=f"{root / 'bin'}:{os.environ['PATH']}", WORK=str(root / "work"), FORGE="github",
                       ACTIONS_TOKEN=TOKEN, REPO_API="https://forge.invalid/repos/o/r", GITHUB_RUN_ID="9", EVENT_SHA=HEAD,
                       LOG=str(log), CI_CODE=ci_code, RUN_CODE=run_code, CI_BODY='{"state": "success"}')
            p = subprocess.run(["bash", str(root / "guard")], env=env, capture_output=True, text=True, stdin=subprocess.DEVNULL)
            return p.returncode, p.stdout + p.stderr, log.read_text(), (root / "work/gha.hdr").exists()

    rc, out, log, left = run()
    check(rc == 0 and "ci=success" in out, f"H1 the CI Gate lookup after the twin wait answers (rc={rc}, {out.strip()!r})")
    check(re.search(r"^check-runs\S* auth=True mode=600$", log, re.M) is not None, f"H2 ... with the job's token, from a file only its owner reads ({log!r})")
    check("LEFT" not in out and not left, "H3 ... and the header is gone right after it")
    for code in ("403", "unreachable"):
        rc, out, log, left = run(ci_code=code)
        check(rc == 7 and "check-runs" in log and not left, f"H4 a lookup that fails ({code}) ends the step, header gone (rc={rc}, left={left})")
        rc, out, log, left = run(run_code=code)
        check(rc == 7 and "check-runs" not in log and not left, f"H5 a twin wait that fails ({code}) ends the step, header gone (rc={rc}, left={left})")

    print(f"{failures} FAILED" if failures else "all passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
