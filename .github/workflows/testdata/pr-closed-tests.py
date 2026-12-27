#!/usr/bin/env python3
"""Behavioural tests for pr-closed.yml's cancel step.

The step is cut out of the workflow and run under bash with a fake `gh` on
PATH. The fake answers the live pull request read from a list of states (one
per read; the last repeats), lists the runs given to it under the `queued`
status, and records every cancel.

  C1 a run created before the close is cancelled
  C2 a run created at or after the close is not; nor another PR's run, a
     push run, or this run
  C3 a pull request that is open again cancels nothing and passes
  C4 one reopened between two cancels: the later run is not cancelled
  C5 a pull request that cannot be read cancels nothing and fails
  C6 an unknown state cancels nothing and fails
  C7 a close time that is no UTC timestamp fails before any read
  C8 a cancel that fails warns; the run stays green
  C9 a workflow path with an @<ref> suffix is matched; another file whose
     path only looks alike is not

Usage: python3 -I pr-closed-tests.py [path/to/pr-closed.yml]
"""
import json
import os
import pathlib
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
WF = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else HERE.parent / "pr-closed.yml"
REPO = "o/r"
HEAD = "a" * 40
CLOSED = "2026-12-04T12:00:00Z"
SELF = 900

FAKE_GH = r'''#!/usr/bin/env python3
import json, os, sys
d = os.environ["FAKE_DIR"]
a = sys.argv[1:]
log = open(os.path.join(d, "calls"), "a")
log.write(" ".join(a) + "\n")
if a[:1] != ["api"]:
    sys.exit(2)
if "-X" in a:
    rid = a[-1].split("/")[-2]
    if rid in json.load(open(os.path.join(d, "failcancel"))):
        sys.exit(1)
    open(os.path.join(d, "cancelled"), "a").write(rid + "\n")
    sys.exit(0)
path = a[-1]
if "/actions/runs?" in path:
    runs = json.load(open(os.path.join(d, "runs"))) if "status=queued" in path else []
    print(json.dumps({"workflow_runs": runs}))
    sys.exit(0)
if path.endswith("/pulls/7"):
    states = json.load(open(os.path.join(d, "states")))
    n = int(open(os.path.join(d, "reads")).read() or 0)
    open(os.path.join(d, "reads"), "w").write(str(n + 1))
    s = states[min(n, len(states) - 1)]
    if s is None:
        print('{"message":"Bad credentials"}')
        sys.exit(1)
    print(json.dumps({"number": 7, "state": s}))
    sys.exit(0)
sys.exit(3)
'''

failures = 0


def check(ok, what):
    global failures
    print(("ok   " if ok else "FAIL ") + what)
    if not ok:
        failures += 1


def step_script():
    lines = WF.read_text().splitlines()
    for i, l in enumerate(lines):
        if l.strip() == "run: |":
            ind = len(l) - len(l.lstrip()) + 2
            body = []
            for m in lines[i + 1:]:
                if m.strip() and len(m) - len(m.lstrip()) < ind:
                    break
                body.append(m[ind:])
            return "\n".join(body) + "\n"
    sys.exit("FATAL: no run block in " + str(WF))


def run(pr, path=".github/workflows/ci.yml", event="pull_request", created="2026-12-04T11:00:00Z", rid=1):
    return {"id": rid, "event": event, "path": path, "created_at": created,
            "display_title": f"CI: PR #{pr} into main at {HEAD}" if event == "pull_request"
            else f"Code Review: PR #{pr} into main at {HEAD}"}


def go(runs, states, closed=CLOSED, failcancel=()):
    with tempfile.TemporaryDirectory() as d:
        b = pathlib.Path(d, "bin")
        b.mkdir()
        g = b / "gh"
        g.write_text(FAKE_GH)
        g.chmod(0o755)
        for name, val in (("runs", runs), ("states", states), ("failcancel", [str(x) for x in failcancel])):
            pathlib.Path(d, name).write_text(json.dumps(val))
        pathlib.Path(d, "reads").write_text("")
        env = {"PATH": f"{b}:{os.environ['PATH']}", "FAKE_DIR": d, "REPO": REPO, "HEAD_SHA": HEAD,
               "PR_NUMBER": "7", "CLOSED_AT": closed, "SELF_RUN": str(SELF), "GH_TOKEN": "x"}
        p = subprocess.run(["bash", "-c", step_script()], env=env, capture_output=True, text=True, timeout=60)
        c = pathlib.Path(d, "cancelled")
        cancelled = sorted(int(x) for x in c.read_text().split()) if c.exists() else []
        reads = int(pathlib.Path(d, "reads").read_text() or 0)
        return p.returncode, p.stdout + p.stderr, cancelled, reads


def main():
    before = [run(7, rid=1),
              run(7, ".github/workflows/code-review.yml", "pull_request_target", rid=2)]
    after = [run(7, created=CLOSED, rid=3), run(7, created="2026-12-04T12:00:05Z", rid=4),
             run(7, created="", rid=5)]
    others = [run(8, rid=6), run(77, rid=7), run(7, event="push", rid=8), run(7, rid=SELF)]

    rc, out, got, _ = go(before + after + others, ["closed"])
    check(rc == 0 and got == [1, 2], f"C1 runs created before the close are cancelled (rc={rc}, {got})")
    check(not set(got) & {3, 4, 5, 6, 7, 8, SELF},
          f"C2 runs at or after the close, another PR's, a push run and this run are not ({got})")

    rc, out, got, reads = go(before, ["open"])
    check(rc == 0 and got == [] and "open again" in out, f"C3 open again: nothing cancelled, green (rc={rc}, {got})")

    rc, out, got, reads = go(before, ["closed", "closed", "open"])
    check(rc == 0 and got == [1] and "open again" in out,
          f"C4 reopened between two cancels: the later run stays (rc={rc}, {got})")

    rc, out, got, _ = go(before, [None])
    check(rc != 0 and got == [] and "cannot read pull request 7" in out,
          f"C5 unreadable pull request: nothing cancelled, the step fails (rc={rc}, {got})")
    rc, out, got, _ = go(before, ["closed", None])
    check(rc != 0 and got == [], f"C5 unreadable before the first cancel: nothing cancelled, fails (rc={rc}, {got})")

    rc, out, got, _ = go(before, [""])
    check(rc != 0 and got == [], f"C6 a pull request with no state: nothing cancelled, fails (rc={rc}, {got})")

    for bad in ("", "2026-12-04 12:00:00", "2026-12-04T12:00:00+01:00", "x$(id)"):
        rc, out, got, reads = go(before, ["closed"], closed=bad)
        check(rc != 0 and got == [] and reads == 0, f"C7 close time {bad!r}: fails before any read (rc={rc})")

    rc, out, got, _ = go(before, ["closed"], failcancel=[1])
    check(rc == 0 and got == [2] and "could not cancel run 1" in out,
          f"C8 a failed cancel warns and the run stays green (rc={rc}, {got})")

    reffed = [run(7, ".github/workflows/ci.yml@refs/heads/main", rid=1),
              run(7, ".github/workflows/code-review.yml@refs/heads/main", "pull_request_target", rid=2),
              run(7, ".github/workflows/code-review.yml@" + HEAD, "pull_request_target", rid=3)]
    alike = [run(7, ".github/workflows/other-ci.yml@refs/heads/main", rid=4), run(7, "x/.github/workflows/ci.yml", rid=5),
             run(7, ".github/workflows/ci.yml.bak@refs/heads/main", rid=6), run(7, ".github/workflows/ciXyml", rid=7),
             run(7, ".github/workflows/other.yml@refs/heads/ci.yml", rid=8), run(7, "", rid=9),
             run(7, "x/code-review.yml", "pull_request_target", rid=10)]
    rc, out, got, _ = go(reffed + alike, ["closed"])
    check(rc == 0 and got == [1, 2, 3], f"C9 the exact path, with or without @<ref> (rc={rc}, {got})")

    print(f"{failures} FAILED" if failures else "all passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
