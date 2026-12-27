"""Tests for code-review-on-ci.yml: which Code Review runs start again when CI
completes green, with this repository's `LOCAL:` part (the final gate).

  G  the guard waited for CI Gate: re-run, as in the template
  E  a change exempt from review: the guard succeeds and the final gate waits
  S  the same under REVIEW_GATE=status, where that gate ends green
  H  the hosted gate, a job of its own when no codex job runs
  N  whatever did not wait for CI Gate is left alone

The step is taken from the workflow and run in bash against a stub API.

Run: python3 -I .github/workflows/testdata/code-review-on-ci-tests.py [code-review-on-ci.yml [code-review.yml]]
"""
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
HEAD = "a" * 40
GUARD = "Check the container, the request, the head and any standing verdict"
GATE = "Require a Codex approval of the head, or a no-review change"
WAITS = f"Code Review (codex): [ci-gate] all 1 changed files are not code, and CI Gate on {HEAD} is pending: it passes once CI Gate is green"
PENDING = f"review-round outcome=gate-pending (exit 3): the commit status Code Review stays pending on {HEAD}"
DENIED = f"Code Review (codex): no allowlisted reviewer has approved {HEAD}"
failures = 0

CURL = r"""#!/usr/bin/env python3
import json, os, sys
a = sys.argv[1:]
path = next(x for x in a if x.startswith("https://")).split("/repos/o/r", 1)[1]
if "POST" in a:
    open(os.environ["POSTS"], "a").write(path + "\n")
    sys.exit(0)
state = json.load(open(os.environ["STATE"]))
bare = path.split("?")[0]
if bare.endswith("/runs"):  # the list of runs: one look at the API
    n = int(open(os.environ["LOOKS"]).read()) + 1
    open(os.environ["LOOKS"], "w").write(str(n))
look = max(int(open(os.environ["LOOKS"]).read()) - 1, 0)
answers = dict(state["always"], **state["looks"][min(look, len(state["looks"]) - 1)])
if bare not in answers:
    sys.exit(22)
sys.stdout.write(json.dumps(answers[bare]))
"""


def check(ok, what):
    global failures
    print(f"{'ok  ' if ok else 'FAIL'} {what}")
    if not ok:
        failures += 1


def step(name, end):
    """A step from its end: a conclusion, or a status it still has."""
    if end in ("queued", "in_progress"):
        return {"name": name, "status": end, "conclusion": None}
    return {"name": name, "status": "completed", "conclusion": end}


def codex(guard, gate, notes=(), status="completed"):
    """The codex job, which holds the guard and the final gate."""
    return {"status": status, "steps": [step(GUARD, guard), step(GATE, gate)], "notes": list(notes)}


def hosted(gate, notes=(), status="completed"):
    """The hosted gate: the final gate, no guard."""
    return {"status": status, "steps": [step("Set up job", "success"), step(GATE, gate)], "notes": list(notes)}


def run(number, *jobs, status="completed", attempt=1):
    return {"number": number, "status": status, "attempt": attempt, "jobs": jobs}


def look(*runs):
    """One look at the API: its answer for every path that depends on the runs."""
    out = {"/actions/workflows/code-review.yml/runs": {"workflow_runs": [
        {"id": 100 + r["number"], "run_number": r["number"], "status": r["status"], "run_attempt": r["attempt"],
         "display_title": f"Code Review: PR #7 into main at {HEAD}"} for r in runs]}}
    for r in runs:
        rid = 100 + r["number"]
        jobs = [{"id": rid * 10 + i, "status": j["status"], "steps": j["steps"]} for i, j in enumerate(r["jobs"], 1)]
        jobs.insert(0, {"id": rid * 10, "status": "completed", "steps": [step("Something else", "success")]})
        out[f"/actions/runs/{rid}/jobs"] = {"jobs": jobs}
        for i, j in enumerate(r["jobs"], 1):
            out[f"/check-runs/{rid * 10 + i}/annotations"] = [{"message": m} for m in j["notes"]]
    return out


def main():
    path = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else HERE.parent / "code-review-on-ci.yml"
    review = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else HERE.parent / "code-review.yml"
    src = path.read_text()
    m = re.search(r"\n        run: \|\n((?:          [^\n]*\n|\n)+)", src)
    if not m:
        sys.exit("cannot read the workflow's step")
    script = re.sub(r"(?m)^ {10}", "", m.group(1))
    env_of = dict(re.findall(r"^      ([A-Z_]+): ([^\n$]+)$", src, re.M))

    def go(*looks, ci="success"):
        """-> exit code, output, the runs started again"""
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "bin").mkdir()
            for name, text in (("curl", CURL), ("sleep", "#!/usr/bin/env python3\n")):
                (root / "bin" / name).write_text(text)
                (root / "bin" / name).chmod(0o755)
            done = ci in ("success", "failure")
            always = {
                f"/commits/{HEAD}/check-runs": {"check_runs": [{
                    "id": 1, "name": "CI Gate", "app": {"slug": "github-actions"},
                    "status": "completed" if done else ci, "conclusion": ci if done else None}]},
                f"/commits/{HEAD}/pulls": [{"number": 7, "state": "open", "head": {"sha": HEAD}}]}
            (root / "state").write_text(json.dumps({"always": always, "looks": looks}))
            (root / "looks").write_text("0")
            (root / "posts").write_text("")
            (root / "step").write_text(script)
            env = dict(os.environ, **env_of)
            env.update(PATH=f"{root / 'bin'}:{os.environ['PATH']}", HEAD_SHA=HEAD, GH_TOKEN="t", TMPDIR=tmp,
                       API="https://forge.invalid/repos/o/r", RERUN_WAIT="20",
                       STATE=str(root / "state"), LOOKS=str(root / "looks"), POSTS=str(root / "posts"))
            p = subprocess.run(["bash", str(root / "step")], env=env, capture_output=True, text=True,
                               stdin=subprocess.DEVNULL, timeout=60)
            return p.returncode, p.stdout + p.stderr, (root / "posts").read_text().split()

    def expect(what, want, *looks, rc=0, **kw):
        got_rc, out, posts = go(*looks, **kw)
        check(got_rc == rc and posts == want, f"{what} (rc={got_rc}, {posts}{'' if got_rc == rc and posts == want else ', ' + out.strip()[-300:]})")

    failed, whole = "/actions/runs/{}/rerun-failed-jobs", "/actions/runs/{}/rerun"
    names = re.findall(r"\n      - name: ([^\n]+)", review.read_text())
    check(GUARD in names and names.count(GATE) == 2, "the two steps are named so in code-review.yml")

    held = f"[ci-gate] CI Gate on {HEAD} is pending"
    expect("G1 the guard waited for CI Gate: its failed jobs run again", [failed.format(101)],
           look(run(1, codex("failure", "skipped", [held]))))
    expect("G2 ... under REVIEW_GATE=status the run starts again whole", [whole.format(101)],
           look(run(1, codex("success", "success", ["review-round outcome=ci-pending: " + held]))))

    # CI pending when the review ran, green when it completed.
    waited = codex("success", "failure", [WAITS])
    expect("E1 an exempt change whose final gate waited for CI Gate: its failed jobs run again", [failed.format(101)],
           look(run(1, waited)))
    expect("E2 ... hidden by no later run that started no round", [failed.format(101)],
           look(run(2, hosted("success")), run(1, waited)))
    expect("E3 ... not while CI Gate is not green", [], look(run(1, waited)), ci="in_progress")
    expect("E4 ... once its job and its run have ended", [failed.format(101)],
           look(run(1, codex("success", "in_progress", status="in_progress"), status="in_progress")),
           look(run(1, codex("success", "failure", status="in_progress"), status="in_progress")),
           look(run(1, waited, status="in_progress")),
           look(run(1, waited)))
    expect("E5 ... at most RERUN_MAX_ATTEMPT attempts", [], look(run(1, waited, attempt=5)), rc=1)
    expect("E6 a final gate not reached yet reads the green gate itself", [],
           look(run(1, codex("success", "queued", status="in_progress"), status="in_progress")))

    expect("S1 the final gate waited under REVIEW_GATE=status: the run starts again whole", [whole.format(101)],
           look(run(1, codex("success", "success", [WAITS, PENDING]))))
    expect("S2 ... at most RERUN_MAX_ATTEMPT attempts", [], look(run(1, codex("success", "success", [WAITS, PENDING]), attempt=5)), rc=1)

    expect("H1 the hosted gate waited for CI Gate: it runs again", [failed.format(101)], look(run(1, hosted("failure", [WAITS]))))
    expect("H2 ... under REVIEW_GATE=status the run starts again whole", [whole.format(101)],
           look(run(1, hosted("success", [WAITS, PENDING]))))
    expect("H3 a run whose guard waited comes before a later run's hosted gate", [failed.format(101)],
           look(run(2, hosted("failure", [WAITS])), run(1, codex("failure", "skipped", [held]))))
    expect("H4 the newest hosted gate that waited, past one that did not", [failed.format(102)],
           look(run(3, hosted("success")), run(2, hosted("failure", [WAITS])), run(1, hosted("failure", [WAITS]))))

    expect("N1 an approved head", [], look(run(1, codex("success", "success"))))
    expect("N2 a final gate that wants an approval", [], look(run(1, codex("success", "failure", [DENIED]))))
    expect("N3 ... under REVIEW_GATE=status", [], look(run(1, codex("success", "success", [DENIED, PENDING]))))
    expect("N4 a hosted gate that wants an approval", [], look(run(1, hosted("failure", [DENIED]))))
    expect("N5 a guard that failed for another reason", [], look(run(1, codex("failure", "skipped", ["no runner"]))))
    expect("N6 a cancelled or skipped final gate", [],
           look(run(2, codex("success", "cancelled", [WAITS])), run(1, codex("success", "skipped"))))

    print(f"{failures} FAILED" if failures else "all passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
