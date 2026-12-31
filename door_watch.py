"""Runs check-door.py on a schedule: retries a run that could not read its evidence, counts the runs in a row that ended the same way, and decides the alert a run sends.

Usage: python3 door_watch.py --state <dir> [--alerts] [--restored <source> [--restored-at <time>]] --run-url <url> --alert-body alert.md [--setup-code N --setup-log setup.txt] -- <check-door.py command>

It passes --verdict to the command, so the kind of each run comes from check-door.py's JSON verdict. It reruns only a
run whose reads of the live attestation, Rekor, TUF or DNS raised, honoring Retry-After from the verdict within its
retry wait budget. CT (certspotter) is retried per unread name inside check-door.py, honoring Retry-After, and ends as
a check 1 result so checks 2 to 9 still run. GitHub is retried inside check-door.py (github_read.py, after 2s and 5s),
and a GitHub read that still fails ends as a check 7 or check 9 result, so this does not rerun either. A run with no
verdict, or one whose exit code is not the verdict's, could not watch the door. It keeps the last kind and how many
runs in a row had it in <dir>/streak. It also keeps, in <dir>/ct-streak, how many runs in a row each CT source could
not be read and since when: a run that read the source restarts it, and a run that read no evidence leaves it as it
was. A run that read evidence drops the count of a source it did not ask. With --alerts it writes the alert's label,
title and keys to GITHUB_OUTPUT and its body to --alert-body. The keys are a JSON list naming each thing that is wrong,
one for each check and name of the door left unenforced, and it exits 1 when the run failed a check or could not read
its evidence. On each run that finds a CT source's count at CT_ALERT_AFTER or more it also writes ct_alert, the sources,
and ct_title to GITHUB_OUTPUT and that alert's body to --ct-alert-body. It names an alert on every run it still holds,
and whoever sends it rings once for each key and source. A run that passed with its state restored writes resolved=true,
and a run that read every CT source writes ct_resolved=true, so the workflow closes the alerts they recover from.
"""

import argparse
import json
import math
import os
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

ATTEMPTS = 3
RETRY_WAIT = 20
RETRY_BUDGET = 120
ALERT_AFTER = 3
RUN_GAP_MINUTES = 7
CT_ALERT_AFTER = 36
LOST = "found no state saved by an earlier run, so the checks that the Rekor shards and the morse-pins and morse-records histories only grow restarted from this run"


@dataclass(frozen=True)
class Run:
    code: int
    output: str
    kind: str
    missed: tuple = ()
    retryable: bool = False
    failed: tuple = ()
    ct: tuple = ()
    hosts: tuple = ()
    certificate_hosts: tuple = ()
    ct_hosts: tuple = ()
    retry_after: int | float | None = None

    @property
    def unenforced(self):
        return tuple(sorted({check for check, _ in self.missed}))


@dataclass(frozen=True)
class Alert:
    label: str
    title: str
    keys: tuple
    body: str


def parse_retry_after(value):
    if type(value) in (int, float) and math.isfinite(value) and value >= 0:
        return value
    return None


def judge(code, output, verdict):
    if verdict is None or verdict.get("exit") != code:
        return Run(code, output, "unread")
    hosts = tuple(verdict.get("hosts") or ())
    check1 = {h for c in verdict.get("checks") or () if c.get("check") == 1 for m in c.get("messages") or () if m.get("level") == "FAIL" for h in m.get("hosts") or ()}
    missed = tuple(dict.fromkeys((c["check"], h) for c in verdict.get("checks") or () for m in c.get("messages") or () if m.get("level") == "NOT ENFORCED" for h in m.get("hosts") or ("",)))
    ct_hosts = tuple((source, tuple(h.get("read") or ()), tuple(h.get("unread") or ())) for source, h in (verdict.get("ct_hosts") or {}).items())
    return Run(code, output, verdict["kind"], missed, verdict["retryable"], tuple(verdict["failed"]), tuple((verdict.get("ct") or {}).items()), hosts,
               tuple(h for h in hosts if h in check1), ct_hosts, parse_retry_after(verdict.get("retry_after")))


def read_verdict(path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return None


def watch(command):
    with tempfile.TemporaryDirectory() as tmp:
        verdict = Path(tmp) / "verdict.json"
        waited = 0
        for attempt in range(1, ATTEMPTS + 1):
            verdict.unlink(missing_ok=True)
            done = subprocess.run([*command, "--verdict", str(verdict)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
            run = judge(done.returncode, done.stdout, read_verdict(verdict))
            if not run.retryable:
                return run
            print(f"attempt {attempt}: {run.output.rstrip(chr(10))}", flush=True)
            if attempt >= ATTEMPTS:
                return run
            wait = RETRY_WAIT if run.retry_after is None else run.retry_after
            if waited + wait > RETRY_BUDGET:
                return run
            if wait > 0:
                time.sleep(wait)
                waited += wait
        return run


def streak(path, kind):
    kept = path.read_text().split() if path.exists() else []
    count = int(kept[1]) + 1 if kept[:1] == [kind] and len(kept) > 1 and kept[1].isdigit() else 1
    path.write_text(f"{kind} {count}\n")
    return count


def ct_streaks(path, ct, now, ct_hosts=()):
    try:
        kept = json.loads(path.read_text())
    except (OSError, ValueError):
        kept = {}
    kept = kept if isinstance(kept, dict) else {}
    hosts = {source: (read, unread) for source, read, unread in ct_hosts}
    # A source this run did not ask can never be read again, so its kept count would be reported on every run after.
    if ct:
        kept = {source: entry for source, entry in kept.items() if source in dict(ct)}
    for source, why in ct:
        if why is None:
            kept.pop(source, None)
            continue
        was = kept.get(source) if isinstance(kept.get(source), dict) else {}
        read, unread = hosts.get(source, ((), ()))
        entry = {**was, "count": int(was.get("count") or 0) + 1, "since": was.get("since") or now.isoformat(timespec="seconds"), "why": why}
        # A source read for some names and not others on any run of the streak covered the door only in part, and the
        # alert names every name it missed on some run, not just the last.
        if unread:
            entry["hosts"] = list(dict.fromkeys([*(was.get("hosts") or []), *unread]))
        if read or was.get("partial"):
            entry["partial"] = True
        kept[source] = entry
    path.write_text(json.dumps(kept, sort_keys=True) + "\n")
    return kept


def ct_down(streaks, run):
    return {source: streaks[source] for source, why in run.ct if why is not None and streaks[source]["count"] >= CT_ALERT_AFTER}


def other_reads(source, run):
    """What the other CT sources read and parsed on the last run, by name. Which names check 1 enforced is its own verdict,
    since a name one source read is still not enforced when another answered for it with an entry that does not parse."""
    if not run.ct_hosts:
        read = [s for s, why in run.ct if why is None]
        return f"on the last of those runs {' and '.join(read)} could be read" if read else "on the last of those runs no other source could be read"
    names = list(dict.fromkeys(n for _, read, unread in run.ct_hosts for n in (*read, *unread)))
    others = [(s, read) for s, read, _ in run.ct_hosts if s != source and read]
    said = [f"{s} read {' and '.join(read)}" for s, read in others]
    if uncovered := [n for n in names if not any(n in read for _, read in others)]:
        said.append(f"no other source read {' or '.join(uncovered)}")
    return "on the last of those runs " + ", and ".join(said)


def compose_ct(down, run, run_url):
    lines, labels = [], []
    for source, kept in down.items():
        if kept.get("partial"):
            hosts = " and ".join(kept.get("hosts") or ["some of the door's names"])
            labels.append(f"{source} for some of the door's names ({hosts} missed at least once)")
            lines.append(f"{source} could not be read or parsed for at least one of the door's names on {kept['count']} door-watch runs in a row, since {kept['since']}, "
                         f"though it read some of them on some of those runs. The names it missed at least once are {hosts}. "
                         f"{source}'s coverage of the door was incomplete on those runs, not wholly unavailable, and a certificate for a name it missed that only {source} returns "
                         f"may have gone unseen until it reads every name again. Check 1's NOT ENFORCED lines in the run below say which names it could not judge. Its last error: {kept['why']}")
        else:
            labels.append(source)
            lines.append(f"{source} could not be read on {kept['count']} door-watch runs in a row, since {kept['since']}, and {other_reads(source, run)}. "
                         f"A certificate that only {source} returns goes unseen until it reads again. Check 1's NOT ENFORCED lines in the run below say which names it could not judge. "
                         f"Its last error: {kept['why']}")
    title = f"The inference door's watcher could not read {', '.join(labels)} on {CT_ALERT_AFTER} or more runs in a row"
    return Alert("door-watch-ct", title, tuple(down), "\n\n".join(lines) + f"\n\nThe last of those runs is {run_url}\n\n```\n{run.output}```\n")


def alert_for(kind, count, restored):
    if kind == "failed":
        return "failed"
    if not restored:
        return "lost"
    if kind != "passed" and count >= ALERT_AFTER:
        return kind
    return None


def restored_note(restored, restored_at, run_url, now):
    """(the restored run, with its page when run_url is a run's, and its age in minutes before this run); None when restored_at is no time."""
    try:
        age = int((now - datetime.fromisoformat(restored_at.replace("Z", "+00:00"))).total_seconds() // 60)
    except ValueError:
        return None
    where = f"run {restored}" + (f" ({run_url.rsplit('/', 1)[0]}/{restored})" if "/actions/runs/" in run_url else "")
    return where, age


def compose(alert, run, restored, run_url, restored_at="", now=None):
    label = "door-watch"
    saved = restored_note(restored, restored_at, run_url, now or datetime.now(timezone.utc)) if restored and restored_at else None
    stale = saved is not None and saved[1] > RUN_GAP_MINUTES
    origin = f" This run restored its state from {saved[0]}, saved {saved[1]} minutes before it started." if saved else ""
    hosts = " and ".join(run.hosts)
    of_hosts = f" for {hosts}" if hosts else ""
    match alert:
        case "failed":
            label = "door-watch-failed"
            title = f"The inference door's watcher failed a check{of_hosts}"
            failed = sorted(set(run.failed))
            what = f"failed {', '.join(f'check {n}' for n in failed) or 'a check'}"
            keys = (what + of_hosts,)
            if 1 in failed:
                what += f". A certificate for {' and '.join(run.certificate_hosts) or 'a name of the door'} whose key no verified record attests can be a rogue certificate: read check 1 first"
            if 6 in failed:
                what += ". Check 6 failing usually means /v1/attestation listed a boot that has no verified record of a key it held 2 hours after this watcher first saw it, or one from an image no record can admit. The FAIL lines below give the cause, which can also be a bad or stale --ack-boot, a clock behind the last run, or a live document that could not be read. A boot that died before it could log its record never will, and once its entry is in UNRECORDED-BOOTS.md, --ack-boot acknowledges it" + origin
            if not restored:
                what += f". It also {LOST}"
        case "unread":
            title = "The inference door's watcher could not read its evidence"
            keys = ("evidence unread",)
            what = "could not read its evidence on three runs in a row, so it checked nothing for about 15 minutes"
        case "unenforced":
            checks = ", ".join(f"check {n}" for n in run.unenforced)
            title = f"The inference door's watcher has not enforced {checks}{of_hosts}"
            keys = tuple(f"unenforced check {check}" + (f" for {host}" if host else "") for check, host in run.missed)
            what = f"left {checks} unenforced on three runs in a row, as its NOT ENFORCED lines say"
            if 6 in run.unenforced:
                what += f". Check 6 unenforced means the last state this watcher kept is more than {RUN_GAP_MINUTES} minutes older than this run, and a boot listed only between the two without a record cannot show{origin}"
                if stale:
                    what += f". The restored state's age explains it: a restore of an older run's state, such as when GitHub's lists lag, shows this way whatever the clock did. Check that the newest door-state artifact of the repository is that run's before looking at the clock"
                else:
                    what += ". Check that EventBridge's ClockEvery5Minutes starts the clock workflow, which dispatches this one"
        case "lost":
            title, what, keys = "The inference door's watcher lost its kept state", LOST, ("state lost",)
    return Alert(label, title, keys, f"check-door.py exited {run.code} and {what}, in {run_url}\n\n```\n{run.output}```\n")


def append(path, text):
    if path:
        with open(path, "a") as f:
            f.write(text)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--state", required=True, help="the directory check-door.py keeps its state in, where this keeps the streak")
    parser.add_argument("--alerts", action="store_true", help="decide an alert and fail a run that failed a check or could not read its evidence; without it no run alerts or fails")
    parser.add_argument("--restored", default="", help="where the state was restored from, such as the run that saved it; empty when no earlier run's state was found")
    parser.add_argument("--restored-at", default="", help="when the run named by --restored saved its state, as GitHub gives it, so an alert can say how old the restored state was")
    parser.add_argument("--run-url", default="", help="the run's URL, for the alert's body")
    parser.add_argument("--alert-body", required=True, help="the file to write the alert's body to")
    parser.add_argument("--ct-alert-body", required=True, help="the file to write the alert's body to when a CT source could not be read on CT_ALERT_AFTER or more runs in a row")
    parser.add_argument("--setup-code", type=int, default=0, help="the exit code of the setup before check-door.py; when not 0 check-door.py does not run and the run could not watch")
    parser.add_argument("--setup-log", help="the setup's output, which stands in for check-door.py's when the setup failed")
    parser.add_argument("command", nargs=argparse.REMAINDER, help="-- and then the check-door.py command")
    args = parser.parse_args(argv)
    command = args.command[1:] if args.command[:1] == ["--"] else args.command

    if args.setup_code:
        run = Run(args.setup_code, Path(args.setup_log).read_text(errors="replace") if args.setup_log else "", "unread")
    else:
        run = watch(command)
    print(run.output, end="", flush=True)
    state = Path(args.state)
    state.mkdir(parents=True, exist_ok=True)
    count = streak(state / "streak", run.kind)
    streaks = ct_streaks(state / "ct-streak", run.ct, datetime.now(timezone.utc), run.ct_hosts)
    unread = "".join(f" {source} could not be read or parsed for at least one of the door's names on {kept['count']} run(s) in a row"
                     + (f", missing {' and '.join(kept['hosts'])} at least once." if kept.get("partial") and kept.get("hosts") else ".") for source, kept in sorted(streaks.items()))
    append(os.environ.get("GITHUB_STEP_SUMMARY"), f"check-door.py exited {run.code}: {run.kind}, {count} run(s) in a row.{unread}\n\n```\n{run.output}```\n")
    if not args.alerts:
        return 0
    down = ct_down(streaks, run)
    if down:
        sent = compose_ct(down, run, args.run_url)
        Path(args.ct_alert_body).write_text(sent.body)
        append(os.environ.get("GITHUB_OUTPUT"), f"ct_alert={','.join(down)}\nct_title={sent.title}\n")
    if run.kind == "passed" and args.restored:
        append(os.environ.get("GITHUB_OUTPUT"), "resolved=true\n")
    if run.ct and all(why is None for _, why in run.ct):
        append(os.environ.get("GITHUB_OUTPUT"), "ct_resolved=true\n")
    alert = alert_for(run.kind, count, args.restored)
    if alert:
        sent = compose(alert, run, args.restored, args.run_url, args.restored_at)
        Path(args.alert_body).write_text(sent.body)
        append(os.environ.get("GITHUB_OUTPUT"), f"alert={alert}\nlabel={sent.label}\ntitle={sent.title}\nkeys={json.dumps(sent.keys)}\n")
    return 1 if run.kind in ("failed", "unread") else 0


if __name__ == "__main__":
    sys.exit(main())
