"""Command line: `demo` writes the fictional Litware Engineering data to sample_data/ and builds the outputs; `review`
runs on your own files."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import report, simulate
from .checks import pl, review, summary
from .model import load

OUTPUTS = ("report.html", "linux-ad-pack.md", "hosts-review.csv", "sudo-groups.csv", "ad-orphans.csv", "findings.csv", "actions.csv")


def run(data: Path, out: Path, title: str | None = None) -> dict:
    d = load(data)
    rv = review(d)
    title = title or f"{d.settings.organisation} · Linux AD integration health"
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.html").write_text(report.render_html(d, rv, title), encoding="utf-8")
    (out / "linux-ad-pack.md").write_text(report.pack_md(d, rv, title), encoding="utf-8")
    report.write_csv(out / "hosts-review.csv", rv.hosts, ["host", "role", "os", "site", "owner", "realm", "joined", "trust", "kvno", "ad_kvno", "sssd",
                                                          "offset", "time_source", "login_policy", "sudo_groups", "status", "findings"])
    report.write_csv(out / "sudo-groups.csv", rv.sudo, ["group", "hosts", "members", "stale", "status", "host_names"])
    report.write_csv(out / "ad-orphans.csv", rv.orphans, ["name", "os", "enabled", "last_logon", "days", "ou", "finding"])
    report.write_findings(rv, out / "findings.csv")
    report.write_actions(rv, out / "actions.csv")
    return summary(d, rv)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="linuxad", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    dm = sub.add_parser("demo", help="write the fictional data to sample_data/ and build the outputs")
    dm.add_argument("--data", type=Path, default=Path("sample_data"))
    dm.add_argument("--out", type=Path, default=Path("output"))
    rv = sub.add_parser("review", help="build the outputs from your own files")
    rv.add_argument("data", type=Path, help="folder with hosts.csv, hostcheck.csv and optionally adcomputers.csv, adgroups.csv and adusers.csv")
    rv.add_argument("--out", type=Path, default=Path("output"))
    rv.add_argument("--title", help="title of the report and the pack")
    a = p.parse_args(argv)
    try:
        if a.cmd == "demo":
            simulate.write(a.data)
            sm = run(a.data, a.out)
        else:
            sm = run(a.data, a.out, a.title)
    except (FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"{sm['status']}: domain logins work on {sm['score']} % of Linux hosts ({sm['ok']} of {sm['hosts']}), {sm['broken']} broken, "
          f"{sm['attention']} need attention, {pl(sm['orphans'], 'AD object')} with no host, {sm['red']} red and {sm['amber']} amber findings, "
          f"{pl(sm['decisions'], 'decision')}")
    print(f"outputs in {a.out}/: {', '.join(OUTPUTS)}")
    return 0
