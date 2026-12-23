"""Command line for portwatch."""

import argparse
import asyncio
import ipaddress
import json
import os
import sqlite3
import sys
import time

from . import __version__, scanner, targets
from .store import Entry, Store, compare, default_db_path

RESET, BOLD, DIM = "\033[0m", "\033[1m", "\033[2m"
GREEN, YELLOW, RED, CYAN = "\033[32m", "\033[33m", "\033[31m", "\033[36m"


class Painter:
    def __init__(self, enabled):
        self.enabled = enabled

    def __call__(self, text, style):
        return f"{style}{text}{RESET}" if self.enabled else text


def colors_enabled(mode, stream):
    if mode != "auto":
        return mode == "always"
    if os.environ.get("NO_COLOR"):
        return False
    return stream.isatty()


def err(message):
    print(f"portwatch: {message}", file=sys.stderr)


# --------------------------------------------------------------------------
# picking a target when none was given
# --------------------------------------------------------------------------

def choose_target(ask=input, out=sys.stderr):
    options = []
    for ip in targets.local_ips():
        network = ipaddress.ip_network(f"{ip}/24", strict=False)
        options.append((ip, "this machine"))
        # two addresses can sit on the same network, list it once
        entry = (str(network), "everything on this network")
        if entry not in options:
            options.append(entry)
    options.append(("127.0.0.1", "localhost"))

    print("Which address do you want to scan?\n", file=out)
    for number, (address, note) in enumerate(options, start=1):
        print(f"  {number}) {address:<18} {note}", file=out)
    print("\nPick a number, or type any IP, range or network.", file=out)

    answer = ask("> ").strip()
    if answer.isdigit() and 1 <= int(answer) <= len(options):
        return options[int(answer) - 1][0]
    return answer


# --------------------------------------------------------------------------
# output
# --------------------------------------------------------------------------

def show_results(found, paint):
    lines = []
    for host in sorted(found, key=ipaddress.ip_address):
        lines.append(paint(host, BOLD))
        for hit in found[host]:
            lines.append(
                f"  {hit.port:>5}/tcp  {paint((hit.service or 'unknown').ljust(14), GREEN)}"
                f"{paint(hit.detail, DIM)}"
            )
        lines.append("")
    return "\n".join(lines)


def _entry_line(sign, color, entry, paint):
    where = f"{entry.host}:{entry.port}/tcp"
    return (
        f"  {paint(sign, color)} {where:<24}{(entry.service or 'unknown'):<14}"
        f"{paint(entry.detail, DIM)}"
    )


def show_changes(changes, since, paint):
    when = since.astimezone().strftime("%Y-%m-%d %H:%M")
    if not changes:
        return paint(f"No changes since the scan on {when}.", DIM)
    lines = [paint(f"Changes since the scan on {when}", BOLD)]
    lines += [_entry_line("+", GREEN, entry, paint) for entry in changes.opened]
    lines += [_entry_line("-", RED, entry, paint) for entry in changes.closed]
    for before, after in changes.changed:
        lines.append(_entry_line("~", YELLOW, after, paint))
        lines.append(paint(f"      was: {before.service} {before.detail}".rstrip(), DIM))
    return "\n".join(lines)


def changes_to_dict(changes):
    return {
        "opened": [entry._asdict() for entry in changes.opened],
        "closed": [entry._asdict() for entry in changes.closed],
        "changed": [{"before": b._asdict(), "after": a._asdict()} for b, a in changes.changed],
    }


# --------------------------------------------------------------------------
# commands
# --------------------------------------------------------------------------

def run_scan(args, paint):
    target = args.target
    if not target:
        if not sys.stdin.isatty():
            err("no target given (try: portwatch scan 192.168.1.10)")
            return 2
        try:
            target = choose_target()
        except (EOFError, KeyboardInterrupt):
            print(file=sys.stderr)
            err("no target chosen")
            return 130

    try:
        hosts = targets.expand(target, args.allow_public)
        ports = targets.parse_ports(args.ports)
    except targets.TargetError as error:
        err(error)
        return 2

    show_progress = sys.stderr.isatty() and not args.json

    def progress(done, total):
        if show_progress:
            print(f"\r  scanning... {done}/{total}", end="", file=sys.stderr, flush=True)

    started = time.monotonic()
    try:
        found = asyncio.run(
            scanner.scan(hosts, ports, args.timeout, args.concurrency, progress)
        )
    except KeyboardInterrupt:
        err("interrupted, nothing was saved")
        return 130
    elapsed = time.monotonic() - started
    if show_progress:
        print("\r" + " " * 40 + "\r", end="", file=sys.stderr)

    target = target.strip()
    changes, previous = None, None
    if not args.no_save:
        store = Store(args.db)
        previous = store.latest(target, args.ports)
        store.save(target, args.ports, len(hosts), found)
        if previous:
            changes = compare(store.entries(previous.id), _as_entries(found))
        store.close()

    if args.json:
        print(json.dumps({
            "target": target,
            "ports": args.ports,
            "hosts_scanned": len(hosts),
            "open": [
                {"host": host, "port": hit.port, "service": hit.service, "detail": hit.detail}
                for host, hits in found.items() for hit in hits
            ],
            "changes": changes_to_dict(changes) if changes is not None else None,
        }, indent=2))
    else:
        open_count = sum(len(hits) for hits in found.values())
        print(paint(f"Portwatch  {target}", BOLD))
        print(f"  {paint('Ports', DIM)}   {len(ports)} ({args.ports})")
        print(f"  {paint('Hosts', DIM)}   {len(hosts)} scanned, {len(found)} with open ports")
        print(f"  {paint('Open', DIM)}    {open_count} ports in {elapsed:.1f}s\n")
        print(show_results(found, paint) if found else "Nothing is listening.\n")
        if previous:
            print(show_changes(changes, previous.started, paint))
        elif not args.no_save:
            print(paint("First scan of this target, nothing to compare with yet.", DIM))

    return 1 if (args.fail_on_change and changes) else 0


def _as_entries(found):
    return {
        (host, hit.port): Entry(host, hit.port, hit.service or "", hit.detail)
        for host, hits in found.items() for hit in hits
    }


def run_diff(args, paint):
    store = Store(args.db)
    try:
        target = args.target
        if not target:
            recent = store.history(1)
            if not recent:
                err("no saved scans yet, run `portwatch scan` first")
                return 2
            target = recent[0].target

        newest = store.latest(target)
        if newest is None:
            err(f"no saved scans for {target!r}")
            return 2
        before = store.latest(target, newest.ports, before=newest.id)
        if before is None:
            err(f"only one scan of {target!r} with ports {newest.ports!r}, scan again to compare")
            return 2

        changes = compare(store.entries(before.id), store.entries(newest.id))
    finally:
        store.close()

    if args.json:
        print(json.dumps(changes_to_dict(changes), indent=2))
    else:
        print(show_changes(changes, before.started, paint))
    return 1 if changes else 0


def run_history(args, paint):
    store = Store(args.db)
    scans = store.history(args.limit)
    store.close()
    if not scans:
        print("No saved scans.")
        return 0
    for scan in scans:
        when = scan.started.astimezone().strftime("%Y-%m-%d %H:%M")
        print(
            f"{paint('#' + str(scan.id), BOLD):<14}{when}  {scan.target:<20} "
            f"{scan.ports:<10} {scan.open_count} open"
        )
    return 0


# --------------------------------------------------------------------------
# arguments
# --------------------------------------------------------------------------

def _positive(kind):
    def parse(text):
        try:
            value = kind(text)
        except ValueError:
            raise argparse.ArgumentTypeError(f"{text!r} is not a number") from None
        if value <= 0:
            raise argparse.ArgumentTypeError("must be more than 0")
        return value
    return parse


def build_parser():
    parser = argparse.ArgumentParser(
        prog="portwatch",
        description="Scan your own network for open ports and see what changed since last time.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--db", default=default_db_path(), metavar="FILE",
                        help="where scans are saved (default: %(default)s)")
    common.add_argument("--color", choices=("auto", "always", "never"), default="auto")

    sub = parser.add_subparsers(dest="command", required=True, metavar="command")

    scan = sub.add_parser("scan", parents=[common], help="scan a host or a network")
    scan.add_argument("target", nargs="?",
                      help="IP, hostname, network (192.168.1.0/24) or range (192.168.1.10-50); "
                           "leave it out to pick from a list")
    scan.add_argument("-p", "--ports", default="top100", metavar="PORTS",
                      help="22,80 / 1-1024 / top100 / all (default: top100)")
    scan.add_argument("-t", "--timeout", type=_positive(float), default=1.0, metavar="SEC",
                      help="seconds to wait for each port (default: 1)")
    scan.add_argument("-c", "--concurrency", type=_positive(int), default=300, metavar="N",
                      help="connections at the same time (default: 300)")
    scan.add_argument("--allow-public", action="store_true",
                      help="allow addresses that are not on a private network")
    scan.add_argument("--no-save", action="store_true", help="don't save this scan")
    scan.add_argument("--fail-on-change", action="store_true",
                      help="exit with 1 if something changed since the last scan")
    scan.add_argument("--json", action="store_true")

    diff = sub.add_parser("diff", parents=[common],
                          help="compare the last two saved scans of a target")
    diff.add_argument("target", nargs="?", help="default: the target you scanned last")
    diff.add_argument("--json", action="store_true")

    history = sub.add_parser("history", parents=[common], help="list saved scans")
    history.add_argument("-n", "--limit", type=_positive(int), default=20, metavar="N")
    return parser


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass

    args = build_parser().parse_args(argv)
    paint = Painter(colors_enabled(args.color, sys.stdout))
    if paint.enabled and os.name == "nt":
        os.system("")  # switches on ANSI colors in the Windows console

    handler = {"scan": run_scan, "diff": run_diff, "history": run_history}[args.command]
    try:
        return handler(args, paint)
    except (sqlite3.Error, OSError) as error:
        err(f"can't use the database {args.db!r}: {error}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
