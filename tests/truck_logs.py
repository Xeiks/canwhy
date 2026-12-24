#!/usr/bin/env python3
"""Compares canwhy with an independent count on a recording of a real truck.

Usage: truck_logs.py CANWHY LOG

The log is any candump file. The README names the one that was used. This script knows only one thing about J1939, how a
broadcast is split into packets, and shares no code with canwhy.
"""

import json
import subprocess
import sys

ANNOUNCEMENT = "20"
PACKET_TIMEOUT_S = 0.75


def broken_broadcasts(log):
    """Returns the number of complete broadcasts and the lines where the broken ones were announced."""
    open_ones = {}  # sender -> [packets, received, line, time]
    complete, broken = 0, set()
    for line_number, line in enumerate(log, 1):
        time, _, frame = line.split()
        identifier, data = frame.split("#")
        if len(identifier) != 8:
            continue
        group, sender = identifier[2:6].upper(), identifier[6:].upper()
        now = float(time.strip("()"))
        if group == "ECFF" and data.startswith(ANNOUNCEMENT):
            if sender in open_ones:
                broken.add(open_ones[sender][2])
            open_ones[sender] = [int(data[6:8], 16), 0, line_number, now]
        elif group == "EBFF" and sender in open_ones:
            packets, received, announced, last = open_ones.pop(sender)
            if int(data[:2], 16) != received + 1 or now - last > PACKET_TIMEOUT_S:
                broken.add(announced)
            elif received + 1 == packets:
                complete += 1
            else:
                open_ones[sender] = [packets, received + 1, announced, now]
    broken.update(announced for _, _, announced, _ in open_ones.values())
    return complete, broken


def reported_broadcasts(canwhy, path):
    """Returns the lines of the broken broadcasts that canwhy reports, and its summary."""
    output = subprocess.run([canwhy, "--json", path], stdout=subprocess.PIPE, text=True).stdout
    records = [json.loads(line) for line in output.splitlines()]
    broadcasts = {
        record["frames"][0]["line"]
        for record in records
        if record["type"] == "finding" and record["kind"].startswith("j1939-") and "everybody" in record["conversation"]
    }
    return broadcasts, records[-1]


def main():
    canwhy, path = sys.argv[1:]
    with open(path, encoding="ascii") as log:
        complete, broken = broken_broadcasts(log)
    reported, summary = reported_broadcasts(canwhy, path)
    print(f"{summary['dataFrames']} frames, {complete} complete broadcasts")
    print(f"broken broadcasts: {len(broken)} counted here, {len(reported)} reported by canwhy")
    for line in sorted(broken ^ reported):
        print(f"line {line}: only {'counted here' if line in broken else 'reported by canwhy'}")
    return int(broken != reported)


if __name__ == "__main__":
    sys.exit(main())
