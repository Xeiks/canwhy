#!/usr/bin/env python3
"""Measures how fast canwhy reads a large log and how much memory it needs.

    ./dev.sh python3 bench/throughput.py build/canwhy [GIGABYTES]

The log is synthetic: 29-bit and 11-bit frames that nothing listens to, and in every hundred frames a diagnostic
request with a long answer and a part of a J1939 broadcast. It is written to a temporary file and deleted afterwards.
"""

import os
import statistics
import subprocess
import sys
import tempfile
import time

RUNS = 5
CYCLIC = [f"{0x0CF00000 + i * 0x101:08X}#{i:02X}7D7D401F00FFFF" for i in range(60)]
CYCLIC += [f"{0x100 + i:03X}#{i:02X}00001A2B000000" for i in range(23)]
DIAGNOSTIC = ["7E0#0322F19000000000", "7E8#103262F190000102", "7E0#300000CCCCCCCCCC"]
DIAGNOSTIC += [f"7E8#2{i}00000000000000" for i in range(1, 8)]
BROADCAST = ["1CECFF21#20270006FFE3FE00"] + [f"1CEBFF21#0{i}11223344556677" for i in range(1, 7)]
CYCLE = CYCLIC[:40] + DIAGNOSTIC + CYCLIC[40:] + BROADCAST
MICROSECONDS_PER_FRAME = 250  # a busy bus at 500 kbit/s


def write_log(path, size):
    """Returns the number of frames written."""
    now = 1_700_000_000_000_000
    written = frames = 0
    with open(path, "w") as log:
        while written < size:
            lines = []
            for frame in CYCLE:
                now += MICROSECONDS_PER_FRAME
                lines.append(f"({now // 1_000_000}.{now % 1_000_000:06}) can0 {frame}\n")
            written += log.write("".join(lines))
            frames += len(CYCLE)
    return frames


def run(binary, path):
    """Returns the seconds and the peak memory in MiB."""
    start = time.monotonic()
    process = subprocess.Popen([binary, path], stdout=subprocess.PIPE)
    output = process.stdout.read()
    _, status, usage = os.wait4(process.pid, 0)
    if status != 0:
        sys.exit(f"canwhy found problems in a healthy log:\n{output.decode()}")
    return time.monotonic() - start, usage.ru_maxrss / 1024


def main():
    binary = sys.argv[1]
    gigabytes = float(sys.argv[2]) if len(sys.argv) > 2 else 1.0
    for size in (gigabytes * 1e7, gigabytes * 1e9):
        with tempfile.NamedTemporaryFile(suffix=".log") as log:
            frames = write_log(log.name, size)
            results = [run(binary, log.name) for _ in range(RUNS)]
            seconds = statistics.median(result[0] for result in results)
            print(
                f"{size / 1e6:.0f} MB, {frames / 1e6:.2f} million frames: median {seconds:.2f} s of {RUNS} runs, "
                f"{size / 1e6 / seconds:.0f} MB/s, {frames / 1e6 / seconds:.1f} million frames/s, "
                f"peak memory {max(result[1] for result in results):.1f} MiB"
            )


if __name__ == "__main__":
    main()
