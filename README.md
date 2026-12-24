# canwhy

Explains what went wrong in a recorded CAN bus log. It reads what candump writes, rebuilds the ISO-TP, UDS and J1939
conversations in it, and names each fault with its time, the frames involved and an explanation in plain words.

```console
$ canwhy examples/diagnostics.log
1700000000.240018  can0  7E0 -> 7E8  uds-negative-response
    The ECU refused WriteDataByIdentifier (0x2E) with code 0x33: the ECU is locked, security access has to come first.
    line 14  1700000000.222415  7E0  22 30 30 30 30 30 30 32
    line 15  1700000000.240018  7E8  03 7F 2E 33 AA AA AA AA

1700000000.325102  can0  7E8 -> 7E0  isotp-wrong-sequence
    Consecutive frame 2 was expected, 3 came: at least 1 missing. The receiver drops the whole message.
    line 18  1700000000.322950  7E8  10 1B 62 F1 A2 01 02 03
    line 20  1700000000.324001  7E8  21 04 05 06 07 08 09 10
    line 21  1700000000.325102  7E8  23 18 19 20 21 22 23 24

1700000005.020770  can0  7E0 -> 7E8  uds-no-answer-after-pending
    The ECU answered RoutineControl (0x31) with "response pending" (code 0x78), but the real answer did not come within 5000 ms. The ECU is stuck, has restarted, or needs longer than the default limit.
    line 23  1700000000.510420  7E0  04 31 01 FF 00 CC CC CC
    line 27  1700000005.020770  7E8  03 7F 31 78 AA AA AA AA

1700000012.100366  can0  7E1 -> 7E9  isotp-no-flow-control
    7E9 did not answer with flow control within 1000 ms, after 6 of 20 bytes. The receiver is absent, busy or listens to another identifier.
    line 31  1700000012.100366  7E1  10 14 2E F1 90 54 45 53

32 frames, 4 problems, 0 notes
```

Decoders show what the frames say. This one looks for what is missing: the answer that never came, the frame that was
lost, the sender that did not wait.

## Usage

```sh
candump -l can0                       # record, writes candump-DATE.log
canwhy candump-DATE.log
canwhy --isotp 6F1:612 trace.log      # also follow ISO-TP between these two identifiers
canwhy --json trace.log               # one JSON object per line, the last one is a summary
```

It reads the log file format of candump (`-l`, `-L`) and the console format, with or without absolute timestamps. The
exit status is 0 if nothing is wrong, 1 if there are problems and 2 if the log could not be read.

## What it finds

| Finding | When |
|---|---|
| `isotp-no-flow-control` | A receiver does not answer a first frame or a finished block, or the sender does not wait for it |
| `isotp-wrong-sequence` | A consecutive frame is missing or came twice |
| `isotp-consecutive-timeout` | The sender stops in the middle of a message |
| `isotp-block-size-ignored`, `isotp-stmin-ignored` | The sender is faster than the receiver allowed |
| `isotp-interrupted`, `isotp-overflow` | A new message cuts off the one before, or the receiver has no room |
| `uds-no-answer`, `uds-no-answer-after-pending` | A request is not answered, or only with "response pending" |
| `uds-negative-response` | The ECU refuses, with the meaning of the code |
| `j1939-missing-packet`, `j1939-repeated-packet` | The packets of a transport message are not in order |
| `j1939-timeout`, `j1939-aborted`, `j1939-replaced` | A transfer stops, is aborted with a reason, or is cut off by a new one |
| `j1939-address-conflict` | Two nodes claim the same address |
| `j1939-trouble-codes` (note) | The active trouble codes (DM1) of a node have changed |
| `recording-ends` (note) | The log is over before a transfer or a request can be judged |

Notes do not change the exit status.

## How it works

```mermaid
flowchart LR
    log[candump log] --> parser[line parser]
    parser --> bus[one bus per interface]
    bus --> isotp[ISO-TP] --> uds[UDS]
    bus --> transport[J1939 transport] --> dm1[DM1]
    bus --> claims[address claims]
    isotp & uds & transport & claims & dm1 --> report[findings: text or JSON]
```

The protocols are state machines without input or output. They get the time from the log and never look at a clock, so a
test is a few lines of a log and the same log always gives the same findings. Findings are printed as soon as they are
certain, which for a timeout is when a later frame shows that the time is over.

Memory depends on the number of open conversations and not on the length of the log. Lines that make no sense are
counted and reported, they do not stop the analysis.

One fault gives one finding where possible. After a lost ISO-TP frame, for example, the rest of that message is ignored
as the real receiver would do.

## How it is checked

**Against the Linux kernel.** Linux has its own ISO-TP and J1939 stacks, written by other people. `tests/kernel.sh`
lets them send random messages to each other over virtual CAN interfaces, records the bus with candump and compares:

| What the kernel does | What is compared | Result of the last run |
|---|---|---|
| 500 ISO-TP messages of 1 to 8000 bytes with random block sizes and separation times | Every byte, and no findings | all equal |
| 60 ISO-TP messages through a gateway that drops, repeats or delays one frame | The error of the kernel's receiver with the finding | all agree |
| 160 J1939 broadcasts and 320 messages between two nodes, 16 senders at the same time | Every byte, and no findings | all equal |
| Messages that nobody receives or that are too long | The error or abort of the kernel with the finding | all agree |

Kernels for containers often lack these stacks. The one of OrbStack has virtual interfaces but neither `CAN_ISOTP` nor
`CAN_J1939`, so the script boots the stock kernel of Debian in QEMU, inside a container. It takes about four minutes.
In an ordinary test run these tests are skipped.

**On real trucks.** Colorado State University publishes
[recordings of heavy vehicles](https://www.engr.colostate.edu/~jdaily/J1939/candata.html). The longest is a four day trip
of a 2014 Kenworth T270 with 37,754,838 frames, which takes about 8 seconds. `tests/truck_logs.py` counts the broken
broadcasts in it with a few lines of Python that share nothing with canwhy: 70 of 60,210. canwhy reports the same 70 and
no others. A drive of the same truck with 9.9 million frames and one of a Kenworth T660 have no broken broadcast, and
canwhy finds no problem in them.

The recording of that truck being started has one, and it shows what the tool is for:

```console
1594703782.655277  can1  0x0B -> everybody, PGN 65259 (0xFEEB)  j1939-timeout
    0x0B did not send packet 3 of 4 within 750 ms. The message is lost.
```

0x0B is the brake controller. The log shows that 60 ms later it stops sending anything, together with the transmission
and a third unit, for almost a minute, while the engine speed is zero. Most likely the ignition was switched off in the
middle of the message.

**By fuzzing.** `fuzz/log_fuzz.cpp` feeds any bytes to the whole program, `fuzz/frames_fuzz.cpp` feeds valid frames to the
protocols. The last run, ten minutes for each target under AddressSanitizer and UBSan, made 1.3 and 3.8 million attempts
and found nothing.

**By mutation.** 52 important lines were broken one at a time: timeouts, sequence checks, bit masks, the exit status.
The tests noticed 51 of them. The one they missed has a better test now.

**By ordinary tests**, with GCC and Clang, under AddressSanitizer and UBSan, on x86-64 and arm64:

```sh
./dev.sh sh -c 'cmake -S . -B build -G Ninja && cmake --build build && ctest --test-dir build'
```

## Speed

A synthetic log of 1 GB with 20 million frames, about 85 minutes of a busy 500 kbit/s bus, takes 2.0 seconds: 500 MB/s
or 10 million frames per second on one core. Peak memory is 12 MiB, the same as for a log of 10 MB. Median of 5 runs of
`bench/throughput.py` with the file in the page cache, OrbStack VM on an Apple M4 Pro, Linux 7.2, GCC 14.

## What it does not do

- CAN FD, remote and error frames are counted and skipped. So are extended and mixed ISO-TP addressing and the J1939
  extended transport protocol for more than 1785 bytes.
- It knows the usual diagnostic identifiers: 7E0 to 7EF, 7DF, 18DAxxxx and 18DBxxxx. Others need `--isotp`.
- Every other 29-bit identifier is taken as J1939. On a bus that uses them for something else, ignore those findings.
- A broadcast announcement sent to a single address is not standard and is ignored. The Kenworth above has 32 of them.
- It uses the default timeouts. A UDS request counts as unanswered after 1 second and after 5 seconds of "response
  pending"; limits that an ECU announces in its session response are not read.
- It sees what the recorder saw. A frame that the adapter dropped looks like a frame that was never sent.
- Timing is as good as the timestamps. Without them only the order is checked, and the relative timestamps of
  `candump -td` are not supported.
- Trouble codes are shown as numbers (SPN and FMI). Their names are in the J1939 digital annex, which is not free.

## Building

A C++20 compiler, CMake, GoogleTest and nlohmann-json:

```sh
cmake -S . -B build -G Ninja && cmake --build build
```

`./dev.sh COMMAND` runs a command in a container that has all of them.

The protocol details come from public sources: the documentation and source of the Linux kernel, can-utils and
Wikipedia. The logs in `examples` are made up.

## License

MIT
