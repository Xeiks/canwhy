#!/bin/sh
# Compares canwhy with the CAN stacks of the Linux kernel: boots the kernel of Debian in QEMU inside a container and
# runs the Kernel* tests there, or those that match a GoogleTest filter given as an argument.
#
# One processor, because several of them may reorder the frames of a virtual interface. A long backlog, because the
# kernel drops frames when many transfers run at full speed.
set -eu
cd "$(dirname "$0")/.."
docker build -q -t canwhy-dev -f Dockerfile.dev . >/dev/null
docker build -q -t canwhy-kernel -f tests/Dockerfile.kernel . >/dev/null
exec docker run --rm --init -v "$PWD":/src:ro -e FILTER="${1:-Kernel*}" canwhy-kernel sh -euc '
    cmake -S . -B /build -G Ninja >/dev/null
    cmake --build /build --target canwhy_tests >/dev/null
    cat >/run-tests <<END
set -eu
modprobe -a vcan can-raw can-isotp can-j1939
echo 100000 >/proc/sys/net/core/netdev_max_backlog
for interface in vcan0 vcan1; do ip link add \$interface type vcan; ip link set \$interface mtu 16 up; done
/build/canwhy_tests --gtest_filter="$FILTER"
END
    vng --run "$(ls /boot/vmlinuz-*)" --user root --cpus 1 --memory 1G -- sh /run-tests | tee /result
    grep -q "PASSED" /result && ! grep -qE "FAILED|SKIPPED" /result'
