#!/bin/sh
# Peer for the virtio-console pipe chardev.
#
# The guest posts a receive buffer before it transmits, so once its transmit
# line appears on the host side a receive buffer is guaranteed to be waiting.
# Feeding the line only after that point makes the boot test deterministic
# instead of racing the guest's queue setup.
#
# Usage: virtio-console-peer.sh OUT_FIFO IN_FIFO [echo|-] [LOG]
#   OUT_FIFO  guest -> host side of the pipe
#   IN_FIFO   host -> guest side of the pipe
#   echo      copy guest output to stdout (used by `make run`)
#   LOG       also append guest output to a regular file (used by `make test`)
set -eu

out=$1
in=$2
echo=${3:-}
log=${4:-}

# QEMU creates both FIFOs. Wait briefly so a slow start does not turn into an
# immediate failure.
i=0
while [ ! -e "$out" ] && [ "$i" -lt 1000 ]; do
    i=$((i + 1))
    sleep 0.01
done
[ -e "$out" ] || exit 1
i=0
while [ ! -e "$in" ] && [ "$i" -lt 1000 ]; do
    i=$((i + 1))
    sleep 0.01
done
[ -e "$in" ] || exit 1

# Open the read side read-only and the write side write-only. A read returns
# EOF when QEMU closes the pipe, so this process exits with the machine.
exec 3<"$out"
exec 4>"$in"

fed=0
while IFS= read -r line <&3; do
    [ "$echo" = echo ] && printf '%s\n' "$line"
    [ -n "$log" ] && printf '%s\n' "$line" >>"$log"
    case "$line" in
        *"hello from virtio console"*)
            if [ "$fed" -eq 0 ]; then
                printf 'XERO-CONSOLE-RX\n' >&4
                fed=1
            fi
            ;;
    esac
done
