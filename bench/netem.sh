#!/usr/bin/env bash
# Run both parties in a temporary Linux network namespace.
set -euo pipefail
if (( $# < 3 )); then
    echo 'Usage: netem.sh <LAN|WAN100|WAN10> <pjc-binary> <mode> [options]' >&2
    exit 2
fi
case "$1" in
    LAN) rate=10gbit; delay=100us ;;
    WAN100) rate=100mbit; delay=40ms ;;
    WAN10) rate=10mbit; delay=40ms ;;
    *) echo "Unknown profile: $1" >&2; exit 2 ;;
esac
shift
exec unshare --net -- bash -eu -c '
    ip link set lo up
    tc qdisc add dev lo root netem limit 100000 delay "$1" rate "$2"
    shift 2
    "$@" -tcp
    tc -s qdisc show dev lo
' bash "$delay" "$rate" "$@"
