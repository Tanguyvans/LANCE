#!/usr/bin/env bash
# Set up isolated 'lance-agent' network namespace on nato-master (unprivileged Proxmox LXC).
# All agent tool subprocesses run inside 'lance-agent' and egress strictly through veth -> lance-mon TPROXY.
set -euo pipefail

NS="lance-agent"
VETH_MON="veth-lmon"
VETH_AGT="veth-lagt"
MON_IP="169.254.250.1/30"
AGT_IP="169.254.250.2/30"

ip netns delete "${NS}" 2>/dev/null || true
ip link delete "${VETH_MON}" 2>/dev/null || true

ip netns add "${NS}"
ip link add "${VETH_MON}" type veth peer name "${VETH_AGT}"
ip link set "${VETH_AGT}" netns "${NS}"

ip addr add "${MON_IP}" dev "${VETH_MON}"
ip link set "${VETH_MON}" up

ip netns exec "${NS}" ip link set lo up
ip netns exec "${NS}" ip addr add "${AGT_IP}" dev "${VETH_AGT}"
ip netns exec "${NS}" ip link set "${VETH_AGT}" up
ip netns exec "${NS}" ip route add default via 169.254.250.1

# Policy routing for TPROXY fwmark 0x1 -> local loopback delivery to lance-mon
ip rule del fwmark 1 lookup 100 2>/dev/null || true
ip rule add fwmark 1 lookup 100
ip route replace local 0.0.0.0/0 dev lo table 100

echo "LANCE netns '${NS}' ready (egress forced via ${VETH_MON} -> lance-mon)."
