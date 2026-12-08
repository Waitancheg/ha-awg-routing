#!/bin/bash
# Netns proof: a /32 tunnel address does not answer other peers until the
# peer subnet is routed via awg0. A main-table route is not enough when an
# exit-node rule (Tailscale "lookup 52") sits in front of the main table.
set -euo pipefail

if [[ $(id -u) -ne 0 ]]; then
  exec sudo -E bash "$0" "$@"
fi

ROOT=$(cd "$(dirname "$0")/.." && pwd)
HA=awg-peer-ha-$$
PEERNS=awg-peer-ns-$$
rm -f /tmp/awg-peer-py.pid

cleanup() {
  rc=$?
  if [[ -f /tmp/awg-peer-py.pid ]]; then
    kill "$(cat /tmp/awg-peer-py.pid)" 2>/dev/null || true
    rm -f /tmp/awg-peer-py.pid
  fi
  ip netns del "$HA" 2>/dev/null || true
  ip netns del "$PEERNS" 2>/dev/null || true
  ip link del lpe 2>/dev/null || true
  ip link del tsp 2>/dev/null || true
  exit "$rc"
}
trap cleanup EXIT

ip netns add "$HA"
ip netns add "$PEERNS"
ip link add awg0 type veth peer name vpeer
ip link set awg0 netns "$HA"
ip link set vpeer netns "$PEERNS"
ip link add lte type veth peer name lpe
ip link set lte netns "$HA"
ip link set lpe netns "$HA"
ip link add ts0 type veth peer name tsp
ip link set ts0 netns "$HA"
ip link set tsp netns "$HA"

ip netns exec "$PEERNS" ip link set lo up
ip netns exec "$PEERNS" ip link set vpeer up
ip netns exec "$PEERNS" ip addr add 10.9.9.1/24 dev vpeer

ip netns exec "$HA" env ROOT="$ROOT" PEERNS="$PEERNS" bash -s <<'EOS'
set -euo pipefail
# shellcheck disable=SC1091
source "${ROOT}/rootfs/usr/lib/awg/lib.sh"

fail() { printf 'FAIL %s\n' "$*" >&2; exit 1; }
want() {
  local got=$1 needle=$2
  [[ $got == *"$needle"* ]] || fail "expected '${needle}' in: ${got}"
}
notwant() {
  local got=$1 needle=$2
  [[ $got != *"$needle"* ]] || fail "did not expect '${needle}' in: ${got}"
}

ip link set lo up
ip link set awg0 up
ip link set lte up
ip link set lpe up
ip link set ts0 up
ip addr add 10.9.9.5/32 dev awg0
ip addr add 192.0.2.10/24 dev lte
ip addr add 192.0.2.1/24 dev lpe
ip route add default via 192.0.2.1 dev lte
ip addr add 192.0.2.2/32 dev ts0
want "$(ip route get 10.9.9.1)" "dev lte"
# Tailscale exit node: table 52 is consulted before main, so a /24 in the main
# table never wins. That is why the peer route is its own rule at priority 5150.
ip route replace default dev ts0 table 52
ip rule add from all lookup 52 priority 5250
ip rule add from all lookup main suppress_prefixlength 0 priority 5270
ip route replace 10.9.9.0/24 dev awg0 src 10.9.9.5
want "$(ip route get 10.9.9.1)" "dev ts0 table 52"
ip route del 10.9.9.0/24 dev awg0
if ip netns exec "$PEERNS" ping -c 1 -W 1 10.9.9.5; then
  fail "ping answered before the peer route existed"
fi

# A foreign rule at our priority must survive cleanup.
ip rule add to 203.0.113.50 lookup main priority 5150
delete_our_rule "$AWG_PEER_RULE_PRIO" "lookup ${AWG_PEER_TABLE}"
ip rule show priority 5150 | grep -q '203.0.113.50'
ip rule del priority 5150

AWG_RUN_DIR=$(mktemp -d)
AWG_ADDRESS=10.9.9.5/32
AWG_ADDR_HOST=10.9.9.5
AWG_MSS=1240
ENDPOINT_IP=203.0.113.10
PEER_SUBNET=10.9.9.0/24
opt_strict=true
opt_route_timeout=86400
EXCLUDES=()
CIDRS=()

nft_up
rules_up
# Interface is already up; rules_up ran ensure before the address in production,
# so install the device route the way awg-tun does after addr replace.
ensure_peer_route
ensure_peer_route
[[ $(ip rule show priority 5150 | wc -l) -eq 1 ]]

want "$(ip route get 10.9.9.1)" "dev awg0 table 51821 src 10.9.9.5"
want "$(ip route get 10.9.9.4)" "dev awg0 table 51821"
want "$(ip route get 10.9.9.5)" "table local"
want "$(ip route get 203.0.113.10)" "dev lte"
notwant "$(ip route get 1.1.1.1)" "dev awg0"
want "$(ip route get 1.1.1.1)" "dev ts0"
if ip route get 203.0.113.50 mark 0x77 >/dev/null 2>&1; then
  fail "marked non-peer destination was not blackholed"
fi
if ip route get 10.9.9.4 mark 0x77 >/dev/null 2>&1; then
  fail "marked peer destination left table 51820"
fi

set_route up
want "$(ip route get 8.8.8.8 mark 0x77)" "dev awg0 table 51820"
notwant "$(ip route get 8.8.8.8)" "dev awg0"
want "$(ip route get 10.9.9.4)" "dev awg0 table 51821"
set_route down
want "$(ip route get 10.9.9.4)" "dev awg0 table 51821"

ip route del 10.9.9.0/24 dev awg0 table 51821
if ip route get 10.9.9.1 >/dev/null 2>&1; then
  fail "peer lookup fell through after the device route was removed"
fi
ensure_peer_route
want "$(ip route get 10.9.9.1)" "dev awg0"

ENDPOINT_IP=10.9.9.1
ensure_endpoint_rule
want "$(ip route get 10.9.9.1)" "dev lte"
want "$(ip route get 10.9.9.4)" "dev awg0"
ENDPOINT_IP=203.0.113.10
ensure_endpoint_rule
want "$(ip route get 10.9.9.1)" "dev awg0"
want "$(ip route get 203.0.113.10)" "dev lte"

sysctl -w net.ipv4.conf.all.rp_filter=1 >/dev/null
sysctl -w net.ipv4.conf.awg0.rp_filter=1 >/dev/null
sysctl -w net.ipv4.conf.all.src_valid_mark=1 >/dev/null
nft list chain inet awg_pbr srcnat | grep -q 'oifname "awg0" ct state new,untracked ip saddr != 10.9.9.5 masquerade'
nft list set inet awg_pbr cidrs_v4 | grep -q '10.9.9.0/24' && fail "peer subnet was added to cidrs"

ip netns exec "$PEERNS" ping -c 1 -W 2 10.9.9.5
ping -c 1 -W 2 10.9.9.1
ping -c 1 -W 2 -I 192.0.2.10 10.9.9.1

inbound=$(grep 'src=10.9.9.1 dst=10.9.9.5 type=8' /proc/net/nf_conntrack | head -n 1)
want "$inbound" "src=10.9.9.5 dst=10.9.9.1 type=0"
local_ping=$(grep 'src=10.9.9.5 dst=10.9.9.1 type=8' /proc/net/nf_conntrack | head -n 1)
want "$local_ping" "src=10.9.9.1 dst=10.9.9.5 type=0"
masq=$(grep 'src=192.0.2.10 dst=10.9.9.1 type=8' /proc/net/nf_conntrack | head -n 1)
want "$masq" "dst=10.9.9.5 type=0"

python3 - <<'PY' &
import socket, threading
def serve(port, body):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(1)
    s.settimeout(5)
    try:
        c, _ = s.accept()
    except socket.timeout:
        return
    c.settimeout(2)
    try:
        c.recv(512)
    except OSError:
        pass
    c.sendall(body)
    c.close()
    s.close()
threading.Thread(target=serve, args=(8123, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"), daemon=True).start()
threading.Thread(target=serve, args=(2222, b"SSH-2.0-test\r\n"), daemon=True).start()
threading.Event().wait(30)
PY
echo $! >/tmp/awg-peer-py.pid
sleep 0.3
ip netns exec "$PEERNS" curl -fsS -I --max-time 3 http://10.9.9.5:8123 | grep -q '200 OK'
ip netns exec "$PEERNS" bash -c 'exec 3<>/dev/tcp/10.9.9.5/2222; printf "\n" >&3; head -n 1 <&3' | grep -q 'SSH-2.0-test'
kill "$(cat /tmp/awg-peer-py.pid)" 2>/dev/null || true

cleanup_dataplane
[[ -z $(ip rule show priority 5150) ]]
[[ -z $(ip route show table 51821) ]]
notwant "$(ip route get 10.9.9.1)" "dev awg0"
want "$(ip route get 10.9.9.1)" "dev ts0"
echo PEER_ROUTE_OK
EOS
