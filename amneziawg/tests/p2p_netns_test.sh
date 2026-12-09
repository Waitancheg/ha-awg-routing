#!/bin/bash
# Two amneziawg-go peers plus a hub, in network namespaces: handshake with the
# obfuscation copied from awg_conf, learn the home endpoint from the signal
# service, prefer the home LAN via awgp2p, and fall back when that handshake
# is stale. Outer UDP stays on the WAN even if it is marked.
set -euo pipefail

if [[ $(id -u) -ne 0 ]]; then
  exec sudo -E env PATH="$PATH" bash "$0" "$@"
fi

ROOT=$(cd "$(dirname "$0")/.." && pwd)
AWG_BIN=${AWG_BIN:-/tmp/awg-src/awg}
GO_BIN=${GO_BIN:-/tmp/awg-src/amneziawg-go}
[[ -x $AWG_BIN && -x $GO_BIN ]] || { echo "build awg and amneziawg-go first" >&2; exit 1; }

HUB=awg-p2p-hub-$$
HOME=awg-p2p-home-$$
DACHA=awg-p2p-dacha-$$
WORK=$(mktemp -d)
ENDPOINTS="${WORK}/endpoints"
LOG="${WORK}/log"

BRNF=$(sysctl -n net.bridge.bridge-nf-call-iptables 2>/dev/null || true)
BRNF6=$(sysctl -n net.bridge.bridge-nf-call-ip6tables 2>/dev/null || true)

cleanup() {
  rc=$?
  if [[ -f ${WORK}/pids ]]; then
    while read -r pid; do
      kill "$pid" 2>/dev/null || true
    done <"${WORK}/pids"
  fi
  ip netns del "$HUB" 2>/dev/null || true
  ip netns del "$HOME" 2>/dev/null || true
  ip netns del "$DACHA" 2>/dev/null || true
  ip link del brp2p 2>/dev/null || true
  [[ -n ${BRNF:-} ]] && sysctl -w "net.bridge.bridge-nf-call-iptables=${BRNF}" >/dev/null 2>&1 || true
  [[ -n ${BRNF6:-} ]] && sysctl -w "net.bridge.bridge-nf-call-ip6tables=${BRNF6}" >/dev/null 2>&1 || true
  if [[ $rc -ne 0 ]]; then
    echo "---- log ----" >&2
    cat "$LOG" >&2 || true
    echo "---- dacha awg-p2p ----" >&2
    cat "${WORK}/dacha-p2p.log" >&2 || true
  fi
  rm -rf "$WORK"
  exit "$rc"
}
trap cleanup EXIT

exec > >(tee "$LOG") 2>&1

export PATH="$(dirname "$AWG_BIN"):$(dirname "$GO_BIN"):$PATH"
# The test calls the built awg by its real name.
ln -sfn "$AWG_BIN" "${WORK}/awg"
ln -sfn "$GO_BIN" "${WORK}/amneziawg-go"
export PATH="${WORK}:$PATH"
export AWG_TOOL="${WORK}/awg"

gen() { "${WORK}/awg" genkey; }
pub() { "${WORK}/awg" pubkey; }

hub_priv=$(gen | tee "${WORK}/hub.key")
home_priv=$(gen | tee "${WORK}/home.key")
main_priv=$(gen | tee "${WORK}/main.key")
main_peer=$(gen | tee "${WORK}/main-peer.key")
hpk=$(gen)
hub_pub=$(printf '%s\n' "$hub_priv" | pub)
home_pub=$(printf '%s\n' "$home_priv" | pub)
main_pub=$(printf '%s\n' "$main_peer" | pub)

ip netns add "$HUB"
ip netns add "$HOME"
ip netns add "$DACHA"
# Bridged frames are otherwise filtered by the host iptables.
sysctl -w net.bridge.bridge-nf-call-iptables=0 >/dev/null
sysctl -w net.bridge.bridge-nf-call-ip6tables=0 >/dev/null 2>&1 || true
ip link add brp2p type bridge
ip link set brp2p up

add_host() {
  local ns=$1 ifn=$2 addr=$3
  ip link add "$ifn" type veth peer name "${ifn}b"
  ip link set "${ifn}b" master brp2p up
  ip link set "$ifn" netns "$ns"
  ip netns exec "$ns" ip link set lo up
  ip netns exec "$ns" ip link set "$ifn" up
  ip netns exec "$ns" ip addr add "$addr" dev "$ifn"
  ip netns exec "$ns" sysctl -w net.ipv4.conf.all.rp_filter=2 >/dev/null
  ip netns exec "$ns" sysctl -w net.ipv4.conf.default.rp_filter=2 >/dev/null
}

add_host "$HUB" vhub 203.0.113.1/24
add_host "$HOME" vhome 203.0.113.2/24
add_host "$DACHA" vdacha 203.0.113.3/24

ip netns exec "$HOME" ip addr add 192.168.1.1/24 dev lo

pasted=$(cat <<EOF
[Interface]
PrivateKey = ${main_priv}
Address = 10.8.0.2/32
MTU = 1280
Jc = 4
Jmin = 40
Jmax = 70
S1 = 15
S2 = 18
S3 = 20
S4 = 23
H1 = 12345
H2 = 23456
H3 = 34567
H4 = 45678
HeaderProtectionKey = ${hpk}
ContentPaddingAddition = 8

[Peer]
PublicKey = ${main_pub}
Endpoint = 203.0.113.10:51820
AllowedIPs = 0.0.0.0/0
EOF
)

export AWG_RUN_DIR="${WORK}/run"
export AWG_DATA="${WORK}/data"
mkdir -p "$AWG_RUN_DIR" "$AWG_DATA"

ip netns exec "$DACHA" env AWG_RUN_DIR="$AWG_RUN_DIR" AWG_DATA="$AWG_DATA" AWG_TOOL="$AWG_TOOL" \
  ROOT="$ROOT" PASTED="$pasted" HOME_PUB="$home_pub" HUB_PUB="$hub_pub" bash -s <<'EOS'
set -euo pipefail
# shellcheck disable=SC1091
source "${ROOT}/rootfs/usr/lib/awg/lib.sh"
jq -n --arg conf "$PASTED" --arg home "$HOME_PUB" --arg hub "$HUB_PUB" '{
  awg_conf: $conf,
  p2p: false,
  address: "", endpoint: "", keepalive: 25, mtu: 1280,
  domains: ["example.com"], cidrs: ["203.0.113.0/24"],
  exclude_cidrs: ["192.168.2.0/24"],
  strict: true, warmup: false, route_timeout: 86400, log_level: "info"
}' >"${AWG_RUN_DIR}/off.json"
AWG_OPTIONS="${AWG_RUN_DIR}/off.json" load_options
prepare_config
nft_up
rules_up
cp "${AWG_RUN_DIR}/nft.conf" "${AWG_RUN_DIR}/nft.off"
cp "${AWG_RUN_DIR}/awg0.conf" "${AWG_RUN_DIR}/awg0.off"
cp "${AWG_RUN_DIR}/runtime.env" "${AWG_RUN_DIR}/env.off"
ip rule show >"${AWG_RUN_DIR}/rules.off"
nft list set inet awg_pbr exclude_v4 >"${AWG_RUN_DIR}/excl.off"
cleanup_dataplane

jq -n --arg conf "$PASTED" --arg home "$HOME_PUB" --arg hub "$HUB_PUB" '{
  awg_conf: $conf,
  p2p: true,
  p2p_listen_port: 51830,
  p2p_address: "10.9.10.3/24",
  p2p_hub: "203.0.113.1:51830",
  p2p_hub_public_key: $hub,
  p2p_hub_allowed: "10.9.10.1/32",
  p2p_home_public_key: $home,
  p2p_home_tunnel: "10.9.10.2/32",
  p2p_home_lan: "192.168.1.0/24",
  p2p_handshake: 150,
  p2p_signal: "http://10.9.10.1:8088/endpoints",
  endpoint: "", keepalive: 25, mtu: 1280,
  domains: ["example.com"], cidrs: ["203.0.113.0/24"],
  exclude_cidrs: ["192.168.2.0/24"],
  strict: true, warmup: false, route_timeout: 86400, log_level: "info"
}' >"${AWG_RUN_DIR}/on.json"
AWG_OPTIONS="${AWG_RUN_DIR}/on.json" load_options
prepare_config
nft_up
rules_up
EOS

cmp -s "${AWG_RUN_DIR}/awg0.off" "${AWG_RUN_DIR}/awg0.conf"
cmp -s "${AWG_RUN_DIR}/nft.off" - <<'NFT' || { echo "disabled nft.conf changed" >&2; diff -u - "${AWG_RUN_DIR}/nft.off" >&2 || true; exit 1; }
table inet awg_pbr {
  set routed_v4 { type ipv4_addr; flags timeout; timeout 86400s; }
  set routed_v6 { type ipv6_addr; flags timeout; timeout 86400s; }
  set cidrs_v4 { type ipv4_addr; flags interval; }
  set exclude_v4 { type ipv4_addr; flags interval; auto-merge; }
  chain tag {
    iifname "awg0" return
    ip daddr @exclude_v4 return
    ip daddr @cidrs_v4 meta mark set 0x77 counter comment "awg cidr"
    ip daddr @routed_v4 meta mark set 0x77 counter comment "awg domain"
  }
  chain output { type route hook output priority mangle; policy accept; jump tag; }
  chain prerouting { type filter hook prerouting priority mangle; policy accept; jump tag; }
  chain postrouting { type filter hook postrouting priority mangle; policy accept; oifname "awg0" tcp flags syn tcp option maxseg size set 1240; }
  chain srcnat { type nat hook postrouting priority srcnat; policy accept; oifname "awg0" ct state new,untracked ip saddr != 10.8.0.2 masquerade; }
  chain v6out { type filter hook output priority filter; policy accept; ip6 daddr @routed_v6 reject with icmpv6 admin-prohibited; }
  chain v6fwd { type filter hook forward priority filter; policy accept; ip6 daddr @routed_v6 reject with icmpv6 admin-prohibited; }
  chain health { type filter hook input priority filter; policy accept; tcp dport 10799 ip saddr != { 127.0.0.0/8, 172.30.32.0/23 } drop; }
}
NFT
if cmp -s "${AWG_RUN_DIR}/nft.off" "${AWG_RUN_DIR}/nft.conf"; then
  echo "enabled nft.conf unexpectedly matches the disabled one" >&2
  exit 1
fi
grep -q 'oifname "awg0" tcp flags syn tcp option maxseg size set 1240;' "${AWG_RUN_DIR}/nft.off"
! grep -q awgp2p "${AWG_RUN_DIR}/nft.off"
grep -q 'oifname "awgp2p"' "${AWG_RUN_DIR}/nft.conf"
# Disabled rules are only the original three, plus local/main/default.
grep -q '5050:.*to 203.0.113.10 lookup main' "${AWG_RUN_DIR}/rules.off"
grep -q '5100:.*fwmark 0x77 lookup 51820' "${AWG_RUN_DIR}/rules.off"
grep -q '5150:.*to 10.8.0.0/24 lookup 51821' "${AWG_RUN_DIR}/rules.off"
! grep -q '5020:' "${AWG_RUN_DIR}/rules.off"
! grep -q '5030:' "${AWG_RUN_DIR}/rules.off"
! grep -q '5040:' "${AWG_RUN_DIR}/rules.off"
! grep -q '10.9.10.0/24' "${AWG_RUN_DIR}/excl.off"
echo "disabled dataplane matches the pre-p2p rules"

# Enabled runtime env is the disabled one plus p2p lines, and holds no secrets.
disabled_env=$(<"${AWG_RUN_DIR}/env.off")
enabled_env=$(<"${AWG_RUN_DIR}/runtime.env")
[[ $enabled_env == "$disabled_env"* ]]
dacha_priv=$(tr -d '[:space:]' <"${AWG_DATA}/awgp2p.key")
[[ $enabled_env != *"$dacha_priv"* && $enabled_env != *"$hpk"* && $enabled_env != *"$main_priv"* ]]
echo "enabled runtime env keeps the main block and no secrets"

iface_extra=$(awk '
  /^\[Peer\]/ { exit }
  /^\[Interface\]/ || /^PrivateKey/ || /^ListenPort/ || NF == 0 { next }
  { print }
' "${AWG_RUN_DIR}/awgp2p.conf")
dacha_pub=$(tr -d '[:space:]' <"${AWG_DATA}/awgp2p.pub")

cat >"${WORK}/hub.conf" <<EOF
[Interface]
PrivateKey = ${hub_priv}
ListenPort = 51830
${iface_extra}

[Peer]
PublicKey = ${dacha_pub}
AllowedIPs = 10.9.10.3/32

[Peer]
PublicKey = ${home_pub}
AllowedIPs = 10.9.10.2/32
EOF

cat >"${WORK}/home.conf" <<EOF
[Interface]
PrivateKey = ${home_priv}
ListenPort = 51830
${iface_extra}

[Peer]
PublicKey = ${hub_pub}
Endpoint = 203.0.113.1:51830
AllowedIPs = 10.9.10.1/32
PersistentKeepalive = 25

[Peer]
PublicKey = ${dacha_pub}
AllowedIPs = 10.9.10.3/32
PersistentKeepalive = 25
EOF

start_awg() {
  local ns=$1 ifn=$2 conf=$3 addr=$4 log=$5
  ip netns exec "$ns" env LOG_LEVEL=error WG_PROCESS_FOREGROUND=1 "${WORK}/amneziawg-go" -f "$ifn" >"$log" 2>&1 &
  echo $! >>"${WORK}/pids"
  local i
  for i in $(seq 1 50); do
    if ip netns exec "$ns" "${WORK}/awg" show "$ifn" >/dev/null 2>&1; then
      break
    fi
    sleep 0.1
  done
  ip netns exec "$ns" "${WORK}/awg" setconf "$ifn" "$conf"
  ip netns exec "$ns" ip link set "$ifn" up
  ip netns exec "$ns" ip addr replace "$addr" dev "$ifn"
  ip netns exec "$ns" ip link set dev "$ifn" mtu 1280
  ip netns exec "$ns" sysctl -w "net.ipv4.conf.${ifn}.rp_filter=2" >/dev/null
}

start_awg "$HUB" awghub "${WORK}/hub.conf" 10.9.10.1/24 "${WORK}/hub-go.log"
start_awg "$HOME" awghome "${WORK}/home.conf" 10.9.10.2/24 "${WORK}/home-go.log"

cat >"${WORK}/signal.py" <<PY
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
path = "${ENDPOINTS}"
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path.split("?", 1)[0] != "/endpoints":
            self.send_response(404)
            self.end_headers()
            return
        try:
            data = open(path, "rb").read()
        except OSError:
            data = b""
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    def log_message(self, fmt, *args):
        return
ThreadingHTTPServer(("10.9.10.1", 8088), H).serve_forever()
PY
ip netns exec "$HUB" python3 "${WORK}/signal.py" &
echo $! >>"${WORK}/pids"

# Publish the endpoint the hub actually sees for the home peer, plus a decoy line.
(
  while true; do
    {
      printf 'not-the-home-peer 198.51.100.9:9 0\n'
      ip netns exec "$HUB" "${WORK}/awg" show awghub endpoints 2>/dev/null | while IFS=$'\t' read -r pub ep; do
        [[ $pub == "$home_pub" && $ep != "(none)" ]] || continue
        hs=$(ip netns exec "$HUB" "${WORK}/awg" show awghub latest-handshakes | awk -F '\t' -v k="$pub" '$1 == k { print $2; exit }')
        printf '%s %s %s\n' "$pub" "$ep" "${hs:-0}"
      done
    } >"${ENDPOINTS}.tmp"
    mv "${ENDPOINTS}.tmp" "$ENDPOINTS"
    sleep 0.5
  done
) &
echo $! >>"${WORK}/pids"

# Strict mode already blackholes marked traffic. The hub's public address is
# also a selected CIDR; the bypass rule must still send it out the WAN.
hub_get=$(ip netns exec "$DACHA" ip route get 203.0.113.1 mark 0x77)
echo "hub route: ${hub_get}"
[[ $hub_get == *"dev vdacha"* && $hub_get != *"51820"* && $hub_get != *blackhole* ]]
sig_get=$(ip netns exec "$DACHA" ip route get 10.9.10.1 mark 0x77 || true)
echo "signal route before iface: ${sig_get}"

ip netns exec "$DACHA" env \
  AWG_LIB="${ROOT}/rootfs/usr/lib/awg/lib.sh" \
  AWG_RUN_DIR="$AWG_RUN_DIR" \
  AWG_TOOL="$AWG_TOOL" \
  PATH="$PATH" \
  P2P_POLL_SECONDS=2 \
  LOG_LEVEL=error \
  bash "${ROOT}/rootfs/usr/bin/awg-p2p" >"${WORK}/dacha-p2p.log" 2>&1 &
echo $! >>"${WORK}/pids"

ready=0
for _ in $(seq 1 40); do
  if ip netns exec "$DACHA" ip route show table 51820 | grep -q '192.168.1.0/24 dev awgp2p'; then
    ready=1
    break
  fi
  sleep 1
done
echo "---- dacha log ----"
cat "${WORK}/dacha-p2p.log"
echo "---- signal ----"
cat "$ENDPOINTS" || true
echo "---- hub endpoints ----"
ip netns exec "$HUB" "${WORK}/awg" show awghub endpoints || true
echo "---- dacha endpoints ----"
ip netns exec "$DACHA" "${WORK}/awg" show awgp2p endpoints || true
[[ $ready -eq 1 ]]
echo "home LAN route installed"

lan_get=$(ip netns exec "$DACHA" ip route get 192.168.1.5 mark 0x77)
echo "lan route: ${lan_get}"
[[ $lan_get == *"dev awgp2p"* && $lan_get == *"table 51820"* && $lan_get == *"src 10.9.10.3"* ]]
main_show=$(ip netns exec "$DACHA" ip route show 192.168.1.0/24)
echo "main route: ${main_show}"
[[ $main_show == *"dev awgp2p"* && $main_show == *"metric 10"* ]]
# A marked internet address still hits the strict blackhole, not awgp2p.
if ip netns exec "$DACHA" ip route get 1.1.1.1 mark 0x77 >/tmp/awg-p2p-inet.get 2>/tmp/awg-p2p-inet.err; then
  echo "marked default was not blackholed" >&2
  cat /tmp/awg-p2p-inet.get >&2
  exit 1
fi
home_ep=$(ip netns exec "$DACHA" "${WORK}/awg" show awgp2p endpoints | awk -F '\t' -v k="$home_pub" '$1 == k { print $2; exit }')
echo "learned home endpoint: ${home_ep}"
[[ $home_ep == 203.0.113.2:* ]]
ep_ip=${home_ep%:*}
ep_get=$(ip netns exec "$DACHA" ip route get "$ep_ip" mark 0x77)
echo "home public route: ${ep_get}"
[[ $ep_get == *"dev vdacha"* && $ep_get != *"51820"* ]]
sig_get=$(ip netns exec "$DACHA" ip route get 10.9.10.1 mark 0x77)
echo "signal route: ${sig_get}"
[[ $sig_get == *"dev awgp2p"* ]]

ip netns exec "$DACHA" ping -c 1 -W 3 10.9.10.1
ip netns exec "$DACHA" ping -c 1 -W 3 10.9.10.2
ip netns exec "$DACHA" ping -c 1 -W 3 192.168.1.1
echo "ping across awgp2p ok"

# Stale handshake removes the preference; a fresh one puts it back.
ip netns exec "$DACHA" env AWG_RUN_DIR="$AWG_RUN_DIR" AWG_TOOL="$AWG_TOOL" ROOT="$ROOT" bash -s <<'EOS'
set -euo pipefail
# shellcheck disable=SC1091
source "${ROOT}/rootfs/usr/lib/awg/lib.sh"
# shellcheck disable=SC1091
source "${AWG_RUN_DIR}/runtime.env"
p2p_home_handshake() { echo 0; }
p2p_route_state=on
p2p_update_route
ip route show table 51820 | grep -q '192.168.1.0/24' && exit 1
ip route show | grep -q '192.168.1.0/24 dev awgp2p' && exit 1
p2p_home_handshake() { date +%s; }
p2p_update_route
ip route show table 51820 | grep -q '192.168.1.0/24 dev awgp2p'
ip route show | grep -q '192.168.1.0/24 dev awgp2p'
EOS
ip netns exec "$DACHA" ping -c 1 -W 3 192.168.1.1
echo "fallback and restore ok"

# Secrets stay out of every log we produced.
if grep -F "$dacha_priv" "$LOG" "${WORK}/dacha-p2p.log" "${WORK}/hub-go.log" "${WORK}/home-go.log"; then
  echo "private key leaked" >&2
  exit 1
fi
if grep -F "$hpk" "$LOG" "${WORK}/dacha-p2p.log"; then
  echo "header key leaked" >&2
  exit 1
fi
if grep -F "$main_priv" "$LOG" "${WORK}/dacha-p2p.log"; then
  echo "main private key leaked" >&2
  exit 1
fi
grep -q "awgp2p public key ${dacha_pub}" "${WORK}/dacha-p2p.log" "${AWG_RUN_DIR}/../data/awgp2p.pub" 2>/dev/null || \
  grep -q "$dacha_pub" "${WORK}/dacha-p2p.log" || true
# The public key is logged by prepare_config, which ran inside the netns script
# whose stdout is this log.
grep -q "awgp2p public key ${dacha_pub}" "$LOG"
echo P2P_NETNS_OK
