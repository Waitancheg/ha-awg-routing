#!/bin/bash
# Periodic DNS re-resolve must not move a live VPS endpoint when a stale cache
# returns the previous address. A stale or missing handshake still follows DNS.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck disable=SC1091
source "${ROOT}/rootfs/usr/lib/awg/lib.sh"

fails=0
ok() { printf 'ok %s\n' "$1"; }
bad() { printf 'FAIL %s\n' "$1" >&2; fails=$((fails + 1)); }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
stub="${work}/awg"
cat >"$stub" <<'EOF'
#!/bin/bash
printf 'awg %s\n' "$*" >>"${AWG_STUB_LOG}"
if [[ $1 == show && $2 == awg0 && $3 == dump ]]; then
  printf 'priv\tpub\t51820\toff\n'
  printf '%s\t(none)\t%s:%s\t0.0.0.0/0\t%s\t0\t0\t25\n' \
    "${PEER_PUB}" "${ENDPOINT_IP}" "${ENDPOINT_PORT}" "${AWG0_HS:-0}"
  exit 0
fi
if [[ $1 == show && $2 == awgp2p && $3 == latest-handshakes ]]; then
  printf '%s\t%s\n' "${P2P_HUB_PUB}" "${P2P_HUB_HS:-0}"
  printf '%s\t%s\n' "${P2P_HOME_PUB}" "0"
  exit 0
fi
exit 0
EOF
chmod 755 "$stub"
export AWG_TOOL=$stub
export AWG_STUB_LOG="${work}/awg.log"
PATH="${work}:$PATH"

export_hs() {
  export AWG0_HS P2P_HUB_HS PEER_PUB ENDPOINT_IP ENDPOINT_PORT P2P_HUB_PUB P2P_HOME_PUB
}

nft() { printf 'nft %s\n' "$*" >>"${work}/nft.log"; }
ip() {
  printf 'ip %s\n' "$*" >>"${work}/ip.log"
  if [[ $1 == rule && $2 == show && $3 == priority ]]; then
    case $4 in
      5050) printf '5050:\tfrom all to %s lookup main\n' "${ENDPOINT_IP}" ;;
      5040) printf '5040:\tfrom all to %s lookup main\n' "${P2P_HUB_IP}" ;;
    esac
    return 0
  fi
  if [[ $1 == link && $2 == show ]]; then
    return 0
  fi
  return 0
}

reset_logs() {
  : >"$AWG_STUB_LOG"
  : >"${work}/nft.log"
  : >"${work}/ip.log"
}

setup_awg0() {
  AWG_RUN_DIR=$work
  ENDPOINT_HOST=waitancheg.duckdns.org
  ENDPOINT_PORT=39743
  ENDPOINT_IP=82.39.215.212
  PEER_PUB=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
  AWG_ADDRESS=10.8.0.2/32
  AWG_ADDR_HOST=10.8.0.2
  AWG_MTU=1280
  AWG_MSS=1240
  PEER_SUBNET=10.8.0.0/24
  opt_strict=true
  opt_warmup=false
  opt_log_level=info
  opt_route_timeout=86400
  opt_keepalive=25
  opt_p2p=false
  EXCLUDES=()
  resolve_name() { printf '%s' 151.243.180.151; }
  AWG0_HS=0
  export_hs
}

setup_p2p() {
  setup_awg0
  opt_p2p=true
  P2P_ADDRESS=10.9.10.3/24
  P2P_ADDR_HOST=10.9.10.3
  P2P_LISTEN=51830
  P2P_PUB=CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=
  P2P_HUB_HOST=waitancheg.duckdns.org
  P2P_HUB_IP=82.39.215.212
  P2P_HUB_PORT=51830
  P2P_HUB_PUB=aTKOvAvSQlPvrb0yFVtFp7Jatz0THlfXg6VP6x7s5A8=
  P2P_HOME_PUB=+3je3GZZ8/6JM8X+bl8GzL3pQlX/xulXiEQINCIC23Q=
  P2P_HOME_LAN=192.168.1.0/24
  P2P_HOME_TUNNEL=10.9.10.2/32
  P2P_SIGNAL=http://10.9.10.1:8088/endpoints
  P2P_SIGNAL_IP=10.9.10.1
  P2P_FRESH=150
  P2P_NET=10.9.10.0/24
  printf '[Peer]\nEndpoint = 82.39.215.212:51830\n' >"${AWG_RUN_DIR}/awgp2p.conf"
  P2P_HUB_HS=0
  export_hs
}

now=$(date +%s)

setup_awg0
AWG0_HS=$now
export_hs
reset_logs
refresh_endpoint >"${work}/out"
out=$(<"${work}/out")
[[ $ENDPOINT_IP == 82.39.215.212 && -z $out ]] && ok "awg0 fresh handshake ignores stale dns" || bad "awg0 fresh handshake ignores stale dns"

AWG0_HS=$((now - 30))
export_hs
reset_logs
refresh_endpoint >/dev/null
[[ $ENDPOINT_IP == 82.39.215.212 ]] && ok "awg0 handshake under 180s keeps endpoint" || bad "awg0 handshake under 180s keeps endpoint"

AWG0_HS=$((now - 181))
export_hs
reset_logs
refresh_endpoint >"${work}/out"
out=$(<"${work}/out")
[[ $ENDPOINT_IP == 151.243.180.151 && $out == *"changed from 82.39.215.212 to 151.243.180.151"* ]] &&
  grep -q 'awg set awg0 peer' "$AWG_STUB_LOG" &&
  grep -q 'ENDPOINT_IP=151.243.180.151' "${AWG_RUN_DIR}/runtime.env" &&
  ok "awg0 stale handshake follows dns" || bad "awg0 stale handshake follows dns"

setup_awg0
AWG0_HS=0
export_hs
reset_logs
refresh_endpoint >/dev/null
[[ $ENDPOINT_IP == 151.243.180.151 ]] && ok "awg0 missing handshake follows dns" || bad "awg0 missing handshake follows dns"

setup_awg0
AWG0_HS=0
export_hs
resolve_name() { return 1; }
reset_logs
refresh_endpoint >"${work}/out"
out=$(<"${work}/out")
[[ $ENDPOINT_IP == 82.39.215.212 && $out == *"did not resolve; keeping 82.39.215.212"* ]] &&
  ok "awg0 dns fail keeps endpoint" || bad "awg0 dns fail keeps endpoint"

setup_p2p
P2P_HUB_HS=$now
export_hs
reset_logs
refresh_p2p_hub >"${work}/out"
out=$(<"${work}/out")
[[ $P2P_HUB_IP == 82.39.215.212 && -z $out ]] &&
  grep -q 'Endpoint = 82.39.215.212:51830' "${AWG_RUN_DIR}/awgp2p.conf" &&
  ok "p2p fresh handshake ignores stale dns" || bad "p2p fresh handshake ignores stale dns"

P2P_HUB_HS=$((now - 181))
export_hs
reset_logs
refresh_p2p_hub >"${work}/out"
out=$(<"${work}/out")
[[ $P2P_HUB_IP == 151.243.180.151 && $out == *"changed from 82.39.215.212 to 151.243.180.151"* ]] &&
  grep -q 'Endpoint = 151.243.180.151:51830' "${AWG_RUN_DIR}/awgp2p.conf" &&
  grep -q 'P2P_HUB_IP=151.243.180.151' "${AWG_RUN_DIR}/runtime.env" &&
  grep -q 'awg set awgp2p peer' "$AWG_STUB_LOG" &&
  ok "p2p stale handshake follows dns" || bad "p2p stale handshake follows dns"

setup_p2p
P2P_HUB_HS=0
export_hs
reset_logs
refresh_p2p_hub >/dev/null
[[ $P2P_HUB_IP == 151.243.180.151 ]] && ok "p2p missing handshake follows dns" || bad "p2p missing handshake follows dns"

setup_p2p
P2P_HUB_HS=0
export_hs
resolve_name() { return 1; }
reset_logs
refresh_p2p_hub >"${work}/out"
out=$(<"${work}/out")
[[ $P2P_HUB_IP == 82.39.215.212 && $out == *"did not resolve; keeping 82.39.215.212"* ]] &&
  grep -q 'Endpoint = 82.39.215.212:51830' "${AWG_RUN_DIR}/awgp2p.conf" &&
  ok "p2p dns fail keeps hub" || bad "p2p dns fail keeps hub"

setup_p2p
P2P_HUB_HOST=$P2P_HUB_IP
P2P_HUB_HS=0
export_hs
resolve_name() { printf '%s' 151.243.180.151; }
refresh_p2p_hub >/dev/null
[[ $P2P_HUB_IP == 82.39.215.212 ]] && ok "p2p ipv4 hub skips dns" || bad "p2p ipv4 hub skips dns"

if [[ $fails -eq 0 ]]; then
  echo "all dns refresh tests passed"
else
  echo "${fails} failed" >&2
  exit 1
fi
