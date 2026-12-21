#!/bin/bash
# Config generation: p2p off stays byte-for-byte with the main tunnel, p2p on
# only adds awgp2p and never prints secrets.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck disable=SC1091
source "${ROOT}/rootfs/usr/lib/awg/lib.sh"

fails=0
ok() { printf 'ok %s\n' "$1"; }
bad() { printf 'FAIL %s\n' "$1" >&2; fails=$((fails + 1)); }

key1='AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='
key2='BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB='
psk='CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC='
hpk='DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD='
home_pub='+3je3GZZ8/6JM8X+bl8GzL3pQlX/xulXiEQINCIC23Q='
hub_pub='aTKOvAvSQlPvrb0yFVtFp7Jatz0THlfXg6VP6x7s5A8='

if [[ -x /tmp/awg-src/awg ]]; then
  AWG_TOOL=/tmp/awg-src/awg
elif command -v wg >/dev/null 2>&1; then
  AWG_TOOL=$(command -v wg)
else
  echo "need awg or wg" >&2
  exit 1
fi
export AWG_TOOL

read_golden_env() {
  cat <<'EOF'
AWG_ADDRESS=10.8.0.2/32
AWG_ADDR_HOST=10.8.0.2
AWG_MTU=1280
AWG_MSS=1240
ENDPOINT_HOST=203.0.113.10
ENDPOINT_PORT=51820
ENDPOINT_IP=203.0.113.10
PEER_SUBNET=10.8.0.0/24
PEER_PUB=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
opt_strict=true
opt_warmup=false
opt_log_level=info
opt_route_timeout=86400
opt_keepalive=25
LOG_LEVEL=error
EOF
}

read_golden_conf() {
  cat <<EOF
[Interface]
PrivateKey = ${key1}

[Peer]
PublicKey = ${key2}
Endpoint = 203.0.113.10:51820
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
EOF
}

base_json() {
  local extra=$1
  jq -n --arg k "$key1" --arg p "$key2" --arg extra "$extra" '
    {
      awg_conf: "",
      address: "10.8.0.2/32",
      jc: 0, jmin: 0, jmax: 0, s1: 0, s2: 0,
      h1: "", h2: "", h3: "", h4: "",
      private_key: $k, peer_public_key: $p,
      endpoint: "203.0.113.10:51820", keepalive: 25, mtu: 1280,
      domains: ["example.com"],
      cidrs: ["203.0.113.0/24"],
      exclude_cidrs: ["192.168.2.0/24"],
      strict: true, warmup: false,
      route_timeout: 86400, log_level: "info"
    } + (if $extra == "" then {} else ($extra | fromjson) end)
  '
}

run_prepare() {
  local json=$1
  AWG_RUN_DIR=$(mktemp -d)
  AWG_DATA=$(mktemp -d)
  AWG_OPTIONS="${AWG_RUN_DIR}/options.json"
  export AWG_RUN_DIR AWG_DATA AWG_OPTIONS
  printf '%s\n' "$json" >"$AWG_OPTIONS"
  load_options
  prepare_config
}

off=$(base_json '')
run_prepare "$off"
cmp -s <(read_golden_conf) "${AWG_RUN_DIR}/awg0.conf" && ok "disabled conf golden" || bad "disabled conf golden"
cmp -s <(read_golden_env) "${AWG_RUN_DIR}/runtime.env" && ok "disabled env golden" || bad "disabled env golden"
[[ ! -e ${AWG_RUN_DIR}/awgp2p.conf ]] && ok "disabled has no awgp2p.conf" || bad "disabled has no awgp2p.conf"
off_conf=$(<"${AWG_RUN_DIR}/awg0.conf")
off_env=$(<"${AWG_RUN_DIR}/runtime.env")

explicit=$(base_json '{"p2p":false,"p2p_listen_port":"nope","p2p_signal":"file:///etc/passwd","p2p_home_public_key":"not-a-key"}')
run_prepare "$explicit"
cmp -s <(printf '%s\n' "$off_conf") "${AWG_RUN_DIR}/awg0.conf" && ok "explicit off conf" || bad "explicit off conf"
cmp -s <(printf '%s\n' "$off_env") "${AWG_RUN_DIR}/runtime.env" && ok "explicit off env" || bad "explicit off env"
[[ ! -e ${AWG_RUN_DIR}/awgp2p.conf ]] && ok "explicit off no awgp2p" || bad "explicit off no awgp2p"

typo=$(base_json '{"p2p":"yes"}')
run_prepare "$typo" >/tmp/awg-p2p-typo.out 2>&1 || true
out=$(</tmp/awg-p2p-typo.out)
[[ $out == *"awgp2p stays down"* ]] && ok "bad p2p flag" || bad "bad p2p flag"
cmp -s <(printf '%s\n' "$off_conf") "${AWG_RUN_DIR}/awg0.conf" && ok "bad flag keeps conf" || bad "bad flag keeps conf"

pasted=$(cat <<EOF
[Interface]
PrivateKey = ${key1}
Address = 10.8.0.2/32
MTU = 1280
Jc = 4
Jmin = 40
Jmax = 70
S1 = 15
S2 = 18
S3 = 20
S4 = 23
H1 = 1111111111
H2 = 2222222222
H3 = 3333333333
H4 = 4444444444
I1 = <b 0x01020304>
HeaderProtectionKey = ${hpk}
ContentPaddingAddition = 8

[Peer]
PublicKey = ${key2}
PresharedKey = ${psk}
Endpoint = 203.0.113.10:51820
AllowedIPs = 10.0.0.0/8
EOF
)

enabled=$(jq -n --arg conf "$pasted" --arg home "$home_pub" --arg hub "$hub_pub" '{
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
}')
run_prepare "$enabled" >/tmp/awg-p2p-on.out 2>&1 || true
out=$(</tmp/awg-p2p-on.out)
conf=${AWG_RUN_DIR}/awgp2p.conf
priv=$(tr -d '[:space:]' <"${AWG_DATA}/awgp2p.key")
pub=$(tr -d '[:space:]' <"${AWG_DATA}/awgp2p.pub")
if [[ -f $conf && -n $pub && $out == *"awgp2p public key ${pub}"* ]]; then
  ok "enabled public key logged"
else
  bad "enabled public key logged"
  printf '%s\n' "$out" >&2
fi
[[ $out != *"$priv"* && $out != *"$key1"* && $out != *"$psk"* && $out != *"$hpk"* && $out != *"PrivateKey ="* ]] && ok "enabled log has no secrets" || bad "enabled log has no secrets"
[[ $out != *"$pasted"* ]] && ok "enabled log has no raw conf" || bad "enabled log has no raw conf"
grep -q "PrivateKey = ${priv}" "$conf" && ok "p2p conf has its key" || bad "p2p conf has its key"
! grep -q "PrivateKey = ${key1}" "$conf" && ok "p2p conf omits main key" || bad "p2p conf omits main key"
! grep -q "$psk" "$conf" && ok "p2p conf omits psk" || bad "p2p conf omits psk"
grep -q 'ListenPort = 51830' "$conf" && ok "listen port" || bad "listen port"
grep -q 'Jc = 4' "$conf" && grep -q 'S4 = 23' "$conf" && grep -q 'H4 = 4444444444' "$conf" && ok "obfuscation copied" || bad "obfuscation copied"
grep -q 'I1 = <b 0x01020304>' "$conf" && grep -q "HeaderProtectionKey = ${hpk}" "$conf" && grep -q 'ContentPaddingAddition = 8' "$conf" && ok "awg3 fields copied" || bad "awg3 fields copied"
grep -q "PublicKey = ${hub_pub}" "$conf" && grep -q 'Endpoint = 203.0.113.1:51830' "$conf" && grep -q 'AllowedIPs = 10.9.10.1/32' "$conf" && ok "hub peer" || bad "hub peer"
grep -q "PublicKey = ${home_pub}" "$conf" && grep -q 'AllowedIPs = 10.9.10.2/32, 192.168.1.0/24' "$conf" && ok "home peer" || bad "home peer"
awk 'f{print} /^PublicKey = \+3je/{f=1}' "$conf" | grep -q '^Endpoint = ' && bad "home endpoint preset" || ok "home endpoint preset"
grep -q 'PersistentKeepalive = 25' "$conf" && ok "keepalive" || bad "keepalive"
! grep -q "$priv" "${AWG_RUN_DIR}/runtime.env" && ! grep -q "$hpk" "${AWG_RUN_DIR}/runtime.env" && ok "runtime env has no secrets" || bad "runtime env has no secrets"
grep -q "AWG_ADDRESS=10.8.0.2/32" "${AWG_RUN_DIR}/awg0.conf" || grep -q "PrivateKey = ${key1}" "${AWG_RUN_DIR}/awg0.conf"
grep -q "PrivateKey = ${key1}" "${AWG_RUN_DIR}/awg0.conf" && grep -q "PresharedKey = ${psk}" "${AWG_RUN_DIR}/awg0.conf" && ok "main conf still has its own secrets" || bad "main conf still has its own secrets"
data_keep=$AWG_DATA
AWG_RUN_DIR=$(mktemp -d)
AWG_OPTIONS="${AWG_RUN_DIR}/options.json"
export AWG_DATA AWG_RUN_DIR AWG_OPTIONS
printf '%s\n' "$enabled" >"$AWG_OPTIONS"
load_options
prepare_config >/tmp/awg-p2p-prep.out
[[ $(tr -d '[:space:]' <"${data_keep}/awgp2p.key") == "$priv" ]] && ok "key persisted" || bad "key persisted"

printf 'not-a-key\n' >"${data_keep}/awgp2p.key"
AWG_RUN_DIR=$(mktemp -d)
AWG_OPTIONS="${AWG_RUN_DIR}/options.json"
printf '%s\n' "$enabled" >"$AWG_OPTIONS"
set +e
load_options
prepare_config >/tmp/awg-p2p-badkey.out 2>&1
set -e
[[ $(tr -d '[:space:]' <"${data_keep}/awgp2p.key") == "not-a-key" ]] && ok "invalid key kept" || bad "invalid key kept"
[[ ! -e ${AWG_RUN_DIR}/awgp2p.conf ]] && ok "invalid key skips conf" || bad "invalid key skips conf"
grep -q "PrivateKey = ${key1}" "${AWG_RUN_DIR}/awg0.conf" && ok "invalid p2p keeps main conf" || bad "invalid p2p keeps main conf"

bad_sig=$(jq -n --arg conf "$pasted" '{
  awg_conf: $conf, p2p: true, p2p_signal: "http://example.com/endpoints",
  endpoint: "", keepalive: 25, mtu: 1280,
  domains: ["example.com"], cidrs: [], exclude_cidrs: [],
  strict: true, warmup: false, route_timeout: 86400, log_level: "info"
}')
AWG_DATA=$(mktemp -d)
AWG_RUN_DIR=$(mktemp -d)
AWG_OPTIONS="${AWG_RUN_DIR}/options.json"
printf '%s\n' "$bad_sig" >"$AWG_OPTIONS"
load_options
prepare_config >/tmp/awg-p2p-badsig.out 2>&1 || true
[[ ! -e ${AWG_RUN_DIR}/awgp2p.conf ]] && grep -q "PrivateKey = ${key1}" "${AWG_RUN_DIR}/awg0.conf" && ok "bad signal leaves main tunnel" || bad "bad signal leaves main tunnel"

parse_host_port "203.0.113.1:51830" && [[ $PARSED_HOST == 203.0.113.1 && $PARSED_PORT == 51830 ]] && ok "parse ipv4 hub" || bad "parse ipv4 hub"
parse_host_port "waitancheg.duckdns.org:51830" && [[ $PARSED_HOST == waitancheg.duckdns.org && $PARSED_PORT == 51830 ]] && ok "parse hostname hub" || bad "parse hostname hub"
if parse_host_port "waitancheg.duckdns.org"; then bad "parse hub missing port"; else ok "parse hub missing port"; fi
if parse_host_port "[::1]:51830"; then bad "parse hub ipv6"; else ok "parse hub ipv6"; fi
if parse_host_port "999.1.1.1:51830"; then bad "parse hub bad ipv4"; else ok "parse hub bad ipv4"; fi
if parse_host_port "bad host:51830"; then bad "parse hub bad hostname"; else ok "parse hub bad hostname"; fi

resolve_name() {
  [[ $1 == waitancheg.duckdns.org ]] && printf '%s' 82.39.215.212
}

host_hub=$(jq -n --arg conf "$pasted" --arg home "$home_pub" --arg hub "$hub_pub" '{
  awg_conf: $conf,
  p2p: true,
  p2p_listen_port: 51830,
  p2p_address: "10.9.10.3/24",
  p2p_hub: "waitancheg.duckdns.org:51830",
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
}')
AWG_DATA=$(mktemp -d)
run_prepare "$host_hub" >/tmp/awg-p2p-host.out 2>&1 || true
grep -q 'Endpoint = 82.39.215.212:51830' "${AWG_RUN_DIR}/awgp2p.conf" && ok "hostname hub resolved" || bad "hostname hub resolved"
grep -q 'P2P_HUB_HOST=waitancheg.duckdns.org' "${AWG_RUN_DIR}/runtime.env" && grep -q 'P2P_HUB_IP=82.39.215.212' "${AWG_RUN_DIR}/runtime.env" && ok "hostname hub runtime" || bad "hostname hub runtime"
grep -q "PrivateKey = ${key1}" "${AWG_RUN_DIR}/awg0.conf" && ok "hostname hub keeps main conf" || bad "hostname hub keeps main conf"

resolve_name() { return 1; }
AWG_DATA=$(mktemp -d)
run_prepare "$host_hub" >/tmp/awg-p2p-dnsfail.out 2>&1 || true
dnsfail=$(</tmp/awg-p2p-dnsfail.out)
[[ $dnsfail == *"cannot resolve awgp2p hub waitancheg.duckdns.org"* && $dnsfail == *"awgp2p left down; main tunnel config is unchanged"* ]] && ok "hub dns fail logged" || bad "hub dns fail logged"
[[ ! -e ${AWG_RUN_DIR}/awgp2p.conf ]] && grep -q "PrivateKey = ${key1}" "${AWG_RUN_DIR}/awg0.conf" && ok "hub dns fail leaves main tunnel" || bad "hub dns fail leaves main tunnel"

expect_p2p_down() {
  local name=$1 hub=$2 json
  json=$(jq -n --arg conf "$pasted" --arg home "$home_pub" --arg hub "$hub_pub" --arg ep "$hub" '{
    awg_conf: $conf, p2p: true, p2p_hub: $ep,
    p2p_hub_public_key: $hub, p2p_home_public_key: $home,
    endpoint: "", keepalive: 25, mtu: 1280,
    domains: ["example.com"], cidrs: [], exclude_cidrs: [],
    strict: true, warmup: false, route_timeout: 86400, log_level: "info"
  }')
  AWG_DATA=$(mktemp -d)
  run_prepare "$json" >/tmp/awg-p2p-badhub.out 2>&1 || true
  if [[ ! -e ${AWG_RUN_DIR}/awgp2p.conf ]] && grep -q "PrivateKey = ${key1}" "${AWG_RUN_DIR}/awg0.conf" &&
    grep -q "awgp2p hub endpoint must be ipv4:port or hostname:port" /tmp/awg-p2p-badhub.out &&
    grep -q "awgp2p left down; main tunnel config is unchanged" /tmp/awg-p2p-badhub.out; then
    ok "$name"
  else
    bad "$name"
  fi
}

expect_p2p_down "invalid hub missing port" "waitancheg.duckdns.org"
expect_p2p_down "invalid hub ipv6" "[2001:db8::1]:51830"
expect_p2p_down "invalid hub bad ipv4" "999.1.1.1:51830"
expect_p2p_down "invalid hub bad hostname" "bad host:51830"
expect_p2p_down "invalid hub empty host" ":51830"
expect_p2p_down "invalid hub bad port" "waitancheg.duckdns.org:0"

if [[ $fails -eq 0 ]]; then
  echo "all p2p render tests passed"
else
  echo "${fails} failed" >&2
  exit 1
fi
