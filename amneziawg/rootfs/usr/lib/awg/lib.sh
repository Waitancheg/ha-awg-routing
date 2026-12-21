# shellcheck shell=bash
# Shared helpers for the AmneziaWG selective-routing add-on.
# The tunnel never owns the main default route: only fwmark 0x77 is looked up
# in table 51820, whose default is awg0 (or a blackhole while strict mode is down).
# Replies to other tunnel peers use table 51821. That table is not blackholed
# when the handshake is stale, and its rule is before Tailscale so an exit node
# cannot send those replies out tailscale0.

AWG_IF=awg0
AWG_TABLE=51820
AWG_MARK=0x77
# Just before Tailscale's usual 5210 rule, and only for our mark, so tailscale0
# and 100.64.0.0/10 are left on Tailscale's own rules.
AWG_RULE_PRIO=5100
AWG_ENDPOINT_RULE_PRIO=5050
# After the fwmark rule, so a CIDR mark still uses table 51820, and before
# Tailscale (~5210). A route in the main table is not enough: an exit node
# matches "lookup 52" first and never sees a more specific main-table route.
AWG_PEER_RULE_PRIO=5150
AWG_PEER_TABLE=51821
AWG_NFT=awg_pbr
# Used by awg-monitor after this file is sourced.
# shellcheck disable=SC2034
AWG_HANDSHAKE_MAX_AGE=180
HEALTH_PORT=10799
AWG_RUN_DIR=${AWG_RUN_DIR:-/run/awg}
AWG_OPTIONS=${AWG_OPTIONS:-/data/options.json}
AWG_DATA=${AWG_DATA:-/data}
# Optional second tunnel. 5020-5040 are before the fwmark rule (5100), so
# awgp2p's UDP and its own subnet use the main table while strict mode
# blackholes table 51820. Home LAN uses metric 10, including inside 51820,
# so it wins over the main tunnel and disappears again when the handshake is stale.
P2P_IF=awgp2p
P2P_MTU=1280
P2P_KEEPALIVE=25
P2P_ROUTE_METRIC=10
P2P_NET_RULE_PRIO=5020
P2P_HOME_EP_RULE_PRIO=5030
P2P_HUB_RULE_PRIO=5040

log() { printf '[awg] %s\n' "$*"; }
die() { printf '[awg] %s\n' "$*" >&2; exit 1; }

trim() {
  local s=$1
  s=${s#"${s%%[![:space:]]*}"}
  s=${s%"${s##*[![:space:]]}"}
  printf '%s' "$s"
}

valid_ipv4() {
  local ip=$1 o1 o2 o3 o4
  [[ $ip =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
  o1=${BASH_REMATCH[1]} o2=${BASH_REMATCH[2]} o3=${BASH_REMATCH[3]} o4=${BASH_REMATCH[4]}
  [[ $o1 -le 255 && $o2 -le 255 && $o3 -le 255 && $o4 -le 255 ]]
}

valid_cidr() {
  local cidr=$1 prefix
  [[ $cidr == */* ]] || return 1
  prefix=${cidr#*/}
  valid_ipv4 "${cidr%/*}" || return 1
  [[ $prefix =~ ^[0-9]+$ && $prefix -le 32 ]] || return 1
  [[ $cidr != 0.0.0.0/0 ]]
}

valid_addr() {
  local addr=$1
  [[ $addr == */* ]] && valid_cidr "$addr"
}

valid_domain() {
  local d=$1
  [[ ${#d} -le 253 && $d =~ ^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$ ]] || return 1
  [[ $d == *.* && $d != *..* && $d != *.-* && $d != *-.* ]]
}

normalize_domain() {
  local d=$1
  d=${d%.}
  d=${d,,}
  d=${d#\*.}
  printf '%s' "$d"
}

valid_key() {
  [[ $1 =~ ^[A-Za-z0-9+/]{42,44}={0,2}$ ]]
}

valid_uint() {
  [[ $1 =~ ^[0-9]+$ && $1 -le 65535 ]]
}

valid_hrange() {
  local v=$1 left right
  if [[ $v =~ ^[0-9]+$ ]]; then
    [[ $v -le 4294967295 ]]
    return
  fi
  [[ $v =~ ^([0-9]+)-([0-9]+)$ ]] || return 1
  left=${BASH_REMATCH[1]} right=${BASH_REMATCH[2]}
  [[ $left -le 4294967295 && $right -le 4294967295 && $left -le $right ]]
}

load_options() {
  [[ -f $AWG_OPTIONS ]] || die "config file not found: ${AWG_OPTIONS}"
  OPT_JSON=$(<"$AWG_OPTIONS")
  jq -e 'type == "object"' <<<"$OPT_JSON" >/dev/null || die "options.json must be a JSON object"

  opt_awg_conf=$(jq -r '.awg_conf // ""' <<<"$OPT_JSON")
  opt_private_key=$(jq -r '.private_key // ""' <<<"$OPT_JSON")
  opt_address=$(jq -r '.address // ""' <<<"$OPT_JSON")
  opt_peer_subnet=$(jq -r '.peer_subnet // ""' <<<"$OPT_JSON")
  opt_jc=$(jq -r '.jc // 0' <<<"$OPT_JSON")
  opt_jmin=$(jq -r '.jmin // 0' <<<"$OPT_JSON")
  opt_jmax=$(jq -r '.jmax // 0' <<<"$OPT_JSON")
  opt_s1=$(jq -r '.s1 // 0' <<<"$OPT_JSON")
  opt_s2=$(jq -r '.s2 // 0' <<<"$OPT_JSON")
  opt_h1=$(jq -r '.h1 // ""' <<<"$OPT_JSON")
  opt_h2=$(jq -r '.h2 // ""' <<<"$OPT_JSON")
  opt_h3=$(jq -r '.h3 // ""' <<<"$OPT_JSON")
  opt_h4=$(jq -r '.h4 // ""' <<<"$OPT_JSON")
  opt_peer_public_key=$(jq -r '.peer_public_key // ""' <<<"$OPT_JSON")
  opt_preshared_key=$(jq -r '.preshared_key // ""' <<<"$OPT_JSON")
  opt_endpoint=$(jq -r '.endpoint // ""' <<<"$OPT_JSON")
  opt_keepalive=$(jq -r '.keepalive // 25' <<<"$OPT_JSON")
  opt_mtu=$(jq -r '.mtu // 1280' <<<"$OPT_JSON")
  opt_strict=$(jq -r 'if has("strict") then .strict else true end' <<<"$OPT_JSON")
  opt_warmup=$(jq -r 'if has("warmup") then .warmup else true end' <<<"$OPT_JSON")
  opt_route_timeout=$(jq -r '.route_timeout // 86400' <<<"$OPT_JSON")
  opt_log_level=$(jq -r '.log_level // "info"' <<<"$OPT_JSON")
  opt_p2p=$(jq -r 'if has("p2p") then .p2p else false end' <<<"$OPT_JSON")
  opt_p2p_listen=$(jq -r '.p2p_listen_port // 51830' <<<"$OPT_JSON")
  opt_p2p_address=$(jq -r '.p2p_address // "10.9.10.3/24"' <<<"$OPT_JSON")
  opt_p2p_hub=$(jq -r '.p2p_hub // "151.243.180.151:51830"' <<<"$OPT_JSON")
  opt_p2p_hub_pub=$(jq -r '.p2p_hub_public_key // "aTKOvAvSQlPvrb0yFVtFp7Jatz0THlfXg6VP6x7s5A8="' <<<"$OPT_JSON")
  opt_p2p_hub_allowed=$(jq -r '.p2p_hub_allowed // "10.9.10.1/32"' <<<"$OPT_JSON")
  opt_p2p_home_pub=$(jq -r '.p2p_home_public_key // "+3je3GZZ8/6JM8X+bl8GzL3pQlX/xulXiEQINCIC23Q="' <<<"$OPT_JSON")
  opt_p2p_home_tunnel=$(jq -r '.p2p_home_tunnel // "10.9.10.2/32"' <<<"$OPT_JSON")
  opt_p2p_home_lan=$(jq -r '.p2p_home_lan // "192.168.1.0/24"' <<<"$OPT_JSON")
  opt_p2p_handshake=$(jq -r '.p2p_handshake // 150' <<<"$OPT_JSON")
  opt_p2p_signal=$(jq -r '.p2p_signal // "http://10.9.10.1:8088/endpoints"' <<<"$OPT_JSON")

  mapfile -t opt_domains < <(jq -r '.domains // [] | .[]' <<<"$OPT_JSON")
  mapfile -t opt_cidrs < <(jq -r '.cidrs // [] | .[]' <<<"$OPT_JSON")
  mapfile -t opt_exclude < <(jq -r '.exclude_cidrs // [] | .[]' <<<"$OPT_JSON")

  [[ $opt_strict == true || $opt_strict == false ]] || die "strict must be true or false"
  [[ $opt_warmup == true || $opt_warmup == false ]] || die "warmup must be true or false"
  if [[ $opt_p2p != true && $opt_p2p != false ]]; then
    log "p2p must be true or false; awgp2p stays down"
    opt_p2p=false
  fi
  if ! valid_uint "$opt_jc" || ! valid_uint "$opt_jmin" || ! valid_uint "$opt_jmax"; then
    die "Jc/Jmin/Jmax must be integers"
  fi
  if ! valid_uint "$opt_s1" || ! valid_uint "$opt_s2"; then
    die "S1/S2 must be integers"
  fi
  valid_uint "$opt_keepalive" || die "keepalive must be an integer"
  if ! valid_uint "$opt_mtu" || [[ $opt_mtu -lt 1280 || $opt_mtu -gt 1500 ]]; then
    die "mtu must be 1280-1500"
  fi
  [[ $opt_route_timeout =~ ^[0-9]+$ && $opt_route_timeout -ge 60 && $opt_route_timeout -le 604800 ]] || die "route_timeout must be 60-604800 seconds"
  case $opt_log_level in
    trace | debug | info | notice | warning | error | fatal) ;;
    *) die "unknown log_level" ;;
  esac
  if [[ -n $opt_peer_subnet ]]; then
    if [[ $opt_peer_subnet == 0.0.0.0/0 ]]; then
      die "peer_subnet must not be 0.0.0.0/0"
    fi
    valid_cidr "$opt_peer_subnet" || die "invalid peer_subnet: ${opt_peer_subnet}"
  fi
  [[ -z $opt_h1 ]] || valid_hrange "$opt_h1" || die "bad H1"
  [[ -z $opt_h2 ]] || valid_hrange "$opt_h2" || die "bad H2"
  [[ -z $opt_h3 ]] || valid_hrange "$opt_h3" || die "bad H3"
  [[ -z $opt_h4 ]] || valid_hrange "$opt_h4" || die "bad H4"

  local d c
  DOMAINS=()
  for d in "${opt_domains[@]}"; do
    [[ -n $d ]] || continue
    d=$(normalize_domain "$d")
    valid_domain "$d" || die "invalid domain: ${d}"
    DOMAINS+=("$d")
  done
  CIDRS=()
  for c in "${opt_cidrs[@]}"; do
    [[ -n $c ]] || continue
    if [[ $c == 0.0.0.0/0 ]]; then
      die "0.0.0.0/0 is not allowed: this add-on must not take the default route"
    fi
    valid_cidr "$c" || die "invalid CIDR: ${c}"
    CIDRS+=("$c")
  done
  EXCLUDES=()
  for c in "${opt_exclude[@]}"; do
    [[ -n $c ]] || continue
    valid_cidr "$c" || die "invalid exclude CIDR: ${c}"
    EXCLUDES+=("$c")
  done
  if [[ $opt_jc -gt 0 || $opt_jmin -gt 0 || $opt_jmax -gt 0 ]]; then
    [[ $opt_jc -gt 0 && $opt_jmax -gt 0 && $opt_jmin -le $opt_jmax ]] || die "when junk packets are used, Jc > 0 and Jmin <= Jmax"
  fi
  if [[ ${#DOMAINS[@]} -eq 0 && ${#CIDRS[@]} -eq 0 ]]; then
    log "warning: domains and cidrs are both empty; the tunnel will come up but carry no routed traffic"
  fi
}

resolve_name() {
  local name=$1 ip
  # System resolver only. Do not pin a server: that would bypass MagicDNS and DHCP DNS.
  ip=$(dig +short +time=2 +tries=1 A "$name" | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | head -n 1 || true)
  if valid_ipv4 "${ip:-}"; then
    printf '%s' "$ip"
    return 0
  fi
  return 1
}

handshake_is_fresh() {
  local hs=${1:-0} max=${2:-$AWG_HANDSHAKE_MAX_AGE} now
  now=$(date +%s)
  [[ $hs =~ ^[0-9]+$ && $hs -gt 0 && $((now - hs)) -lt $max ]]
}

awg0_handshake() {
  local dump line hs=0
  dump=$(awg show "$AWG_IF" dump 2>/dev/null || true)
  line=$(printf '%s\n' "$dump" | sed -n '2p')
  if [[ -n $line ]]; then
    IFS=$'\t' read -r _ _ _ _ hs _ <<<"$line"
  fi
  [[ ${hs:-0} =~ ^[0-9]+$ ]] || hs=0
  printf '%s' "$hs"
}

parse_host_port() {
  local ep=$1 host port
  [[ $ep == *:* && $ep != *'['* && $ep != *']'* ]] || return 1
  port=${ep##*:}
  host=${ep%:*}
  [[ -n $host && $host != *:* ]] || return 1
  [[ $port =~ ^[0-9]+$ && $port -ge 1 && $port -le 65535 ]] || return 1
  if [[ $host =~ ^[0-9.]+$ ]]; then
    valid_ipv4 "$host" || return 1
  else
    [[ ${#host} -le 253 && $host =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]] || return 1
    [[ $host != *..* && $host != *.-* && $host != *-.* ]] || return 1
  fi
  PARSED_HOST=$host
  PARSED_PORT=$port
}

nft_exclude_add() {
  local ip=$1
  [[ -n $ip ]] || return 0
  nft add element inet "$AWG_NFT" exclude_v4 "{ ${ip}/32 }" 2>/dev/null || true
}

nft_exclude_drop() {
  local ip=$1 c hep=""
  [[ -n $ip ]] || return 0
  [[ $ip == "${ENDPOINT_IP:-}" || $ip == "${P2P_HUB_IP:-}" ]] && return 0
  if [[ -f ${AWG_RUN_DIR}/p2p.endpoint ]]; then
    hep=$(tr -d '[:space:]' <"${AWG_RUN_DIR}/p2p.endpoint")
    [[ ${hep%:*} == "$ip" ]] && return 0
  fi
  if [[ -n ${EXCLUDES+x} ]]; then
    for c in "${EXCLUDES[@]}"; do
      [[ $c == "$ip" || $c == "${ip}/32" ]] && return 0
    done
  fi
  nft delete element inet "$AWG_NFT" exclude_v4 "{ ${ip} }" 2>/dev/null || true
}

canonical_iface_key() {
  case ${1,,} in
    privatekey) printf PrivateKey ;;
    listenport) printf ListenPort ;;
    jc) printf Jc ;;
    jmin) printf Jmin ;;
    jmax) printf Jmax ;;
    s1) printf S1 ;;
    s2) printf S2 ;;
    s3) printf S3 ;;
    s4) printf S4 ;;
    h1) printf H1 ;;
    h2) printf H2 ;;
    h3) printf H3 ;;
    h4) printf H4 ;;
    i1) printf I1 ;;
    i2) printf I2 ;;
    i3) printf I3 ;;
    i4) printf I4 ;;
    i5) printf I5 ;;
    headerprotectionkey) printf HeaderProtectionKey ;;
    contentpaddingaddition) printf ContentPaddingAddition ;;
    rekeyaftertime) printf RekeyAfterTime ;;
    rekeytimeout) printf RekeyTimeout ;;
    rejectaftertime) printf RejectAfterTime ;;
    keepalivetimeout) printf KeepaliveTimeout ;;
    maxhandshakeattempts) printf MaxHandshakeAttempts ;;
    randomtrailers) printf RandomTrailers ;;
    disablecookies) printf DisableCookies ;;
    *) return 1 ;;
  esac
}

canonical_peer_key() {
  case ${1,,} in
    publickey) printf PublicKey ;;
    presharedkey) printf PresharedKey ;;
    endpoint) printf Endpoint ;;
    persistentkeepalive) printf PersistentKeepalive ;;
    advancedsecurity) printf AdvancedSecurity ;;
    *) return 1 ;;
  esac
}

reset_conf_state() {
  unset IFACE PEER
  declare -gA IFACE=()
  declare -gA PEER=()
  AWG_ADDRESS=""
  AWG_MTU=""
  ENDPOINT_HOST=""
  ENDPOINT_PORT=""
  ALLOWEDIPS_LOGGED=0
}

take_value() {
  local key=$1 val=$2 canon section=$3
  case ${key,,} in
    address)
      AWG_ADDRESS=$val
      return
      ;;
    mtu)
      AWG_MTU=$val
      return
      ;;
    dns)
      log "ignoring DNS=: host resolver settings are not changed"
      return
      ;;
    table)
      log "ignoring Table=: no routes are installed from the AmneziaWG config"
      return
      ;;
    fwmark)
      log "ignoring FwMark=: tunnel packets must not receive the policy-routing mark"
      return
      ;;
    preup | postup | predown | postdown | saveconfig)
      log "ignoring ${key}: hooks are not run"
      return
      ;;
    allowedips)
      if [[ $ALLOWEDIPS_LOGGED -eq 0 ]]; then
        log "AllowedIPs is forced to 0.0.0.0/0 inside the tunnel so selected destinations can be encrypted; the system default route stays unchanged"
        ALLOWEDIPS_LOGGED=1
      fi
      return
      ;;
  esac
  if [[ $section == iface ]]; then
    canon=$(canonical_iface_key "$key") || die "unrecognized Interface key '${key}' (AWG 3.1 allowlist)"
    IFACE[$canon]=$val
  else
    canon=$(canonical_peer_key "$key") || die "unrecognized Peer key '${key}'"
    if [[ $canon == Endpoint ]]; then
      parse_endpoint "$val"
      return
    fi
    PEER[$canon]=$val
  fi
}

parse_endpoint() {
  local ep=$1
  [[ $ep == *'['* || $ep == *']]'* ]] && die "IPv6 endpoints are not supported"
  [[ $ep == *:* ]] || die "endpoint must be host:port"
  ENDPOINT_PORT=${ep##*:}
  ENDPOINT_HOST=${ep%:*}
  [[ -n $ENDPOINT_HOST && $ENDPOINT_HOST != *:* ]] || die "endpoint host must be an IPv4 address or a DNS name"
  [[ $ENDPOINT_PORT =~ ^[0-9]+$ && $ENDPOINT_PORT -ge 1 && $ENDPOINT_PORT -le 65535 ]] || die "endpoint port is invalid"
}

parse_pasted() {
  local line section="" seen_peer=0 key val
  while IFS= read -r line || [[ -n $line ]]; do
    line=${line//$'\r'/}
    [[ $line =~ ^[[:space:]]*# ]] && continue
    line=$(trim "$line")
    [[ -n $line ]] || continue
    local lower=${line,,}
    if [[ $lower == "[interface]" ]]; then
      section=iface
      continue
    fi
    if [[ $lower == "[peer]" ]]; then
      [[ $seen_peer -eq 0 ]] || die "only one [Peer] is supported"
      seen_peer=1
      section=peer
      continue
    fi
    [[ -n $section ]] || die "line is outside [Interface]/[Peer]"
    [[ $line == *"="* ]] || die "expected Key = value"
    key=$(trim "${line%%=*}")
    val=$(trim "${line#*=}")
    [[ $val != *$'\n'* && $val != *'#'* ]] || die "values must be a single line without '#'"
    [[ -n $key && -n $val ]] || continue
    take_value "$key" "$val" "$section"
  done <<<"$1"
}

build_structured() {
  [[ -n $opt_private_key && -n $opt_peer_public_key && -n $opt_endpoint && -n $opt_address ]] ||
    die "paste awg_conf or set private_key, address, peer_public_key and endpoint"
  valid_key "$opt_private_key" || die "private_key is not a WireGuard key"
  valid_key "$opt_peer_public_key" || die "peer_public_key is not a WireGuard key"
  if [[ -n $opt_preshared_key ]]; then
    valid_key "$opt_preshared_key" || die "preshared_key is not a WireGuard key"
  fi
  valid_addr "$opt_address" || die "address must be an IPv4 CIDR, for example 10.8.0.2/32"
  AWG_ADDRESS=$opt_address
  parse_endpoint "$opt_endpoint"
  IFACE[PrivateKey]=$opt_private_key
  if [[ $opt_jc -gt 0 ]]; then
    IFACE[Jc]=$opt_jc
    IFACE[Jmin]=$opt_jmin
    IFACE[Jmax]=$opt_jmax
  fi
  [[ $opt_s1 -gt 0 ]] && IFACE[S1]=$opt_s1
  [[ $opt_s2 -gt 0 ]] && IFACE[S2]=$opt_s2
  [[ -n $opt_h1 ]] && IFACE[H1]=$opt_h1
  [[ -n $opt_h2 ]] && IFACE[H2]=$opt_h2
  [[ -n $opt_h3 ]] && IFACE[H3]=$opt_h3
  [[ -n $opt_h4 ]] && IFACE[H4]=$opt_h4
  PEER[PublicKey]=$opt_peer_public_key
  [[ -n $opt_preshared_key ]] && PEER[PresharedKey]=$opt_preshared_key
  [[ $opt_keepalive -gt 0 ]] && PEER[PersistentKeepalive]=$opt_keepalive
}

check_junk_pair() {
  if [[ -n ${IFACE[Jc]:-} || -n ${IFACE[Jmin]:-} || -n ${IFACE[Jmax]:-} ]]; then
    local jc=${IFACE[Jc]:-0} jmin=${IFACE[Jmin]:-0} jmax=${IFACE[Jmax]:-0}
    if ! valid_uint "$jc" || ! valid_uint "$jmin" || ! valid_uint "$jmax"; then
      die "Jc/Jmin/Jmax must be integers"
    fi
    [[ $jmin -le $jmax ]] || die "Jmin must be <= Jmax"
  fi
}

write_awg_conf() {
  local k
  if valid_ipv4 "$ENDPOINT_HOST"; then
    ENDPOINT_IP=$ENDPOINT_HOST
  else
    ENDPOINT_IP=$(resolve_name "$ENDPOINT_HOST") || die "cannot resolve endpoint ${ENDPOINT_HOST}"
  fi
  PEER[Endpoint]="${ENDPOINT_IP}:${ENDPOINT_PORT}"
  PEER[AllowedIPs]=0.0.0.0/0
  if [[ -z ${PEER[PersistentKeepalive]+x} && $opt_keepalive -gt 0 ]]; then
    PEER[PersistentKeepalive]=$opt_keepalive
  fi
  [[ -n $AWG_ADDRESS ]] || die "Interface Address is required (for example 10.8.0.2/32)"
  valid_addr "$AWG_ADDRESS" || die "Address must be an IPv4 CIDR"
  AWG_ADDR_HOST=${AWG_ADDRESS%%/*}
  if [[ -z $AWG_MTU ]]; then
    AWG_MTU=$opt_mtu
  fi
  [[ $AWG_MTU =~ ^[0-9]+$ && $AWG_MTU -ge 1280 && $AWG_MTU -le 1500 ]] || die "MTU must be 1280-1500"
  AWG_MSS=$((AWG_MTU - 40))
  valid_key "${IFACE[PrivateKey]:-}" || die "PrivateKey is missing or invalid"
  valid_key "${PEER[PublicKey]:-}" || die "PublicKey is missing or invalid"
  if [[ -n ${PEER[PresharedKey]:-} ]]; then
    valid_key "${PEER[PresharedKey]}" || die "PresharedKey is invalid"
  fi
  check_junk_pair

  PEER_PUB=${PEER[PublicKey]}
  umask 077
  {
    printf '[Interface]\n'
    for k in PrivateKey ListenPort Jc Jmin Jmax S1 S2 S3 S4 H1 H2 H3 H4 I1 I2 I3 I4 I5 \
      HeaderProtectionKey ContentPaddingAddition RekeyAfterTime RekeyTimeout RejectAfterTime \
      KeepaliveTimeout MaxHandshakeAttempts RandomTrailers DisableCookies; do
      [[ -n ${IFACE[$k]+x} ]] && printf '%s = %s\n' "$k" "${IFACE[$k]}"
    done
    printf '\n[Peer]\n'
    for k in PublicKey PresharedKey Endpoint AllowedIPs PersistentKeepalive AdvancedSecurity; do
      [[ -n ${PEER[$k]+x} ]] && printf '%s = %s\n' "$k" "${PEER[$k]}"
    done
  } >"${AWG_RUN_DIR}/awg0.conf"
  chmod 600 "${AWG_RUN_DIR}/awg0.conf"
}

prepare_config() {
  mkdir -p "$AWG_RUN_DIR"
  chmod 700 "$AWG_RUN_DIR"
  reset_conf_state
  local pasted
  pasted=$(trim "$opt_awg_conf")
  if [[ -n ${pasted//[[:space:]]/} ]]; then
    log "using awg_conf; structured key fields are ignored"
    parse_pasted "$pasted"
  else
    build_structured
  fi
  write_awg_conf
  derive_peer_subnet
  write_domains
  if [[ ${opt_p2p:-false} == true ]]; then
    if ! prepare_p2p; then
      rm -f "${AWG_RUN_DIR}/awgp2p.conf"
      opt_p2p=false
      log "awgp2p left down; main tunnel config is unchanged"
    fi
  fi
  write_runtime_env
}

# Network address of ip/prefix. Prefix 0 yields 0.0.0.0/0; callers reject that.
network_cidr() {
  local ip=$1 prefix=$2 a b c d n mask net
  IFS=. read -r a b c d <<<"$ip"
  n=$(( (a << 24) | (b << 16) | (c << 8) | d ))
  if (( prefix <= 0 )); then
    mask=0
  elif (( prefix >= 32 )); then
    mask=4294967295
  else
    mask=$(( (4294967295 << (32 - prefix)) & 4294967295 ))
  fi
  net=$(( n & mask ))
  printf '%d.%d.%d.%d/%s' \
    $(( (net >> 24) & 255 )) \
    $(( (net >> 16) & 255 )) \
    $(( (net >> 8) & 255 )) \
    $(( net & 255 )) \
    "$prefix"
}

ip_in_cidr() {
  [[ $(network_cidr "$1" "${2#*/}") == "$2" ]]
}

# /32 is one host, so the rest of that /24 is the peer network unless peer_subnet is set.
# A wider Address prefix is used as given (10.9.9.5/24 -> 10.9.9.0/24).
derive_peer_subnet() {
  local ip prefix
  ip=${AWG_ADDRESS%%/*}
  prefix=${AWG_ADDRESS#*/}
  if [[ -n ${opt_peer_subnet:-} ]]; then
    ip=${opt_peer_subnet%%/*}
    prefix=${opt_peer_subnet#*/}
  elif (( prefix == 32 )); then
    prefix=24
  fi
  PEER_SUBNET=$(network_cidr "$ip" "$prefix")
  if [[ $PEER_SUBNET == 0.0.0.0/0 || $prefix -eq 0 ]]; then
    die "peer subnet must not be the default route"
  fi
  if ip_in_cidr "$ENDPOINT_IP" "$PEER_SUBNET"; then
    log "warning: endpoint ${ENDPOINT_IP} is inside ${PEER_SUBNET}; outer packets to the endpoint stay on the main route"
  fi
}

write_domains() {
  local d
  : >"${AWG_RUN_DIR}/domains"
  for d in "${DOMAINS[@]}"; do
    printf '%s\n' "$d" >>"${AWG_RUN_DIR}/domains"
  done
}

write_runtime_env() {
  {
    printf 'AWG_ADDRESS=%q\n' "$AWG_ADDRESS"
    printf 'AWG_ADDR_HOST=%q\n' "$AWG_ADDR_HOST"
    printf 'AWG_MTU=%q\n' "$AWG_MTU"
    printf 'AWG_MSS=%q\n' "$AWG_MSS"
    printf 'ENDPOINT_HOST=%q\n' "$ENDPOINT_HOST"
    printf 'ENDPOINT_PORT=%q\n' "$ENDPOINT_PORT"
    printf 'ENDPOINT_IP=%q\n' "$ENDPOINT_IP"
    printf 'PEER_SUBNET=%q\n' "$PEER_SUBNET"
    printf 'PEER_PUB=%q\n' "$PEER_PUB"
    printf 'opt_strict=%q\n' "$opt_strict"
    printf 'opt_warmup=%q\n' "$opt_warmup"
    printf 'opt_log_level=%q\n' "$opt_log_level"
    printf 'opt_route_timeout=%q\n' "$opt_route_timeout"
    printf 'opt_keepalive=%q\n' "$opt_keepalive"
    case $opt_log_level in
      trace | debug) printf 'LOG_LEVEL=%q\n' verbose ;;
      *) printf 'LOG_LEVEL=%q\n' error ;;
    esac
    if [[ ${opt_p2p:-false} == true ]]; then
      printf 'opt_p2p=%q\n' true
      printf 'P2P_ADDRESS=%q\n' "$P2P_ADDRESS"
      printf 'P2P_ADDR_HOST=%q\n' "$P2P_ADDR_HOST"
      printf 'P2P_LISTEN=%q\n' "$P2P_LISTEN"
      printf 'P2P_PUB=%q\n' "$P2P_PUB"
      printf 'P2P_HUB_HOST=%q\n' "$P2P_HUB_HOST"
      printf 'P2P_HUB_IP=%q\n' "$P2P_HUB_IP"
      printf 'P2P_HUB_PORT=%q\n' "$P2P_HUB_PORT"
      printf 'P2P_HUB_PUB=%q\n' "$P2P_HUB_PUB"
      printf 'P2P_HOME_PUB=%q\n' "$P2P_HOME_PUB"
      printf 'P2P_HOME_LAN=%q\n' "$P2P_HOME_LAN"
      printf 'P2P_HOME_TUNNEL=%q\n' "$P2P_HOME_TUNNEL"
      printf 'P2P_SIGNAL=%q\n' "$P2P_SIGNAL"
      printf 'P2P_SIGNAL_IP=%q\n' "$P2P_SIGNAL_IP"
      printf 'P2P_FRESH=%q\n' "$P2P_FRESH"
      printf 'P2P_NET=%q\n' "$P2P_NET"
    fi
  } >"${AWG_RUN_DIR}/runtime.env"
  chmod 600 "${AWG_RUN_DIR}/runtime.env"
}

linked_subnet() {
  local iface=$1
  ip -4 route show dev "$iface" scope link 2>/dev/null | awk 'NR == 1 { print $1 }'
}

nft_up() {
  local -a excl=()
  local subnet="" conf="${AWG_RUN_DIR}/nft.conf"
  excl=(
    0.0.0.0/8
    127.0.0.0/8
    169.254.0.0/16
    100.64.0.0/10
    172.30.32.0/23
    224.0.0.0/4
  )
  if ip link show hassio >/dev/null 2>&1; then
    subnet=$(linked_subnet hassio || true)
    [[ -n $subnet ]] && excl+=("$subnet")
  fi
  excl+=("${EXCLUDES[@]}")
  excl+=("${ENDPOINT_IP}/32")
  if [[ ${opt_p2p:-false} == true ]]; then
    [[ -n ${P2P_HUB_IP:-} ]] && excl+=("${P2P_HUB_IP}/32")
    [[ -n ${P2P_NET:-} ]] && excl+=("$P2P_NET")
  fi

  {
    printf 'table inet %s {\n' "$AWG_NFT"
    printf '  set routed_v4 { type ipv4_addr; flags timeout; timeout %ss; }\n' "$opt_route_timeout"
    printf '  set routed_v6 { type ipv6_addr; flags timeout; timeout %ss; }\n' "$opt_route_timeout"
    printf '  set cidrs_v4 { type ipv4_addr; flags interval; }\n'
    printf '  set exclude_v4 { type ipv4_addr; flags interval; auto-merge; }\n'
    printf '  chain tag {\n'
    printf '    iifname "%s" return\n' "$AWG_IF"
    if [[ ${opt_p2p:-false} == true ]]; then
      printf '    iifname "%s" return\n' "$P2P_IF"
    fi
    printf '    ip daddr @exclude_v4 return\n'
    printf '    ip daddr @cidrs_v4 meta mark set %s counter comment "awg cidr"\n' "$AWG_MARK"
    printf '    ip daddr @routed_v4 meta mark set %s counter comment "awg domain"\n' "$AWG_MARK"
    printf '  }\n'
    printf '  chain output { type route hook output priority mangle; policy accept; jump tag; }\n'
    printf '  chain prerouting { type filter hook prerouting priority mangle; policy accept; jump tag; }\n'
    if [[ ${opt_p2p:-false} == true ]]; then
      printf '  chain postrouting { type filter hook postrouting priority mangle; policy accept; oifname "%s" tcp flags syn tcp option maxseg size set %s; oifname "%s" tcp flags syn tcp option maxseg size set %s; }\n' \
        "$AWG_IF" "$AWG_MSS" "$P2P_IF" "$((P2P_MTU - 40))"
    else
      printf '  chain postrouting { type filter hook postrouting priority mangle; policy accept; oifname "%s" tcp flags syn tcp option maxseg size set %s; }\n' "$AWG_IF" "$AWG_MSS"
    fi
    # New flows that still carry the LTE source are rewritten to the tunnel address.
    # Packets already from that address (replies to peers, and new flows whose
    # route selected it) are left alone: masquerade would rewrite the reply tuple.
    printf '  chain srcnat { type nat hook postrouting priority srcnat; policy accept; oifname "%s" ct state new,untracked ip saddr != %s masquerade; }\n' "$AWG_IF" "$AWG_ADDR_HOST"
    if [[ $opt_strict == true ]]; then
      printf '  chain v6out { type filter hook output priority filter; policy accept; ip6 daddr @routed_v6 reject with icmpv6 admin-prohibited; }\n'
      printf '  chain v6fwd { type filter hook forward priority filter; policy accept; ip6 daddr @routed_v6 reject with icmpv6 admin-prohibited; }\n'
    fi
    printf '  chain health { type filter hook input priority filter; policy accept; tcp dport %s ip saddr != { 127.0.0.0/8, 172.30.32.0/23 } drop; }\n' "$HEALTH_PORT"
    printf '}\n'
  } >"$conf"
  nft delete table inet "$AWG_NFT" 2>/dev/null || true
  nft -f "$conf"
  nft_add_elements exclude_v4 "${excl[@]}"
  if [[ ${#CIDRS[@]} -gt 0 ]]; then
    nft_add_elements cidrs_v4 "${CIDRS[@]}"
  fi
}

nft_add_elements() {
  local set=$1
  shift
  local -a items=()
  local item seen=" "
  for item in "$@"; do
    [[ -n $item ]] || continue
    [[ $seen == *" ${item} "* ]] && continue
    seen+=" ${item} "
    items+=("$item")
  done
  [[ ${#items[@]} -gt 0 ]] || return 0
  local joined
  joined=$(printf '%s, ' "${items[@]}")
  joined=${joined%, }
  nft add element inet "$AWG_NFT" "$set" "{ ${joined} }"
}

# Drop every rule we installed at this priority. A foreign rule is left in place.
delete_our_rule() {
  local prio=$1 marker=$2 cur
  while true; do
    cur=$(ip rule show priority "$prio" 2>/dev/null || true)
    [[ -n $cur ]] || return 0
    if [[ $cur == *"$marker"* ]]; then
      ip rule del priority "$prio" 2>/dev/null || return 0
    else
      return 0
    fi
  done
}

cleanup_dataplane() {
  p2p_cleanup
  nft delete table inet "$AWG_NFT" 2>/dev/null || true
  ip rule del priority "$AWG_RULE_PRIO" 2>/dev/null || true
  ip rule del priority "$AWG_ENDPOINT_RULE_PRIO" 2>/dev/null || true
  delete_our_rule "$AWG_PEER_RULE_PRIO" "lookup ${AWG_PEER_TABLE}"
  ip route flush table "$AWG_TABLE" 2>/dev/null || true
  ip route flush table "$AWG_PEER_TABLE" 2>/dev/null || true
  if ip link show "$AWG_IF" >/dev/null 2>&1; then
    ip link del "$AWG_IF" 2>/dev/null || true
  fi
  rm -f "/var/run/amneziawg/${AWG_IF}.sock"
}

ensure_fwmark_rule() {
  local cur
  cur=$(ip rule show priority "$AWG_RULE_PRIO" || true)
  if [[ -n $cur ]]; then
    if [[ $cur == *"fwmark ${AWG_MARK}"* && $cur == *"lookup ${AWG_TABLE}"* ]]; then
      return 0
    fi
    die "ip rule priority ${AWG_RULE_PRIO} is already used: ${cur}"
  fi
  ip rule add fwmark "$AWG_MARK" lookup "$AWG_TABLE" priority "$AWG_RULE_PRIO"
}

ensure_peer_rule() {
  local cur
  [[ -n ${PEER_SUBNET:-} ]] || return 0
  cur=$(ip rule show priority "$AWG_PEER_RULE_PRIO" || true)
  if [[ -n $cur ]]; then
    if [[ $cur == *"to ${PEER_SUBNET}"* && $cur == *"lookup ${AWG_PEER_TABLE}"* ]]; then
      return 0
    fi
    die "ip rule priority ${AWG_PEER_RULE_PRIO} is already used: ${cur}"
  fi
  ip rule add to "$PEER_SUBNET" lookup "$AWG_PEER_TABLE" priority "$AWG_PEER_RULE_PRIO"
}

ensure_peer_route() {
  [[ -n ${PEER_SUBNET:-} ]] || return 0
  ensure_peer_rule
  # If awg0 goes away the device route disappears with it. The blackhole stays,
  # so this rule does not fall through to the LTE default or to Tailscale.
  ip route replace blackhole default table "$AWG_PEER_TABLE"
  if ip link show "$AWG_IF" >/dev/null 2>&1; then
    ip route replace "$PEER_SUBNET" dev "$AWG_IF" src "$AWG_ADDR_HOST" table "$AWG_PEER_TABLE"
  fi
}

ensure_endpoint_rule() {
  local cur
  cur=$(ip rule show priority "$AWG_ENDPOINT_RULE_PRIO" || true)
  if [[ -n $cur && $cur != *"to ${ENDPOINT_IP}"* ]]; then
    log "replacing ip rule priority ${AWG_ENDPOINT_RULE_PRIO}: ${cur}"
    ip rule del priority "$AWG_ENDPOINT_RULE_PRIO"
  fi
  if [[ -z $(ip rule show priority "$AWG_ENDPOINT_RULE_PRIO") ]]; then
    # Outer UDP to the server must use the main table (LTE), even if it is marked.
    ip rule add to "$ENDPOINT_IP" lookup main priority "$AWG_ENDPOINT_RULE_PRIO"
  fi
}

set_route() {
  local mode=$1
  if [[ $mode == up ]]; then
    ip route del blackhole default table "$AWG_TABLE" 2>/dev/null || true
    ip route replace default dev "$AWG_IF" src "$AWG_ADDR_HOST" table "$AWG_TABLE"
    return
  fi
  if [[ ${opt_strict:-true} == true ]]; then
    ip route del default table "$AWG_TABLE" 2>/dev/null || true
    ip route replace blackhole default table "$AWG_TABLE"
  else
    ip route del default table "$AWG_TABLE" 2>/dev/null || true
    ip route del blackhole default table "$AWG_TABLE" 2>/dev/null || true
  fi
}

rules_up() {
  ensure_fwmark_rule
  ensure_endpoint_rule
  ensure_peer_route
  set_route down
  if [[ ${opt_p2p:-false} == true ]]; then
    p2p_rules_up || log "awgp2p policy rules were not installed; main tunnel rules stay in place"
  fi
}

ha_state() {
  local entity=$1 body=$2 http
  [[ -n ${SUPERVISOR_TOKEN:-} ]] || return 0
  http=$(curl -sS -m 5 -o /dev/null -w '%{http_code}' -X POST \
    -H "Authorization: Bearer ${SUPERVISOR_TOKEN}" \
    -H "Content-Type: application/json" \
    -d "$body" \
    "http://supervisor/core/api/states/${entity}" || true)
  [[ $http == 200 || $http == 201 ]]
}

count_routed() {
  local ips
  ips=$(nft list set inet "$AWG_NFT" routed_v4 2>/dev/null | grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}' || true)
  if [[ -z $ips ]]; then
    printf '0'
  else
    printf '%s\n' "$ips" | sort -u | wc -l | tr -d '[:space:]'
  fi
}

p2p_tool() {
  if [[ -n ${AWG_TOOL:-} ]]; then
    command "$AWG_TOOL" "$@"
  else
    command awg "$@"
  fi
}

p2p_fail() {
  log "$1"
  return 1
}

prepare_p2p() {
  local home_ip host port keyfile tmp
  [[ $opt_p2p_listen =~ ^[0-9]+$ && $opt_p2p_listen -ge 1 && $opt_p2p_listen -le 65535 ]] ||
    p2p_fail "awgp2p listen port is invalid" || return 1
  valid_addr "$opt_p2p_address" || p2p_fail "awgp2p address is invalid" || return 1
  parse_host_port "$opt_p2p_hub" || p2p_fail "awgp2p hub endpoint must be ipv4:port or hostname:port" || return 1
  P2P_HUB_HOST=$PARSED_HOST
  P2P_HUB_PORT=$PARSED_PORT
  if valid_ipv4 "$P2P_HUB_HOST"; then
    P2P_HUB_IP=$P2P_HUB_HOST
  else
    P2P_HUB_IP=$(resolve_name "$P2P_HUB_HOST") ||
      p2p_fail "cannot resolve awgp2p hub ${P2P_HUB_HOST}" || return 1
  fi
  valid_key "$opt_p2p_hub_pub" || p2p_fail "awgp2p hub public key is invalid" || return 1
  valid_key "$opt_p2p_home_pub" || p2p_fail "awgp2p home public key is invalid" || return 1
  [[ $opt_p2p_hub_pub != "$opt_p2p_home_pub" ]] || p2p_fail "awgp2p hub and home public keys must differ" || return 1
  valid_cidr "$opt_p2p_hub_allowed" || p2p_fail "awgp2p hub AllowedIPs is invalid" || return 1
  valid_cidr "$opt_p2p_home_tunnel" || p2p_fail "awgp2p home tunnel address is invalid" || return 1
  valid_cidr "$opt_p2p_home_lan" || p2p_fail "awgp2p home LAN is invalid" || return 1
  [[ $opt_p2p_handshake =~ ^[0-9]+$ && $opt_p2p_handshake -ge 30 && $opt_p2p_handshake -le 3600 ]] ||
    p2p_fail "awgp2p handshake age is invalid" || return 1
  [[ $opt_p2p_signal =~ ^http://([0-9]{1,3}(\.[0-9]{1,3}){3}):([0-9]{1,5})(/[A-Za-z0-9._~/-]*)?$ ]] ||
    p2p_fail "awgp2p signal URL is invalid" || return 1
  host=${BASH_REMATCH[1]}
  port=${BASH_REMATCH[3]}
  valid_ipv4 "$host" || p2p_fail "awgp2p signal URL is invalid" || return 1
  [[ $port -ge 1 && $port -le 65535 ]] || p2p_fail "awgp2p signal URL is invalid" || return 1
  P2P_SIGNAL_IP=$host
  P2P_ADDR_HOST=${opt_p2p_address%%/*}
  P2P_NET=$(network_cidr "$P2P_ADDR_HOST" "${opt_p2p_address#*/}")
  ip_in_cidr "$P2P_SIGNAL_IP" "$P2P_NET" || p2p_fail "awgp2p signal host must be inside ${P2P_NET}" || return 1
  ip_in_cidr "$P2P_SIGNAL_IP" "$opt_p2p_hub_allowed" ||
    p2p_fail "awgp2p signal host must be inside hub AllowedIPs" || return 1
  home_ip=${opt_p2p_home_tunnel%%/*}
  ip_in_cidr "$home_ip" "$P2P_NET" || p2p_fail "awgp2p home tunnel address must be inside ${P2P_NET}" || return 1
  [[ $home_ip != "$P2P_ADDR_HOST" ]] || p2p_fail "awgp2p home tunnel address must not be this host" || return 1

  if [[ -z ${AWG_TOOL:-} ]] && ! command -v awg >/dev/null 2>&1; then
    p2p_fail "awgp2p needs the awg tool; leaving it down" || return 1
  fi
  mkdir -p "$AWG_DATA" || p2p_fail "awgp2p cannot create ${AWG_DATA}" || return 1
  keyfile="${AWG_DATA}/awgp2p.key"
  if [[ ! -s $keyfile ]]; then
    tmp=$(mktemp "${AWG_DATA}/awgp2p.key.XXXXXX") || p2p_fail "awgp2p key generation failed" || return 1
    chmod 600 "$tmp" || true
    if ! p2p_tool genkey >"$tmp"; then
      rm -f "$tmp"
      p2p_fail "awgp2p key generation failed" || return 1
    fi
    if [[ -s $keyfile ]]; then
      rm -f "$tmp"
    else
      mv "$tmp" "$keyfile" || p2p_fail "awgp2p key generation failed" || return 1
    fi
  fi
  chmod 600 "$keyfile" || true
  P2P_PRIV=$(tr -d '[:space:]' <"$keyfile") || return 1
  if ! valid_key "$P2P_PRIV"; then
    p2p_fail "awgp2p key file is invalid; not regenerating" || return 1
  fi
  P2P_PUB=$(printf '%s\n' "$P2P_PRIV" | p2p_tool pubkey | tr -d '[:space:]') ||
    p2p_fail "awgp2p public key could not be derived" || return 1
  valid_key "$P2P_PUB" || p2p_fail "awgp2p public key could not be derived" || return 1
  printf '%s\n' "$P2P_PUB" >"${AWG_DATA}/awgp2p.pub" || return 1
  chmod 644 "${AWG_DATA}/awgp2p.pub" || true
  log "awgp2p public key ${P2P_PUB}"
  P2P_ADDRESS=$opt_p2p_address
  P2P_LISTEN=$opt_p2p_listen
  P2P_HUB_PUB=$opt_p2p_hub_pub
  P2P_HOME_PUB=$opt_p2p_home_pub
  P2P_HOME_LAN=$opt_p2p_home_lan
  P2P_HOME_TUNNEL=$opt_p2p_home_tunnel
  P2P_SIGNAL=$opt_p2p_signal
  P2P_FRESH=$opt_p2p_handshake
  write_p2p_conf || return 1
  unset P2P_PRIV
}

write_p2p_conf() {
  local k
  {
    printf '[Interface]\n'
    printf 'PrivateKey = %s\n' "$P2P_PRIV"
    printf 'ListenPort = %s\n' "$opt_p2p_listen"
    for k in Jc Jmin Jmax S1 S2 S3 S4 H1 H2 H3 H4 I1 I2 I3 I4 I5 \
      HeaderProtectionKey ContentPaddingAddition RekeyAfterTime RekeyTimeout RejectAfterTime \
      KeepaliveTimeout MaxHandshakeAttempts RandomTrailers DisableCookies; do
      [[ -n ${IFACE[$k]+x} ]] && printf '%s = %s\n' "$k" "${IFACE[$k]}"
    done
    printf '\n[Peer]\n'
    printf 'PublicKey = %s\n' "$opt_p2p_hub_pub"
    printf 'Endpoint = %s\n' "${P2P_HUB_IP}:${P2P_HUB_PORT}"
    printf 'AllowedIPs = %s\n' "$opt_p2p_hub_allowed"
    printf 'PersistentKeepalive = %s\n' "$P2P_KEEPALIVE"
    printf '\n[Peer]\n'
    printf 'PublicKey = %s\n' "$opt_p2p_home_pub"
    printf 'AllowedIPs = %s, %s\n' "$opt_p2p_home_tunnel" "$opt_p2p_home_lan"
    printf 'PersistentKeepalive = %s\n' "$P2P_KEEPALIVE"
  } >"${AWG_RUN_DIR}/awgp2p.conf"
  chmod 600 "${AWG_RUN_DIR}/awgp2p.conf"
}

ensure_lookup_main_rule() {
  local prio=$1 dest=$2 cur
  [[ -n $dest ]] || return 0
  cur=$(ip rule show priority "$prio" 2>/dev/null || true)
  if [[ -n $cur ]]; then
    if [[ $cur == *"to ${dest} "* || $cur == *"to ${dest}" ]]; then
      [[ $cur == *"lookup main"* ]] && return 0
    fi
    if [[ $cur == *"lookup main"* ]]; then
      ip rule del priority "$prio" || return 1
    else
      log "ip rule priority ${prio} is already used: ${cur}"
      return 1
    fi
  fi
  ip rule add to "$dest" lookup main priority "$prio"
}

p2p_rules_up() {
  ensure_lookup_main_rule "$P2P_NET_RULE_PRIO" "$P2P_NET" || return 1
  ensure_lookup_main_rule "$P2P_HUB_RULE_PRIO" "$P2P_HUB_IP" || return 1
}

p2p_kill_pidfile() {
  local file=$1 needle=$2 pid comm
  [[ -f $file ]] || return 0
  pid=$(tr -cd '0-9' <"$file" || true)
  rm -f "$file"
  [[ -n $pid && -r /proc/$pid/cmdline ]] || return 0
  comm=$(tr '\0' ' ' </proc/"$pid"/cmdline || true)
  if [[ $comm == *"$needle"* ]]; then
    kill "$pid" 2>/dev/null || true
    local _
    for _ in 1 2 3 4 5 6 7 8 9 10; do
      [[ -d /proc/$pid ]] || break
      sleep 0.1
    done
  fi
}

p2p_cleanup() {
  p2p_kill_pidfile "${AWG_RUN_DIR}/p2p-sup.pid" awg-p2p
  p2p_kill_pidfile "${AWG_RUN_DIR}/p2p.pid" awgp2p
  if ip link show "$P2P_IF" >/dev/null 2>&1; then
    ip link del "$P2P_IF" 2>/dev/null || true
  fi
  rm -f "/var/run/amneziawg/${P2P_IF}.sock"
  delete_our_rule "$P2P_NET_RULE_PRIO" "lookup main"
  delete_our_rule "$P2P_HOME_EP_RULE_PRIO" "lookup main"
  delete_our_rule "$P2P_HUB_RULE_PRIO" "lookup main"
  rm -f "${AWG_RUN_DIR}/p2p.endpoint" "${AWG_RUN_DIR}/p2p-rp.warned"
  return 0
}

p2p_kill_go() {
  if [[ -n ${p2p_go:-} ]]; then
    kill "$p2p_go" 2>/dev/null || true
    wait "$p2p_go" 2>/dev/null || true
    p2p_go=""
  fi
  rm -f "${AWG_RUN_DIR}/p2p.pid"
}

p2p_start_go() {
  local ready=0
  p2p_kill_go
  if ip link show "$P2P_IF" >/dev/null 2>&1; then
    ip link del "$P2P_IF" 2>/dev/null || true
  fi
  rm -f "/var/run/amneziawg/${P2P_IF}.sock"
  mkdir -p /var/run/amneziawg
  amneziawg-go -f "$P2P_IF" &
  p2p_go=$!
  printf '%s\n' "$p2p_go" >"${AWG_RUN_DIR}/p2p.pid"
  local _
  for _ in $(seq 1 100); do
    if [[ -S /var/run/amneziawg/${P2P_IF}.sock ]]; then
      ready=1
      break
    fi
    kill -0 "$p2p_go" 2>/dev/null || break
    sleep 0.1
  done
  if [[ $ready -ne 1 ]]; then
    p2p_kill_go
    return 1
  fi
  p2p_tool setconf "$P2P_IF" "${AWG_RUN_DIR}/awgp2p.conf" || { p2p_kill_go; return 1; }
  ip link set "$P2P_IF" up || { p2p_kill_go; return 1; }
  ip addr replace "$P2P_ADDRESS" dev "$P2P_IF" || { p2p_kill_go; return 1; }
  ip link set dev "$P2P_IF" mtu "$P2P_MTU" || { p2p_kill_go; return 1; }
  if ! sysctl -w "net.ipv4.conf.${P2P_IF}.rp_filter=2" >/dev/null 2>&1; then
    if [[ ! -f ${AWG_RUN_DIR}/p2p-rp.warned ]]; then
      log "could not set rp_filter=2 on ${P2P_IF}; if direct-tunnel replies are dropped, set it on the host"
      : >"${AWG_RUN_DIR}/p2p-rp.warned"
    fi
  fi
  sysctl -w "net.ipv6.conf.${P2P_IF}.disable_ipv6=1" >/dev/null 2>&1 || true
  return 0
}

p2p_unexclude() {
  nft_exclude_drop "$1"
}

p2p_set_home_endpoint() {
  local ep=$1 ip port live prev prev_ip
  [[ $ep == *:* && $ep != *'['* ]] || return 1
  ip=${ep%:*}
  port=${ep##*:}
  valid_ipv4 "$ip" || return 1
  [[ $port =~ ^[0-9]+$ && $port -ge 1 && $port -le 65535 ]] || return 1
  live=$(p2p_tool show "$P2P_IF" endpoints 2>/dev/null | awk -F '\t' -v k="$P2P_HOME_PUB" '$1 == k { print $2; exit }' || true)
  if [[ $live != "$ep" ]]; then
    p2p_tool set "$P2P_IF" peer "$P2P_HOME_PUB" endpoint "$ep" || return 1
    log "awgp2p home endpoint ${ep}"
  fi
  ensure_lookup_main_rule "$P2P_HOME_EP_RULE_PRIO" "$ip" || return 1
  prev=""
  if [[ -f ${AWG_RUN_DIR}/p2p.endpoint ]]; then
    prev=$(tr -d '[:space:]' <"${AWG_RUN_DIR}/p2p.endpoint")
  fi
  if [[ $prev != "$ep" ]]; then
    prev_ip=${prev%:*}
    if [[ -n $prev_ip && $prev_ip != "$ip" ]]; then
      p2p_unexclude "$prev_ip"
    fi
    nft_exclude_add "$ip"
    printf '%s\n' "$ep" >"${AWG_RUN_DIR}/p2p.endpoint"
  fi
}

p2p_update_endpoint() {
  local body spub sep found=""
  if ! body=$(curl -fsS --proto =http --max-redirs 0 --max-filesize 100000 -m 5 --interface "$P2P_IF" "$P2P_SIGNAL" 2>/dev/null); then
    if [[ ${p2p_signal_state:-} != fail ]]; then
      log "awgp2p signal unreachable"
      p2p_signal_state=fail
    fi
    return 0
  fi
  if [[ ${p2p_signal_state:-} == fail ]]; then
    log "awgp2p signal reachable"
  fi
  p2p_signal_state=ok
  while read -r spub sep _; do
    spub=$(trim "$spub")
    [[ -z $spub || $spub == \#* ]] && continue
    [[ $spub == "$P2P_HOME_PUB" ]] || continue
    found=$(trim "$sep")
    break
  done <<<"$body"
  if [[ -z $found ]]; then
    if [[ ${p2p_home_seen:-} != miss ]]; then
      log "awgp2p home peer is not in the signal"
      p2p_home_seen=miss
    fi
    return 0
  fi
  if [[ ${p2p_home_seen:-} == miss ]]; then
    log "awgp2p home peer is in the signal"
  fi
  p2p_home_seen=hit
  if ! p2p_set_home_endpoint "$found"; then
    if [[ ${p2p_set_state:-} != fail ]]; then
      log "awgp2p could not set the home endpoint"
      p2p_set_state=fail
    fi
    return 0
  fi
  p2p_set_state=ok
}

p2p_home_handshake() {
  p2p_tool show "$P2P_IF" latest-handshakes 2>/dev/null | awk -F '\t' -v k="$P2P_HOME_PUB" '$1 == k { print $2; exit }'
}

p2p_hub_handshake() {
  p2p_tool show "$P2P_IF" latest-handshakes 2>/dev/null | awk -F '\t' -v k="$P2P_HUB_PUB" '$1 == k { print $2; exit }'
}

p2p_write_hub_endpoint() {
  local conf="${AWG_RUN_DIR}/awgp2p.conf"
  [[ -f $conf ]] || return 0
  sed -i "s/^Endpoint = .*/Endpoint = ${P2P_HUB_IP}:${P2P_HUB_PORT}/" "$conf"
}

refresh_endpoint() {
  local new old
  [[ ${ENDPOINT_HOST:-} != "${ENDPOINT_IP:-}" ]] || return 0
  if handshake_is_fresh "$(awg0_handshake)" "$AWG_HANDSHAKE_MAX_AGE"; then
    return 0
  fi
  new=$(resolve_name "$ENDPOINT_HOST") || {
    log "endpoint ${ENDPOINT_HOST} did not resolve; keeping ${ENDPOINT_IP}"
    return 0
  }
  [[ $new == "$ENDPOINT_IP" ]] && return 0
  log "endpoint ${ENDPOINT_HOST} changed from ${ENDPOINT_IP} to ${new}"
  old=$ENDPOINT_IP
  ENDPOINT_IP=$new
  nft_exclude_drop "$old"
  nft_exclude_add "$ENDPOINT_IP"
  ensure_endpoint_rule
  awg set "$AWG_IF" peer "$PEER_PUB" endpoint "${ENDPOINT_IP}:${ENDPOINT_PORT}"
  write_runtime_env
}

refresh_p2p_hub() {
  local new old
  [[ ${opt_p2p:-false} == true ]] || return 0
  [[ ${P2P_HUB_HOST:-} != "${P2P_HUB_IP:-}" ]] || return 0
  if handshake_is_fresh "$(p2p_hub_handshake)" "$AWG_HANDSHAKE_MAX_AGE"; then
    return 0
  fi
  new=$(resolve_name "$P2P_HUB_HOST") || {
    log "awgp2p hub ${P2P_HUB_HOST} did not resolve; keeping ${P2P_HUB_IP}"
    return 0
  }
  [[ $new == "$P2P_HUB_IP" ]] && return 0
  log "awgp2p hub ${P2P_HUB_HOST} changed from ${P2P_HUB_IP} to ${new}"
  old=$P2P_HUB_IP
  P2P_HUB_IP=$new
  nft_exclude_drop "$old"
  nft_exclude_add "$P2P_HUB_IP"
  ensure_lookup_main_rule "$P2P_HUB_RULE_PRIO" "$P2P_HUB_IP" ||
    log "awgp2p hub ip rule was not updated"
  if ip link show "$P2P_IF" >/dev/null 2>&1; then
    p2p_tool set "$P2P_IF" peer "$P2P_HUB_PUB" endpoint "${P2P_HUB_IP}:${P2P_HUB_PORT}" ||
      log "awgp2p could not set the hub endpoint"
  fi
  p2p_write_hub_endpoint
  write_runtime_env
}

p2p_route_on() {
  ip route replace "$P2P_HOME_LAN" dev "$P2P_IF" src "$P2P_ADDR_HOST" metric "$P2P_ROUTE_METRIC" || return 1
  ip route replace "$P2P_HOME_LAN" dev "$P2P_IF" src "$P2P_ADDR_HOST" metric "$P2P_ROUTE_METRIC" table "$AWG_TABLE" || return 1
  ip route replace "$P2P_HOME_LAN" dev "$P2P_IF" src "$P2P_ADDR_HOST" metric "$P2P_ROUTE_METRIC" table "$AWG_PEER_TABLE" || return 1
}

p2p_route_off() {
  ip route del "$P2P_HOME_LAN" dev "$P2P_IF" 2>/dev/null || true
  ip route del "$P2P_HOME_LAN" dev "$P2P_IF" table "$AWG_TABLE" 2>/dev/null || true
  ip route del "$P2P_HOME_LAN" dev "$P2P_IF" table "$AWG_PEER_TABLE" 2>/dev/null || true
}

p2p_update_route() {
  local hs now fresh=0
  hs=$(p2p_home_handshake 2>/dev/null || true)
  now=$(date +%s)
  if [[ ${hs:-} =~ ^[0-9]+$ && $hs -gt 0 && $((now - hs)) -lt ${P2P_FRESH:-150} ]]; then
    fresh=1
  fi
  if [[ $fresh -eq 1 ]]; then
    if p2p_route_on; then
      if [[ ${p2p_route_state:-} != on ]]; then
        log "awgp2p home handshake fresh; ${P2P_HOME_LAN} via ${P2P_IF}"
        p2p_route_state=on
      fi
    fi
    return 0
  fi
  if [[ ${p2p_route_state:-} == on ]]; then
    p2p_route_off
    log "awgp2p home handshake stale; ${P2P_HOME_LAN} falls back"
    p2p_route_state=off
  fi
}
