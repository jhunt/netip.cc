#!/usr/bin/env sh
# shellcheck disable=SC2034
dns_netip_info='netip.cc
Site: netip.cc
Docs: https://github.com/jameshunt/netip.cc#acme-challenges
Options:
 NETIP_Key Shared secretbox key (hex, from `netip --keygen`). Required.
 NETIP_Server Authoritative server to install the challenge on, host or host:port. Required.
 NETIP_Bin Path to the netip binary used for signing. Default: netip (on PATH).
 NETIP_Fresh Seconds the signed setup query stays valid. Default: 30.
Issues: operator must share the zone secret with the acme.sh host
'

########  Public functions  ####################################################

# Usage: dns_netip_add  _acme-challenge.1.2.3.4.netip.cc  "token-value"
#
# netip has no management API: you publish a _acme-challenge TXT record by
# resolving a cryptographically signed A-record name against the running
# server.  We therefore (1) sign the token into a setup name with the shared
# key via the `netip` binary, then (2) resolve that name as IN A directly
# against the authoritative server, which installs the challenge.
dns_netip_add() {
  fulldomain=$1
  txtvalue=$2
  _info "Using netip.cc DNS-01"
  _debug fulldomain "$fulldomain"
  _debug txtvalue "$txtvalue"

  if ! _netip_getconf; then
    return 1
  fi

  # The subject is the name whose _acme-challenge we are setting, i.e. the
  # fulldomain with its leading "_acme-challenge." label removed.  netip's
  # signer takes that subject via -d and emits the full setup name.
  #
  # acme.sh always hands us an "_acme-challenge."-prefixed name.  If that ever
  # stops being true the subject would be wrong and netip would bind the token
  # to the wrong name (a silent mis-install), so refuse to guess and bail loud.
  case "$fulldomain" in
  _acme-challenge.?*)
    _subject=$(echo "$fulldomain" | sed -e 's/^_acme-challenge\.//')
    ;;
  *)
    _err "=============================================================="
    _err "netip: fulldomain '$fulldomain' is not '_acme-challenge.<name>'!"
    _err "This breaks the subject assumption this plugin relies on;"
    _err "refusing to install a challenge at the wrong name."
    _err "If acme.sh's calling convention changed, this plugin needs a fix."
    _err "=============================================================="
    return 1
    ;;
  esac
  _debug subject "$_subject"

  _debug "Signing token with $NETIP_Bin (fresh=${NETIP_Fresh}s)"
  _setupname=$("$NETIP_Bin" -k "$NETIP_Key" -f "$NETIP_Fresh" \
    --token "$txtvalue" -d "$_subject" 2>/dev/null)
  if [ -z "$_setupname" ]; then
    _err "netip --token signing failed (check NETIP_Key / NETIP_Bin)"
    return 1
  fi
  _debug setupname "$_setupname"

  # Resolving the signed name as IN A is what installs the challenge.  We must
  # aim the query straight at the authoritative server (bypassing caches), and
  # do it promptly — the signature is only valid for NETIP_Fresh seconds.
  _info "Installing challenge on $NETIP_Server"
  if ! _netip_resolve A "$_setupname" >/dev/null; then
    _err "Failed to send install query to $NETIP_Server"
    return 1
  fi

  # Confirm the authoritative server now serves the token as TXT.
  _got=$(_netip_resolve TXT "$fulldomain")
  _debug "server TXT" "$_got"
  case "$_got" in
  *"$txtvalue"*)
    _info "Challenge installed and verified at the authority."
    return 0
    ;;
  *)
    _err "Install query sent but authority is not serving the token."
    _err "Got: $_got"
    _err "This often means the sealed query expired in flight (raise NETIP_Fresh),"
    _err "the shared key does not match the server's --key, or UDP/53 was blocked."
    return 1
    ;;
  esac
}

# Usage: dns_netip_rm  _acme-challenge.1.2.3.4.netip.cc  "token-value"
#
# netip has no delete operation.  Installed challenges live in a fixed-size
# ring buffer (8192 entries) and simply age out as new ones are installed or
# when the server restarts; there is nothing to actively remove.  We log and
# succeed so acme.sh does not treat cleanup as a failure.
dns_netip_rm() {
  fulldomain=$1
  txtvalue=$2
  _info "Using netip.cc DNS-01"
  _debug fulldomain "$fulldomain"
  _debug txtvalue "$txtvalue"
  _info "netip has no TXT delete; challenge will age out of the cache. Nothing to do."
  return 0
}

########  Private helpers  #####################################################

# Load + validate configuration, persisting it to the account conf.
_netip_getconf() {
  NETIP_Key="${NETIP_Key:-$(_readaccountconf_mutable NETIP_Key)}"
  NETIP_Server="${NETIP_Server:-$(_readaccountconf_mutable NETIP_Server)}"
  NETIP_Bin="${NETIP_Bin:-$(_readaccountconf_mutable NETIP_Bin)}"
  NETIP_Fresh="${NETIP_Fresh:-$(_readaccountconf_mutable NETIP_Fresh)}"

  if [ -z "$NETIP_Key" ] || [ -z "$NETIP_Server" ]; then
    NETIP_Key=""
    NETIP_Server=""
    _err "NETIP_Key and NETIP_Server must be set."
    _err "  export NETIP_Key=\"\$(netip --keygen)\"   # the zone's shared secret"
    _err "  export NETIP_Server=\"198.51.100.10\"      # or 198.51.100.10:5353"
    return 1
  fi

  # Defaults for the optional knobs.
  [ -n "$NETIP_Bin" ] || NETIP_Bin="netip"
  [ -n "$NETIP_Fresh" ] || NETIP_Fresh="30"

  if ! _exists "$NETIP_Bin"; then
    _err "netip binary '$NETIP_Bin' not found; set NETIP_Bin to its path."
    return 1
  fi

  # Pick a DNS query tool once.
  if _exists dig; then
    NETIP_Dig="dig"
  elif _exists drill; then
    NETIP_Dig="drill"
  else
    _err "Need 'dig' or 'drill' on PATH to talk to the netip server."
    return 1
  fi

  # Persist for subsequent runs / renewals.
  _saveaccountconf_mutable NETIP_Key "$NETIP_Key"
  _saveaccountconf_mutable NETIP_Server "$NETIP_Server"
  _saveaccountconf_mutable NETIP_Bin "$NETIP_Bin"
  _saveaccountconf_mutable NETIP_Fresh "$NETIP_Fresh"

  # Split NETIP_Server into host + optional port for the query tool.
  _netip_host=$(echo "$NETIP_Server" | cut -d: -f1)
  case "$NETIP_Server" in
  *:*) _netip_port=$(echo "$NETIP_Server" | cut -d: -f2) ;;
  *) _netip_port=53 ;;
  esac
  _debug2 netip_host "$_netip_host"
  _debug2 netip_port "$_netip_port"
  return 0
}

# _netip_resolve <TYPE> <NAME> -> prints the short answer, aimed at the authority
_netip_resolve() {
  _type=$1
  _name=$2
  case "$NETIP_Dig" in
  dig)
    dig +short -p "$_netip_port" "$_type" "$_name" "@$_netip_host"
    ;;
  drill)
    # drill has no +short; strip to the answer rdata.
    drill -p "$_netip_port" "$_name" "@$_netip_host" "$_type" |
      awk -v t="$_type" '$4==t {print $5}'
    ;;
  esac
}
