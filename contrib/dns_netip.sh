#!/usr/bin/env sh
# shellcheck disable=SC2034
dns_netip_info='netip.cc
Site: netip.cc
Docs: https://github.com/jameshunt/netip.cc#acme-challenges
Options:
 NETIP_KEY Shared secretbox key (hex, from `netip --keygen`). Required.
 NETIP_SERVER Authoritative server to install the challenge on, host or host:port. Required.
 NETIP_BIN Path to the netip binary used for signing. Default: netip (on PATH).
 NETIP_FRESH Seconds the challenge stays valid (setup-query replay window AND how long the TXT is served before it ages out). Default: 300.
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

  # Sign the token into a setup name.  Capture the signer's own output
  # (stdout *and* stderr) so that when it fails we can show netip's actual
  # complaint (bad key, bad --fresh, missing binary) instead of a useless
  # generic message.  On success netip prints only the setup name.
  _debug "Signing token with $NETIP_BIN (fresh=${NETIP_FRESH}s)"
  _setupname=$("$NETIP_BIN" -k "$NETIP_KEY" -f "$NETIP_FRESH" \
    --token "$txtvalue" -d "$_subject" 2>&1)
  _signrc=$?
  case "$_signrc:$_setupname" in
  0:_acme-challenge.*)
    : # signed cleanly
    ;;
  *)
    _err "netip --token signing failed (exit $_signrc):"
    _err "  ${_setupname:-<no output>}"
    _err "NETIP_KEY must be the 64-hex-char string from 'netip --keygen',"
    _err "matching the server's --key; NETIP_BIN ('$NETIP_BIN') must be a"
    _err "netip new enough to support --token."
    return 1
    ;;
  esac
  _debug setupname "$_setupname"

  # Resolving the signed name as IN A is what installs the challenge.  We must
  # aim the query straight at the authoritative server (bypassing caches), and
  # do it promptly — the signature is only valid for NETIP_FRESH seconds.
  _info "Installing challenge on $NETIP_SERVER"
  if ! _netip_resolve A "$_setupname" >/dev/null; then
    _err "Failed to send install query to $NETIP_SERVER"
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
    _err "This often means the sealed query expired in flight (raise NETIP_FRESH),"
    _err "the shared key does not match the server's --key, or UDP/53 was blocked."
    return 1
    ;;
  esac
}

# Usage: dns_netip_rm  _acme-challenge.1.2.3.4.netip.cc  "token-value"
#
# netip has no delete operation.  Each installed challenge carries the
# expiry from its signed setup query and ages out on its own at that
# deadline (NETIP_FRESH seconds after signing), so there is nothing to
# actively remove.  We log and succeed so acme.sh does not treat cleanup as
# a failure.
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
  NETIP_KEY="${NETIP_KEY:-$(_readaccountconf_mutable NETIP_KEY)}"
  NETIP_SERVER="${NETIP_SERVER:-$(_readaccountconf_mutable NETIP_SERVER)}"
  NETIP_BIN="${NETIP_BIN:-$(_readaccountconf_mutable NETIP_BIN)}"
  NETIP_FRESH="${NETIP_FRESH:-$(_readaccountconf_mutable NETIP_FRESH)}"

  if [ -z "$NETIP_KEY" ] || [ -z "$NETIP_SERVER" ]; then
    NETIP_KEY=""
    NETIP_SERVER=""
    _err "NETIP_KEY and NETIP_SERVER must be set."
    _err "  export NETIP_KEY=\"\$(netip --keygen)\"   # the zone's shared secret"
    _err "  export NETIP_SERVER=\"198.51.100.10\"      # or 198.51.100.10:5353"
    return 1
  fi

  # Strip any stray whitespace (trailing newline from a config file, a
  # copy-paste space) so validation sees the key the way netip will.
  NETIP_KEY=$(printf %s "$NETIP_KEY" | tr -d '[:space:]')

  # netip's --key is exactly 64 hex characters (what `netip --keygen`
  # prints).  Validate here so a malformed key fails with a clear message
  # instead of an opaque signing error later.
  case "$NETIP_KEY" in
  *[!0-9A-Fa-f]*)
    _err "NETIP_KEY contains non-hex characters; it must be the 64 hex-digit"
    _err "key from 'netip --keygen' (the same value as the server's --key)."
    return 1
    ;;
  esac
  if [ "${#NETIP_KEY}" -ne 64 ]; then
    _err "NETIP_KEY is ${#NETIP_KEY} characters; it must be exactly 64 hex"
    _err "digits (from 'netip --keygen', matching the server's --key)."
    return 1
  fi

  # Defaults for the optional knobs.
  [ -n "$NETIP_BIN" ] || NETIP_BIN="netip"
  # NETIP_FRESH now bounds both the setup-query replay window AND how long
  # the installed TXT is served (it ages out at the signed deadline), so the
  # default must comfortably exceed acme.sh's propagation wait plus the CA's
  # validation time.
  [ -n "$NETIP_FRESH" ] || NETIP_FRESH="300"

  if ! _exists "$NETIP_BIN"; then
    _err "netip binary '$NETIP_BIN' not found; set NETIP_BIN to its path."
    return 1
  fi

  # Pick a DNS query tool once.
  if _exists dig; then
    _netip_dig="dig"
  elif _exists drill; then
    _netip_dig="drill"
  else
    _err "Need 'dig' or 'drill' on PATH to talk to the netip server."
    return 1
  fi

  # Persist for subsequent runs / renewals.
  _saveaccountconf_mutable NETIP_KEY "$NETIP_KEY"
  _saveaccountconf_mutable NETIP_SERVER "$NETIP_SERVER"
  _saveaccountconf_mutable NETIP_BIN "$NETIP_BIN"
  _saveaccountconf_mutable NETIP_FRESH "$NETIP_FRESH"

  # Split NETIP_SERVER into host + optional port for the query tool.
  _netip_host=$(echo "$NETIP_SERVER" | cut -d: -f1)
  case "$NETIP_SERVER" in
  *:*) _netip_port=$(echo "$NETIP_SERVER" | cut -d: -f2) ;;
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
  case "$_netip_dig" in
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
