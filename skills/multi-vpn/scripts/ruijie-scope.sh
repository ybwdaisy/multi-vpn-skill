#!/bin/sh
# Executed as a fixed launchd program, never sourced from a user-writable path.
# The installer substitutes only a numeric uid and a validated home directory.
set -eu
export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C
umask 022
owner=__UID__
lease=__LEASE__
ledger=/var/run/io.github.ybwdaisy.multi-vpn.scope.$owner
prefixes='0.0.0.0/2 64.0.0.0/2 128.0.0.0/2 192.0.0.0/2'
valid() {
  printf '%s\n' "$1" | grep -Eq '^en[0-9]+$' &&
    printf '%s\n' "$2" | awk -F. 'NF!=4 {exit 1} {for(i=1;i<=4;i++) if($i !~ /^[0-9]+$/ || $i>255) exit 1}'
}
# Do not infer ownership from a route lookup: require the exact scoped prefix.
existing() {
  netstat -rn -f inet | awk -v nic="$1" -v prefix="$2" '
    $4==nic && $3~/I/ && $3~/S/ && $1~/\/2$/ {
      split($1,a,"/"); split(a[1],b,"."); sub(/\..*/,"",prefix)
      if (b[1]==prefix && !b[2] && !b[3] && !b[4]) print $2
    }'
}
remove_owned() {
  [ -f "$ledger" ] || return 0
  while read -r nic gw p; do
    valid "$nic" "$gw" || exit 1
    case " $prefixes " in *" $p "*) ;; *) exit 1 ;; esac
    if [ "$(existing "$nic" "$p")" = "$gw" ]; then
      route -n delete -net "$p" -ifscope "$nic" "$gw" >/dev/null
    fi
  done < "$ledger"
  rm -f "$ledger"
}
eligible() {
  [ "$(stat -f %u /dev/console)" = "$owner" ] || return 1
  stamp=$(stat -f '%u %m %HT' "$lease" 2>/dev/null) || return 1
  printf '%s\n' "$stamp" | awk -v uid="$owner" -v now="$(date +%s)" '
    $1==uid && $3=="Regular" && $4=="File" && now>=$2 && now-$2<28 {ok=1}
    END {exit !ok}' || return 1
  service=$(scutil --nc list | awk '/\(Connected\)/ && /VPN \(cn\.com\.ruijie\.sslvpn(\.macosnetworkext)?\)/ {for(i=1;i<=NF;i++)if(length($i)==36) print $i}')
  printf '%s\n' "$service" | grep -Eq '^[0-9A-Fa-f-]{36}$' && [ "${#service}" = 36 ] || return 1
  dev=$(scutil --nc status "$service" | awk '$1=="InterfaceName" && $3~/^utun[0-9]+$/ {print $3; exit}')
  [ -n "$dev" ] || return 1
  netstat -rn -f inet | awk -v d="$dev" '$4==d && $1=="0/1" {a=1} $4==d && $1=="128.0/1" {b=1} END {exit !(a && b)}' || return 1
  physical=$(route -n get default) || return 1
  iface=$(printf '%s\n' "$physical" | awk '$1=="interface:" {print $2}')
  gateway=$(printf '%s\n' "$physical" | awk '$1=="gateway:" {print $2}')
  valid "$iface" "$gateway"
}
if [ "${1:-}" = remove ] || ! eligible; then remove_owned; exit 0; fi
if [ -f "$ledger" ] && ! awk -v n="$iface" -v g="$gateway" '$1!=n || $2!=g {exit 1}' "$ledger"; then remove_owned; fi
trap 'remove_owned' EXIT
trap 'exit 1' HUP INT TERM
for prefix in $prefixes; do
  found=$(existing "$iface" "$prefix")
  if [ -n "$found" ]; then
    [ "$found" = "$gateway" ] && grep -Fqx "$iface $gateway $prefix" "$ledger" || exit 1
    continue
  fi
  # macOS route can exit successfully while reporting EEXIST on stderr.
  msg=$(route -n add -net "$prefix" -ifscope "$iface" "$gateway" 2>&1)
  case "$msg" in *File\ exists*|*not\ in\ table*) exit 1;; esac
  printf '%s %s %s\n' "$iface" "$gateway" "$prefix" >> "$ledger"
  [ "$(existing "$iface" "$prefix")" = "$gateway" ] || exit 1
done
trap - EXIT
