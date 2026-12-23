#!/bin/sh
# AX9000 / fw3. Supplied on stdin, never installed. Only writes one named
# service rule. The existing sync rule is the anchor, never a write target.
set -eu
umask 077
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
op=$1
proto=$2
port=$3
nas=$4
sync=$5
base=firewall.layolink_v6
cfg=/etc/config/firewall
lock=/tmp/layolink-ports.lock
why=profile
installing=0
runtime=0
original=0
stage=''
work=''
die() { why=$1; exit 1; }
get() { uci -q get "$1"; }
tag() { printf 'LayoLink-SVC-%s-%s' "$1" "$2"; }
# Use -C and -D with the full match, never delete by an unstable index.
rule() {
    rp=$1
    rn=$2
    shift 2
    ip6tables "$@" -p "$rp" -d "$target" -m "$rp" --dport "$rn" \
      -m comment --comment "!fw3: $(tag "$rp" "$rn")" -j zone_lan_dest_ACCEPT
}
insert() {
    ip6tables -S zone_wan_forward > "$work/order" || return 1
    tail -1 "$work/order" | grep -q ' -j zone_wan_dest_REJECT$' || return 1
    n=$(grep -c '^-A ' "$work/order") || return 1
    [ "$n" -gt 1 ] || return 1
    rule "$proto" "$port" -I zone_wan_forward "$n"
}
swap_config() {
    stage=$(mktemp /etc/layolink-fw.XXXXXX) || return 1
    cp -p "$1" "$stage" || return 1
    cmp -s "$2" "$cfg" || return 1
    clean_config || return 1
    mv -f "$stage" "$cfg" || return 1
    stage=''
    cmp -s "$1" "$cfg"
}
clean_config() {
    for package in firewall dhcp ipv6; do
        delta=$(uci -q changes "$package") || return 1
        [ -z "$delta" ] || return 1
    done
}
undo() {
    # Do not replace edits from another administrator, even on failure.
    if [ "$installing" = 1 ] && ! cmp -s "$work/before" "$cfg"; then
        swap_config "$work/before" "$work/new/firewall" || return 1
    fi
    if [ "$runtime" = 1 ]; then
        if rule "$proto" "$port" -C zone_wan_forward 2>/dev/null; then
            if [ "$original" = 0 ]; then rule "$proto" "$port" -D zone_wan_forward || return 1; fi
        else
            [ "$?" = 1 ] || return 1
            if [ "$original" = 1 ]; then insert || return 1; fi
        fi
    fi
    return 0
}
finish() {
    result=$?
    trap - EXIT HUP INT TERM
    set +e
    if [ "$result" != 0 ]; then
        undo || why=rollback
        printf 'ERR %s\n' "$why"
    fi
    [ -z "$stage" ] || rm -f "$stage"
    case "$work" in /tmp/layolink-ports.??????) rm -rf "$work";; esac
    rmdir "$lock"
    exit "$result"
}

case "$op:$proto:$port" in
    inspect:none:0) ;;
    open:tcp:*|open:udp:*|close:tcp:*|close:udp:*)
        case "$port" in ''|0*|*[!0-9]*|2049|2375|2376|3306|3389|5432|5900|6379|9443|9999|18443|18444|"$sync") exit 1;; esac
        [ "$port" -ge 1024 ] && [ "$port" -le 65535 ] || exit 1 ;;
    *) exit 1 ;;
esac
mkdir "$lock" 2>/dev/null || { echo 'ERR busy'; exit 1; }
trap finish EXIT
trap 'exit 1' HUP INT TERM
work=$(mktemp -d /tmp/layolink-ports.XXXXXX)
[ -f "$cfg" ] && [ ! -L "$cfg" ] || die profile
clean_config || die busy
cp -p "$cfg" "$work/before"
target=$(get "$base.dest_ip")

check_anchor() {
    clean_config || die busy
    [ "$(get ipv6.settings.firewall)" = 1 ]
    [ "$(get ipv6.settings.mode)" = native ]
    [ "$(get "$base")" = rule ]
    [ "$(get "$base.family")" = ipv6 ]
    [ "$(get "$base.src")" = wan ]
    [ "$(get "$base.dest")" = lan ]
    [ "$(get "$base.proto")" = tcp ]
    [ "$(get "$base.target")" = ACCEPT ]
    [ "$(get "$base.dest_port")" = "$sync" ]
    [ "$(get "$base.dest_ip")" = "$target" ]
    [ "$(get "$base.name")" = "Layolink-NAS-$sync" ]
    ip6tables -C FORWARD -i pppoe-wan -m comment --comment '!fw3' -j zone_wan_forward
    ip6tables -C zone_lan_dest_ACCEPT -o br-lan -m comment --comment '!fw3' -j ACCEPT
    ip6tables -C zone_wan_forward -p tcp -d "$target" -m tcp --dport "$sync" \
      -m comment --comment "!fw3: Layolink-NAS-$sync" -j zone_lan_dest_ACCEPT
    ip6tables -S zone_wan_forward | tail -1 | grep -q ' -j zone_wan_dest_REJECT$'
    /etc/init.d/firewall enabled
}
check_anchor
# Derive the suffix from the NAS's existing DHCPv6 reservation, never from
# user-supplied text or a transient public IPv6 prefix.
why=lease
uci -q show dhcp > "$work/hosts"
binding=$(awk -F= -v addr="$nas" '{
    v=$2; gsub(/\047/,"",v)
    if ($1 ~ /^dhcp\.[A-Za-z0-9_]+\.ip$/ && v==addr) {sub(/\.ip$/,"",$1);print $1}
}' "$work/hosts")
printf '%s\n' "$binding" | grep -Eq '^dhcp\.[A-Za-z0-9_]+$'
[ "$(get "$binding")" = host ]
[ "$(get "$binding.ip")" = "$nas" ]
hostid=$(get "$binding.hostid")
printf '%s\n' "$hostid" | grep -Eq '^[1-9a-f][0-9a-f]{0,3}$'
[ "$target" = "::$hostid/::ffff:ffff:ffff:ffff" ]
check_lease() {
    duid=$(get "$binding.duid")
    [ -n "$duid" ]
    assigned=$(printf '%d' "0x$hostid")
    owner=$(ubus call dhcp ipv6leases | jsonfilter -e "@.device[\"br-lan\"].leases[@.assigned=$assigned].duid")
    [ "$owner" = "$duid" ]
}
# An offline service must still be revocable.
if [ "$op" = open ]; then check_lease; fi

snapshot() {
    uci -q show firewall > "$work/saved"
    ip6tables -S zone_wan_forward > "$work/active"
    fw3 -6 print > "$work/v6" 2>/dev/null
    fw3 -4 print > "$work/v4" 2>/dev/null
    if grep -Fq 'LayoLink-SVC-' "$work/v4"; then die drift; fi
    # Union of named sections and runtime tags, including interrupted writes.
    awk -F'[.=]' '/^firewall\.layolink_svc_[^.]*=/ {s=$2;sub(/^layolink_svc_/,"",s);gsub(/_/," ",s);print s}' "$work/saved" > "$work/ids"
    awk '/LayoLink-SVC-/ {sub(/^.*LayoLink-SVC-/,"");sub(/[^a-z0-9-].*$/,"");gsub(/-/," ");print}' "$work/active" >> "$work/ids"
    sort -u "$work/ids" > "$work/keys"
    [ "$(wc -l < "$work/keys")" -le 32 ] || die limit
    live_count=0
    cfg_count=0
    : > "$work/rows"
    while read -r pr pn; do
        case "$pr" in tcp|udp) ;; *) die drift;; esac
        case "$pn" in ''|0*|*[!0-9]*) die drift;; esac
        [ "$pn" -ge 1024 ] && [ "$pn" -le 65535 ] && [ "$pn" != "$sync" ] || die drift
        key="firewall.layolink_svc_$pr"_"$pn"
        row_label=$(tag "$pr" "$pn")
        saved=0
        active=0
        if get "$key" >/dev/null 2>&1; then
            # An altered or unrelated section is never taken over.
            [ "$(get "$key")" = rule ]
            [ "$(get "$key.name")" = "$row_label" ]
            [ "$(get "$key.family")" = ipv6 ]
            [ "$(get "$key.proto")" = "$pr" ]
            [ "$(get "$key.dest_ip")" = "$target" ]
            [ "$(get "$key.dest_port")" = "$pn" ]
            [ "$(get "$key.src")" = wan ]
            [ "$(get "$key.dest")" = lan ]
            [ "$(get "$key.target")" = ACCEPT ]
            [ "$(grep -Fc "$key." "$work/saved")" = 8 ]
            expected="ip6tables -t filter -A zone_wan_forward -p $pr -d $target -m $pr --dport $pn -m comment --comment \"!fw3: $row_label\" -j zone_lan_dest_ACCEPT"
            [ "$(grep -F "$row_label\"" "$work/v6")" = "$expected" ]
            cfg_count=$((cfg_count + 1))
            saved=1
        fi
        count=$(grep -Fc "$row_label\"" "$work/active" || :)
        if [ "$count" = 1 ]; then
            rule "$pr" "$pn" -C zone_wan_forward
            live_count=$((live_count + 1))
            active=1
        elif [ "$count" != 0 ]; then die drift; fi
        case "$saved$active" in
            11) state=open;;
            01|10) state=partial;;
            *) die drift;;
        esac
        printf '%s %s %s\n' "$pr" "$pn" "$state" >> "$work/rows"
    done < "$work/keys"
    [ "$(grep -c 'LayoLink-SVC-' "$work/active" || :)" -eq "$live_count" ] || die drift
    [ "$(grep -c 'LayoLink-SVC-' "$work/v6" || :)" -eq "$cfg_count" ] || die drift
}
why=drift
snapshot

# Leave existing port and range rules alone even if named by another tool.
check_conflict() {
    awk -v proto="$proto" -v port="$port" '
      /-A zone_wan_forward / {
        p=""; ports=""
        for(i=1;i<NF;i++){
          if ($i=="-p") p=$(i+1)
          if ($i=="--dport" || $i=="--dports") ports=$(i+1)
        }
        if (p!="" && p!=proto && p!="all") next
        n=split(ports,ranges,",")
        for(i=1;i<=n;i++){
          k=split(ranges[i],f,":")
          if ((k==1 && f[1]+0==port+0) || (k==2 && f[1]+0<=port+0 && (f[2]=="" || f[2]+0>=port+0))) exit 1
        }
      }' "$work/active" "$work/v6" || die conflict
}
if [ "$op" != inspect ]; then
    section="layolink_svc_$proto"_"$port"
    label=$(tag "$proto" "$port")
    saved_rule=0
    if get "firewall.$section" >/dev/null 2>&1; then saved_rule=1; fi
    if grep -Fq "$label\"" "$work/active"; then original=1; fi
    if [ "$op" = open ]; then
        [ "$saved_rule$original" = 00 ] || die conflict
        [ "$(wc -l < "$work/keys")" -lt 32 ] || die limit
        check_conflict
    else
        [ "$saved_rule$original" != 00 ] || die conflict
        grep -q "^$proto $port " "$work/rows" || die drift
    fi
    why=apply
    # Keep a comparable copy without this exact tag. A concurrent update
    # must never be mistaken for the result of the requested edit.
    awk -v own="$label\"" '!index($0,own)' "$work/active" > "$work/others"
    mkdir "$work/new" "$work/delta"
    cp -p "$work/before" "$work/new/firewall"
    if [ "$op" = open ]; then
        [ -z "$(tail -c 1 "$work/new/firewall")" ] || printf '\n' >> "$work/new/firewall"
        cat >> "$work/new/firewall" <<ENDRULE
config rule '$section'
        option name '$label'
        option family 'ipv6'
        option src 'wan'
        option dest 'lan'
        option proto '$proto'
        option dest_ip '$target'
        option dest_port '$port'
        option target 'ACCEPT'
ENDRULE
    elif [ "$saved_rule" = 1 ]; then
        # Preserve the rest of the file, including comments and ordering.
        awk -v id="$section" '
          $1=="config" {
            key=$3; gsub(/[\047"]/,"",key)
            drop=($2=="rule" && key==id)
            if(drop) found++
          }
          !(drop && ($1=="config" || $1=="option")) {print}
          END {if(found!=1)exit 1}' "$work/before" > "$work/new/firewall"
    fi
    if [ "$op" = open ] || [ "$saved_rule" = 1 ]; then
        uci -q -c "$work/new" -P "$work/delta" show firewall > "$work/planned"
        for side in planned saved; do
            awk -v k="firewall.$section" 'index($0,k".")!=1 && index($0,k"=")!=1' "$work/$side" > "$work/$side.other"
        done
        cmp -s "$work/saved.other" "$work/planned.other"
        check_anchor
        if [ "$op" = open ]; then check_lease; fi
        installing=1
        swap_config "$work/new/firewall" "$work/before" || die apply
        # Verify fw3 compiled the exact IPv6 rule and no IPv4 rule before
        # touching live traffic. Do not restart or reload the firewall.
        snapshot
        if [ "$op" = open ]; then
            grep -qx "$proto $port partial" "$work/rows"
        elif get "firewall.$section" >/dev/null 2>&1; then die apply; fi
    fi
    if [ "$op" = open ]; then
        runtime=1
        insert || die apply
    elif [ "$original" = 1 ]; then
        runtime=1
        rule "$proto" "$port" -D zone_wan_forward
    fi
    check_anchor
    snapshot
    cmp -s "$work/new/firewall" "$cfg"
    awk -v own="$label\"" '!index($0,own)' "$work/active" > "$work/final"
    cmp -s "$work/others" "$work/final"
    if [ "$op" = open ]; then
        grep -qx "$proto $port open" "$work/rows"
    elif grep -q "^$proto $port " "$work/rows"; then die apply; fi
    installing=0
    runtime=0
fi
echo 'LLPORTS 1'
cat "$work/rows"
echo OK
