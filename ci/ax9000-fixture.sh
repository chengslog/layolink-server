# Test-only in-process replacements for the AX9000 commands. Paths in the
# embedded script are also rewritten to this disposable directory by Go.
set -eu
ip6tables() {
    match='-A zone_wan_forward -p tcp -d ::ab/::ffff:ffff:ffff:ffff -m tcp --dport 18443 -m comment --comment "!fw3: Layolink-NAS-18443" -j zone_lan_dest_ACCEPT'
    reject='-A zone_wan_forward -j zone_wan_dest_REJECT'
    case "$1:$2" in
        -S:zone_wan_forward)
            printf '%s\n' "$match"
            cat unrelated live
            printf '%s\n' "$reject"
            return 0;;
        -C:FORWARD|-C:zone_lan_dest_ACCEPT) return 0;;
        -C:zone_wan_forward|-D:zone_wan_forward) opx=$1;shift 2;;
        -I:zone_wan_forward) opx=$1;shift 3;;
        *) exit 71;;
    esac
    row='-A zone_wan_forward'
    quote=0
    for arg in "$@"; do
        if [ "$quote" = 1 ]; then row="$row \"$arg\""; quote=0
        else row="$row $arg";fi
        if [ "$arg" = --comment ]; then quote=1;fi
    done
    case "$opx" in
        -C)
            if [ "$row" = "$match" ]; then return 0; fi
            grep -Fxq -e "$row" live;;
        -I)
            [ ! -e block-insert ] || return 2
            printf '%s\n' "$row" >> live
            if [ -e break-after-insert ]; then return 2;fi
            return 0;;
        -D)
            [ ! -e block-delete ] || return 2
            grep -Fxq -e "$row" live || return 1
            awk -v row="$row" '$0!=row' live > live.next
            mv live.next live;;
    esac
}
fw3() {
    [ "$2" = print ] || exit 80
    if [ "$1" = -4 ] && [ ! -f ipv4-leak ]; then return 0;fi
    awk '
        $1=="config" {service=($3~/layolink_svc_/)}
        $1=="option" && service {
            gsub(/\047/,"",$3);o[$2]=$3
            if ($2=="target") print "ip6tables -t filter -A zone_wan_forward -p " o["proto"] " -d " o["dest_ip"] " -m " o["proto"] " --dport " o["dest_port"] " -m comment --comment \"!fw3: " o["name"] "\" -j zone_lan_dest_ACCEPT"
        }' ./etc/config/firewall
}
ubus() { echo '{"synthetic":1}'; }
jsonfilter() {
    [ "$2" = '@.device["br-lan"].leases[@.assigned=171].duid' ] || return 1
    if [ -e other-device ]; then echo OTHER; else echo FIXTURE; fi
}
uci() {
    file=./etc/config/firewall
    while [ "$#" -gt 0 ]; do
        case "$1" in
            -q) shift;;
            -c) file="$2/firewall"; shift 2;;
            -P) shift 2;;
            *) break;;
        esac
    done
    case "$1:$2" in
        changes:*) if [ -e pending ]; then echo pending;fi;;
        show:dhcp) echo "dhcp.synthetic.ip='192.168.7.21'";;
        get:ipv6.settings.firewall) if [ -e off ]; then echo 0;else echo 1;fi;;
        get:ipv6.settings.mode) echo native;;
        get:dhcp.synthetic) echo host;;
        get:dhcp.synthetic.ip) echo 192.168.7.21;;
        get:dhcp.synthetic.hostid) echo ab;;
        get:dhcp.synthetic.duid) echo FIXTURE;;
        show:firewall|get:firewall.*)
            awk -v mode="$1" -v key="$2" '
            function field(k,v) {
                if(mode=="show") print k "=" v
                else if(k==key){gsub(/\047/,"",v);print v;found=1}
            }
            $1=="config" {
                gsub(/\047/,"",$3);s="firewall." $3;field(s,$2)
            }
            $1=="option" {field(s "." $2,$3)}
            END {if(mode=="get"&&!found)exit 1}' "$file";;
        *) exit 72;;
    esac
}
enabled() { [ "$1" = enabled ]; }
