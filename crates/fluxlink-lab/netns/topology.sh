# Sourced by case.sh. Each veth is created directly between private namespaces.
# A separate public router lets each sender (including RV) apply one netem hop.
ns() { ip netns exec "$prefix-$1" "${@:2}"; }
nip() { ip -n "$prefix-$1" "${@:2}"; }

namespace() {
    # A trap runs as soon as ip returns. Defer the exit until cleanup owns the name.
    local interrupted=
    trap 'interrupted=1' INT TERM HUP
    ip netns add "$prefix-$1"
    owned+=("$prefix-$1")
    trap 'exit 130' INT TERM HUP
    if [[ -n $interrupted ]]; then exit 130; fi
    nip "$1" link set lo up
    if [[ $family != 4 ]]; then
        # Fresh point-to-point links have no other address owners. Avoid
        # racing the kernel's tentative-address timer when starting RV.
        ns "$1" sysctl -q -w net.ipv6.conf.default.accept_dad=0
    else
        ns "$1" sysctl -q -w net.ipv6.conf.default.disable_ipv6=1
    fi
}

router() {
    namespace "$1"
    if [[ $family == 6 ]]; then
        ns "$1" sysctl -q -w net.ipv6.conf.all.forwarding=1
    else
        ns "$1" sysctl -q -w net.ipv4.ip_forward=1
    fi
}

# Endpoint namespace, device, address, opposite namespace, device, address.
link() {
    nip "$1" link add "$2" type veth peer name "$5" netns "$prefix-$4"
    nip "$1" link set "$2" mtu "$mtu" up
    nip "$4" link set "$5" mtu "$mtu" up
    nip "$1" addr add "$3" dev "$2"
    nip "$4" addr add "$6" dev "$5"
}

uplink() {
    local -a options=(delay "${delay}ms")
    if [[ $1 == rv || $id == open || $id == hairpin-* ]]; then
        ns "$1" tc qdisc add dev eth0 root netem "${options[@]}"
        return
    fi
    # Model delay on the public side of the NAT/firewall. Delaying private
    # egress instead leaves no WAN propagation time between the two routers:
    # simultaneous DNAT/SNAT can then compete for a single conntrack tuple.
    local edge="edge$2"
    if ((loss == 0)); then
        ns "$edge" tc qdisc add dev wan root netem "${options[@]}"
        return
    fi
    # The QoS access limit is a WAN impairment, not local socket congestion.
    # For the loaded queue, isolate loss upstream of the shared rate limiter
    # so its tail drops cannot count toward any loss sample.
    local mark period=$((10000 / loss)) device=eth0 node=$1
    local -a impairment=() shaping=()
    if [[ $id == udp-qos-throttled ]]; then
        node=$edge
        device=wan
        shaping=(delay "${delay}ms" rate 1mbit)
    fi
    ((period * loss == 10000)) || { echo "invalid periodic loss: $loss" >&2; return 1; }
    ns "$1" ethtool -K eth0 gso off tx-udp-segmentation off >/dev/null
    # Odd marks: production, competing load and calibration respectively.
    # The next even mark routes a periodic drop. ARP bypasses the model.
    ns "$node" tc qdisc add dev "$device" root handle 1: prio bands 7 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
    ns "$node" nft -f - <<EOF
 table ip impairment {
   chain upload { type filter hook postrouting priority mangle;
     oifname $device udp dport { 4433, 40001, 40002 } meta mark set 1
     oifname $device udp dport 49000 meta mark set 3
     oifname $device udp dport { 48000, 48001 } meta mark set 5
   }
 }
EOF
    if [[ $variant == random ]]; then
        impairment=(loss random "$(printf '%d.%02d%%' "$((loss / 100))" "$((loss % 100))")")
    fi
    for mark in 1 3 5; do
        ns "$node" tc filter add dev "$device" parent 1: protocol ip handle "$mark" fw flowid "1:$((mark+1))"
        ns "$node" tc qdisc add dev "$device" parent "1:$((mark+1))" netem "${shaping[@]}" "${impairment[@]}" seed "$((2 * mark + $2 - 2))"
        if [[ $variant == baseline ]]; then
            ns "$node" nft add rule ip impairment upload meta mark "$mark" numgen inc mod "$period" "$((period-1))" meta mark set "$((mark+1))"
            ns "$node" tc filter add dev "$device" parent 1: protocol ip handle "$((mark+1))" fw flowid "1:$((mark+2))"
            ns "$node" tc qdisc add dev "$device" parent "1:$((mark+2))" netem loss 100%
        fi
    done
    if [[ $id == deep-bufferbloat-4s ]]; then
        # 30 Mbit/s x 4 s / (1500 B x 8) = 10,000 queued full-size packets.
        ns "$edge" tc qdisc add dev wan root netem "${options[@]}" limit 10000 rate 30mbit reorder 5% seed "$2"
    fi
}

# Linux conntrack reverses SNAT only for the exact remote address/port. EIF
# and ADF additionally need an inbound mapping for other source tuples.
nat() {
    local name=$1 public=$2 host=$3 port=$4 profile=$5
    local sets='' before='' forward='' after="oifname wan udp sport 1-65535 snat to $public"
    case $profile in
        full-cone|restricted-cone)
            sets='set mapped { type inet_service; flags dynamic,timeout; timeout 60s; size 128; }'
            before="iifname wan ip daddr $public udp dport @mapped dnat to $host"
            forward='iifname lan meta l4proto udp update @mapped { udp sport }'
            if [[ $profile == full-cone ]]; then
                if [[ $variant == conflict ]]; then
                    forward+='
                         iifname wan ip saddr 198.51.100.6 udp sport != 40001 udp dport 40002 ct status dnat counter'
                fi
                forward+='
                         iifname wan ct status dnat accept'
            else
                sets+='
                     set contacted { type inet_service . ipv4_addr; flags dynamic,timeout; timeout 60s; size 128; }'
                forward+='
                         iifname lan meta l4proto udp update @contacted { udp sport . ip daddr }
                         iifname wan udp dport . ip saddr @contacted ct status dnat accept'
            fi ;;
        hairpin-on)
            sets='set from1 { type inet_service; flags dynamic,timeout; timeout 60s; size 128; }
                  set from2 { type inet_service; flags dynamic,timeout; timeout 60s; size 128; }'
            forward='iifname lan1 oifname wan meta l4proto udp update @from1 { udp sport }
                     iifname lan2 oifname wan meta l4proto udp update @from2 { udp sport }'
            before="iifname lan1 ip daddr $public udp dport @from2 dnat to 10.1.2.2
                    iifname lan2 ip daddr $public udp dport @from1 dnat to 10.1.1.2"
            after+="
                   ct status dnat oifname { lan1, lan2 } snat to $public" ;;
        hairpin-off) ;; # Packets to the shared address fall through to input/drop.
        preserve-sym)
            # Reserve per remote tuple, not per LAN host. Avoid conntrack's
            # reuse of a displaced port for later, uncontested destinations.
            sets='set occupied { type inet_service . ipv4_addr . inet_service; flags dynamic,timeout; timeout 60s; size 512; }'
            after="oifname wan udp sport . ip daddr . udp dport @occupied snat to $public
                   oifname wan meta l4proto udp update @occupied { udp sport . ip daddr . udp dport } snat to $public : udp sport" ;;
        easy-sym-drift)
            # Each new tuple takes the next port. Other traffic of the peer therefore moves
            # the sequence on; established packets bypass the NAT chain and keep their port.
            # nft takes a computed port only from a map.
            local ports
            ports=$(seq -s, -f '%.0f' 0 7999 | awk -v RS=, '{ printf "%s%d : %d", (NR > 1 ? ", " : ""), $1, 41000 + $1 }')
            after="oifname wan meta l4proto udp snat to $public : numgen inc mod 8000 map { $ports }" ;;
        block-random-dual)
            after="oifname wan meta l4proto udp numgen random mod 2 0 snat to $public:20000-20999 fully-random
                   oifname wan meta l4proto udp snat to $public:40000-40999 fully-random" ;;
        hard-sym-full-random)
            after="oifname wan meta l4proto udp snat to $public:1024-65535 fully-random" ;;
        udp-blocked)
            forward="iifname lan ip saddr $host udp sport $port ip daddr $rv_ip udp dport 4433 counter reject with icmp type port-unreachable
                     iifname lan meta l4proto udp reject with icmp type port-unreachable" ;;
        enterprise-http-connect)
            # Only the proxy on this router reaches the relay, with a connection of its own.
            forward='iifname lan counter reject' ;;
        port-restricted-cone|double-nat|udp-qos-throttled|deep-bufferbloat-4s|ipv6-only-nat64) ;;
        *) echo "unhandled NAT profile $profile" >&2; return 1 ;;
    esac
    ns "$name" nft -f - <<EOF
 table ip lab {
   $sets
   chain pre { type nat hook prerouting priority dstnat;
     $before
   }
   # Do not confirm unsolicited packets as local UDP flows: they would
   # consume the future reply tuple and force SNAT to remap a punch.
   chain input { type filter hook input priority filter;
     iifname "lan*" ip daddr $public meta l4proto udp counter drop
     meta l4proto udp drop
   }
   chain forward { type filter hook forward priority filter; policy drop;
     $forward
     iifname "lan*" accept
     ct state established,related accept
   }
   chain post { type nat hook postrouting priority srcnat;
     $after
   }
 }
EOF
    # Like the sets above, longer than a sample takes: the checks read the mappings at its end.
    ns "$name" sysctl -q -w net.netfilter.nf_conntrack_udp_timeout=60
}

ipv4_peer() {
    local side=$1 i=$2 edge="edge$2" lan=lan host="10.1.$2.2" port=$((40000 + $2))
    local public="198.51.100.$((4 * i + 2))" gateway="198.51.100.$((4 * i + 1))"
    if [[ $id == open ]]; then
        link "$side" eth0 "$public/30" gw "peer$i" "$gateway/30"
        nip "$side" route add default via "$gateway"
        bind[$side]="$public:$port"
        return
    fi
    if [[ $id == hairpin-* ]]; then
        edge=edge1
        lan=lan$i
    fi
    if [[ $edge == edge$i ]]; then
        router "$edge"
        link "$edge" wan "$public/30" gw "edge$i" "$gateway/30"
        nip "$edge" route add default via "$gateway"
        local profile=$id
        # Admit the remapped initiator at B's router so we exercise the
        # production dispatcher's exact-source check, not a firewall drop.
        if [[ $variant == conflict && $side == b ]]; then profile=full-cone; fi
        nat "$edge" "$public" "$host" "$port" "$profile"
    fi
    if [[ $id == double-nat ]]; then
        router "inner$i"
        link "inner$i" wan "100.64.$i.2/30" "$edge" lan "100.64.$i.1/30"
        nip "inner$i" route add default via "100.64.$i.1"
        edge="inner$i"
        nat "$edge" "100.64.$i.2" "$host" "$port" double-nat
    fi
    link "$side" eth0 "$host/24" "$edge" "$lan" "10.1.$i.1/24"
    nip "$side" route add default via "10.1.$i.1"
    if [[ $id == preserve-sym ]]; then
        nip "$side" addr add "10.1.$i.3/24" dev eth0
    fi
    bind[$side]="$host:$port"
}

ipv6_peer() {
    local side=$1 i=$2 edge="edge$2" port=$((40000 + $2))
    if [[ $id == open ]]; then
        link "$side" eth0 "2001:db8:$i::2/64" gw "peer$i" "2001:db8:$i::1/64"
    else
        router "$edge"
        link "$edge" wan "2001:db8:1$i::2/64" gw "edge$i" "2001:db8:1$i::1/64"
        link "$side" eth0 "2001:db8:$i::2/64" "$edge" lan "2001:db8:$i::1/64"
        nip "$edge" -6 route add default via "2001:db8:1$i::1"
        nip gw -6 route add "2001:db8:$i::/64" via "2001:db8:1$i::2"
        ns "$edge" nft -f - <<'EOF'
 table ip6 lab {
   chain forward { type filter hook forward priority filter; policy drop;
     iifname lan accept
     ct state established,related accept
     meta l4proto ipv6-icmp accept
   }
 }
EOF
        if [[ $id == ipv6-stateful-fw-rfc8981 ]]; then
            ns "$side" sysctl -q -w net.ipv6.conf.eth0.use_tempaddr=2
            nip "$side" -6 addr add "2001:db8:$i::3/64" dev eth0 preferred_lft 0 valid_lft 120
            nip "$side" -6 addr add "2001:db8:$i::4/64" dev eth0 mngtmpaddr
            temp[$side]=$(nip "$side" -j -6 addr show dev eth0 | jq -er '.[].addr_info[] | select(.temporary and .preferred_life_time > 0) | .local')
        fi
    fi
    nip "$side" -6 route add default via "2001:db8:$i::1"
    bind[$side]="[::]:$port"
}

# One IPv6-only peer talks to the IPv4 RV and peer via a namespace-local stateful
# translator: tayga translates one to one, then the router's NAT adds the state.
# The prefix is an operator's, because the well-known one must not carry the lab's
# documentation addresses. The peer discovers it by name, as RFC 7050 describes.
nat64_peer() {
    router edge1
    ns edge1 sysctl -q -w net.ipv6.conf.all.forwarding=1
    link edge1 wan 198.51.100.6/30 gw edge1 198.51.100.5/30
    nip edge1 route add default via 198.51.100.5
    link a eth0 2001:db8:1::2/64 edge1 lan 2001:db8:1::1/64
    nip a -6 route add 2001:db8:64::/96 via 2001:db8:1::1
    cat >"$work/tayga.conf" <<'EOF'
tun-device lan64
ipv4-addr 192.168.255.1
prefix 2001:db8:64::/96
map 192.168.255.2 2001:db8:1::2
EOF
    ns edge1 tayga --config "$work/tayga.conf" --mktun >/dev/null
    nip edge1 link set lan64 up
    nip edge1 route add 192.168.255.0/24 dev lan64
    nip edge1 -6 route add 2001:db8:64::/96 dev lan64
    # Cleanup ends it with its namespace.
    ns edge1 tayga --config "$work/tayga.conf" --nodetach >"$work/tayga.log" 2>&1 &
    nat edge1 198.51.100.6 192.168.255.2 40001 "$id"
    # Stands in for a DNS64. ip netns exec mounts it over /etc/hosts, where the absolute
    # name that the peer looks up matches only literally.
    mkdir -p "/etc/netns/$prefix-a"
    echo '2001:db8:64::192.0.0.170 ipv4only.arpa ipv4only.arpa.' >"/etc/netns/$prefix-a/hosts"
    bind[a]='[2001:db8:1::2]:40001'
    peer_rv[a]="[2001:db8:64::$rv_ip]:4433"
}

topology() {
    namespace rv
    router gw
    if [[ $family == 6 ]]; then
        link rv eth0 2001:db8:ff::2/64 gw rv 2001:db8:ff::1/64
        nip rv -6 route add default via 2001:db8:ff::1
        rv_addr='[2001:db8:ff::2]:4433'
    else
        rv_ip=192.0.2.2
        rv_alternate=192.0.2.5
        link rv eth0 "$rv_ip/30" gw rv 192.0.2.1/30
        nip rv route add default via 192.0.2.1
        rv_addr="$rv_ip:4433"
        nip rv addr add "$rv_alternate/32" dev lo
        nip gw route add "$rv_alternate/32" via "$rv_ip"
    fi
    namespace a
    namespace b
    peer_rv[a]=$rv_addr
    peer_rv[b]=$rv_addr
    if [[ $family == 64 ]]; then
        nat64_peer
        ipv4_peer b 2
    else
        "ipv${family}_peer" a 1
        "ipv${family}_peer" b 2
    fi
    uplink a 1
    uplink b 2
    uplink rv
}
