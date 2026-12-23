#!/usr/bin/env bash
set -euo pipefail

bin=$1 id=$2 mtu=$3 delay=$4 loss=$5 mode=$6 family=$7 variant=$8
if [[ $variant == low-latency ]]; then delay=0; fi
prefix=fl-$$
declare -a owned=()
declare -A bind=() temp=() peer_rv=()
work=$(mktemp -d)
cleanup() {
    local rc=$? name pids
    local -a errors=()
    trap - EXIT INT TERM HUP
    for name in "${owned[@]}"; do
        if pids=$(ip netns pids "$name"); then
            if [[ -n $pids ]]; then
                xargs -r kill -KILL <<<"$pids" || errors+=("kill:$name")
            fi
        else
            errors+=("pids:$name")
        fi
        # Namespace removal tears down the private veth, qdiscs and nft rules.
        ip netns del "$name" || errors+=("delete:$name")
        rm -rf -- "/etc/netns/$name" || errors+=("remove:/etc/netns/$name")
    done
    rm -rf -- "$work" || errors+=("remove:$work")
    if ((${#errors[@]})); then
        echo "cleanup failed: ${errors[*]}" >&2
        rc=1
    fi
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
source "$(dirname "$0")/topology.sh"
topology

probe=$bin/examples/fluxlink-netns-probe
"$probe" seed >"$work/seed"
pin=$("$probe" pin)
observe=()
if [[ $family != 6 ]]; then
    observe=(--nat-probe-listen "$rv_ip:4434" --nat-probe-ip-listen "$rv_alternate:4434")
fi
if [[ $id == enterprise-http-connect ]]; then
    tls=$(realpath "$(dirname "$0")/../tests/tls")
    observe+=(--ws-listen "$rv_ip:443" --ws-cert "$tls/relay.pem" --ws-key "$tls/relay.key")
    # The only way out of each peer's network. Cleanup ends it with its namespace.
    for i in 1 2; do
        ns "edge$i" "$probe" proxy "10.1.$i.1:3128" "$rv_ip:443" 2>"$work/proxy$i.log" &
    done
fi
ip netns exec "$prefix-rv" "$bin/fluxlink-rv" --serve "$pin" --udp-listen "$rv_addr" "${observe[@]}" \
    <"$work/seed" 2>"$work/rv.log" &
server=$!
# The controller handshake is the readiness check. It must succeed before
# either peer starts; there is no unactivated observer or in-process RV.
if ! activation=$(ns rv "$probe" activate "$rv_addr"); then
    cat "$work/rv.log" >&2
    exit 1
fi
read -r instance issued <<<"$activation"

python3 "$(dirname "$0")/evidence.py" "$prefix" "$id" "$variant" "$loss" "$probe" \
    "$instance" "$issued" "$mode" "${bind[a]}" "${peer_rv[a]}" "${bind[b]}" "${peer_rv[b]}" >"$work/peers"
kill -TERM "$server"
wait "$server"
forwarded=$(sed -n 's/^shutdown forwarded=\([0-9]*\).*/\1/p' "$work/rv.log")

jq -ce --argjson family "$family" --arg variant "$variant" --argjson delay "$delay" \
    --argjson forwarded "$forwarded" --arg mode "$mode" --arg id "$id" \
    --arg ta "${temp[a]-}" --arg tb "${temp[b]-}" '
    def source($address): $address != "" and (.candidate | startswith("[" + $address + "]:"));
    def valid:
        if .actual == "rejected" then
            $id == "udp-blocked" and .exit == 2 and (.reason | startswith("ICMP port unreachable"))
        else .exit == 0 and .verified_bytes == 65536 and
            (.actual | IN("direct", "upgraded", "relay", "relay-fallback", "hosted-relay")) end;
    .family = $family | .variant = $variant | .one_way_delay_ms = $delay |
    .forwarded = $forwarded |
    .actual = (if .a.actual == .b.actual then .a.actual else "mixed" end) |
    if $id == "ipv6-stateful-fw-rfc8981" then
        .checks.source_addresses = ((.a | source($tb)) and (.b | source($ta)))
    else . end |
    .topology_ok = (if (.checks | del(.checkpoint) | length) == 0 then null else all(.checks[]; . == true) end) |
    .path_ok = ((.a | valid) and (.b | valid) and .actual != "mixed"
        and ($mode == "auto" or .actual == $mode)
        and ((.actual == "direct" or .actual == "rejected") == ($forwarded == 0)))' "$work/peers"
