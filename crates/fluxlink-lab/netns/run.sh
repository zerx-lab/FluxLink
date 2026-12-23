#!/usr/bin/env bash
# From a checkout: bash crates/fluxlink-lab/netns/run.sh [--allow-skip] [scenario-id]
# Requires Rust, Python >=3.12, iproute2, nftables, conntrack, ethtool, jq, tcpdump (hairpin-on),
# tayga (ipv6-only-nat64), util-linux, sudo and a kernel with veth/netem/tun.
# Exit: 1 failure, 2 usage, 3 skipped.
# FLUXLINK_BIN names a directory with prebuilt binaries (layout of target/debug): no Rust needed.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
cd "$here/../../.."
allow_skip=0
if [[ ${1:-} == --allow-skip ]]; then allow_skip=1; shift; fi
(( $# <= 1 )) || { echo 'expected [--allow-skip] [scenario-id]' >&2; exit 2; }
tools=(ip tc nft ethtool jq sudo conntrack python3 flock)
if [[ -z ${FLUXLINK_BIN:-} ]]; then tools+=(cargo); fi
for tool in "${tools[@]}"; do
    command -v "$tool" >/dev/null || { echo "missing $tool" >&2; exit 1; }
done
python3 -c 'from os import setns, CLONE_NEWNET'
sudo -v
if [[ -z ${FLUXLINK_BIN:-} ]]; then
    cargo build --locked -p fluxlink-rv --bin fluxlink-rv
    cargo build --locked -p fluxlink-lab --example fluxlink-netns-probe
fi
bin=$(realpath "${FLUXLINK_BIN:-${CARGO_TARGET_DIR:-target}/debug}")
matrix=$("$bin/examples/fluxlink-netns-probe" matrix)
if (( $# )); then
    selection=''
    while IFS= read -r row; do
        if [[ ${row%% *} == "$1" ]]; then selection=$row; break; fi
    done <<<"$matrix"
    [[ -n $selection ]] || { echo "unknown scenario: $1" >&2; exit 2; }
    matrix=$selection
fi
if [[ $# == 0 || $1 == hairpin-on ]]; then
    command -v tcpdump >/dev/null || { echo "missing tcpdump" >&2; exit 1; }
fi
results=${RESULTS:-results.jsonl}
exec 3>>"$results"
flock -n 3 || { echo "another run owns $results" >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
trap 'exit 130' INT TERM HUP
: >"$results"
failed=0 skipped=0
format='%-27s %-22s %-16s %6s %8s %10s %7s %7s %7s\n'
printf "$format" id actual status path topology hypothesis max_ms rv_pkts drops
while read -r id mtu delay loss mode; do
    # Only open and minimum-MTU relay have normative transport targets.
    hypothesis=direct
    families=(4) variants=(baseline)
    status='' reason=''
    case $id in
        open) families=(4 6) ;;
        ipv6-stateful-fw-rfc8981|min-ipv6-mtu-1280) families=(6) ;;
        port-restricted-cone) variants+=(staggered low-latency) ;;
        preserve-sym) variants+=(conflict) ;;
        easy-sym-drift|block-random-dual) hypothesis=upgraded ;;
        hard-sym-full-random) hypothesis=relay-fallback ;;
        # The peers cannot meet at their shared public address. Through the relay they learn
        # each other's LAN address, which the router does forward.
        hairpin-off) hypothesis=upgraded ;;
        udp-blocked) hypothesis=rejected ;;
        ipv6-only-nat64)
            families=(64)
            if ! command -v tayga >/dev/null || [[ ! -e /dev/net/tun ]]; then
                status=unsupported
                reason='NAT64 unavailable: install tayga and load the tun kernel module'
            fi ;;
        enterprise-http-connect) hypothesis=hosted-relay ;;
    esac
    if [[ $mode != auto ]]; then hypothesis=$mode; fi
    if ((loss)); then variants+=(random); fi
    : >"$work/samples"
    if [[ -n $status ]]; then skipped=1; else
        for family in "${families[@]}"; do
            for variant in "${variants[@]}"; do
                if sudo -- bash "$here/case.sh" "$bin" "$id" "$mtu" "$delay" "$loss" "$mode" "$family" "$variant" \
                    >"$work/sample" 2>"$work/error"; then
                    cat "$work/sample" >>"$work/samples"
                else
                    cat "$work/error" >&2
                    jq -cn --argjson family "$family" --arg variant "$variant" --rawfile reason "$work/error" \
                        '{family:$family, variant:$variant, actual:"runner-error", path_ok:false, topology_ok:false, reason:$reason}' >>"$work/samples"
                fi
            done
        done
    fi
    row=$(jq -cs --arg id "$id" --arg mode "$mode" --arg hypothesis "$hypothesis" \
        --arg status "$status" --arg reason "$reason" --argjson mtu "$mtu" \
        --argjson delay "$delay" --argjson loss "$loss" '
        map(.hypothesis = (if .variant == "conflict" then "upgraded" else $hypothesis end) |
            .hypothesis_hit = (.actual == .hypothesis)) |
        (if length > 0 then all(.path_ok) else null end) as $path |
        (if length > 0 and all(.topology_ok != null) then all(.topology_ok) else null end) as $topology |
        {id:$id, mtu_bytes:$mtu, one_way_delay_ms:$delay, loss_bps:$loss, target_mode:$mode,
         expected:$hypothesis, actual:(if $status != "" then $status else map(.actual) | unique | join("+") end),
         path_ok:$path, topology_ok:$topology, hypothesis_hit:(if length > 0 then all(.hypothesis_hit) else null end),
         status:(if $status != "" then $status elif $topology == null then "unverified"
                 elif $path and $topology then "pass" else "fail" end),
         reason:(if $reason != "" or ($path and $topology) then $reason else "see failed sample checks and peer reports" end),
         max_ms:([.[].a.elapsed_ms, .[].b.elapsed_ms] | max),
         rv_packets:(map(.forwarded) | add), drops:(map(.netem_drops) | add), samples:.}' "$work/samples")
    printf '%s\n' "$row" >&3
    read -r actual status path topology hit elapsed forwarded drops < <(jq -r '
        def verdict: if . == null then "-" elif . then "yes" else "no" end;
        [.actual,.status,(.path_ok|verdict),(.topology_ok|verdict),(.hypothesis_hit|verdict),.max_ms//"-",.rv_packets//"-",.drops//"-"] | @tsv' <<<"$row")
    printf "$format" "$id" "$actual" "$status" "$path" "$topology" "$hit" "$elapsed" "$forwarded" "$drops"
    if [[ $status == fail || $status == unverified ]]; then failed=1; fi
done <<<"$matrix"
[[ -s $results ]] || { echo "unknown or empty scenario selection: ${1:-}" >&2; exit 2; }
if ((failed)); then exit 1; fi
if ((skipped && !allow_skip)); then exit 3; fi
