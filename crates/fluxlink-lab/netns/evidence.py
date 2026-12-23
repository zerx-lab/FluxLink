"""Out-of-band measurements for a single isolated topology (Python >=3.12)."""
import contextlib
import hmac
import json
import os
import re
import secrets
import select
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time


PUBLIC = ('198.51.100.6', '198.51.100.10')
RV = '192.0.2.2'
ALTERNATE = '192.0.2.5'
FILTERS = {'full-cone': 'EIF', 'restricted-cone': 'ADF', 'port-restricted-cone': 'APDF'}
SIDES = ('a', 'b')


def command(namespace, *args):
    return ['ip', 'netns', 'exec', f'{prefix}-{namespace}', *args]


def udp(namespace, ip, port=0):
    # Sockets retain their network namespace. Use one clock/process to check
    # both observers without a control path through the sampled NAT.
    with open('/proc/self/ns/net', 'rb') as original, open(f'/run/netns/{prefix}-{namespace}', 'rb') as target:
        os.setns(target.fileno(), os.CLONE_NEWNET)
        try:
            sock = resources.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            sock.bind((ip, port))
            sock.settimeout(1)
            return sock
        finally:
            os.setns(original.fileno(), os.CLONE_NEWNET)


def observed(source, observer):
    nonce = secrets.token_bytes(32)
    source.sendto(nonce, observer.getsockname())
    data, mapping = observer.recvfrom(64)
    if data != nonce:
        raise ValueError('unexpected UDP observation')
    return mapping


def filtering(i, observers):
    trials = []
    for trial in range(2):
        # Each trial gets a unique port never used for any other purpose. No
        # outbound packet is sent to either alternate until the sample closes.
        client = udp(SIDES[i], f'10.1.{i+1}.2', 47000 + trial)
        external = (PUBLIC[i], client.getsockname()[1])
        observers[0].sendto(b'unsolicited', external)
        if select.select([client], [], [], .15)[0]:
            raise ValueError('mapping accepted inbound traffic before first outbound packet')
        key = secrets.token_bytes(32)
        challenge = secrets.token_bytes(32)
        client.sendto(challenge, observers[0].getsockname())
        request, mapping = observers[0].recvfrom(64)
        if request != challenge or mapping != external:
            raise ValueError('wrong baseline request or mapping')
        replies = {}
        sent = []
        for observer in observers:
            address = observer.getsockname()
            tag = hmac.digest(key, request + str(address).encode(), 'sha256')
            if observer.sendto(tag, mapping) != len(tag):
                raise ValueError('short filtering reply')
            replies[address] = tag
            sent.append(address)
        received = set()
        end = time.monotonic() + .25
        while select.select([client], [], [], max(0, end - time.monotonic()))[0]:
            data, address = client.recvfrom(64)
            if address not in replies or not hmac.compare_digest(data, replies[address]):
                raise ValueError('unauthenticated filtering reply')
            received.add(address)
        baseline, same_ip, other_ip = [address in received for address in sent]
        kind = {(True, True): 'EIF', (True, False): 'ADF', (False, False): 'APDF'}.get(
            (same_ip, other_ip), 'conflicting') if baseline else 'unknown'
        trials.append(dict(mapping=mapping, outbound=[sent[0]], sent=sent, baseline=baseline,
                           same_ip_other_port=same_ip, other_ip=other_ip, filtering=kind))
    return trials


def hairpin():
    # Establish both mappings with the public observer. Demonstrate a
    # working return path before interpreting any missing loopback reply.
    observer = udp('rv', RV, 45000)
    clients = [udp(side, f'10.1.{i+1}.2', 47021+i) for i, side in enumerate(SIDES)]
    external = [observed(client, observer) for client in clients]
    evidence['shared_mappings'] = external
    checks['shared_ip'] = external[0][0] == external[1][0] == PUBLIC[0] and external[0] != external[1]
    for i, client in enumerate(clients):
        token = secrets.token_bytes(32)
        observer.sendto(token, external[i])
        checks[f'{SIDES[i]}_control'] = client.recvfrom(64) == (token, observer.getsockname())
    before = counters('edge1', 'input')
    received = []
    for i in (0, 1, 0, 1):
        token = secrets.token_bytes(32)
        clients[i].sendto(token, external[1-i])
        if select.select([clients[1-i]], [], [], .2)[0]:
            data, remote = clients[1-i].recvfrom(64)
            if (data, remote) != (token, external[i]):
                raise ValueError('invalid hairpin response or source')
            received.append(remote)
    rejected = counters('edge1', 'input') - before
    evidence.update(hairpin_sources=received, router_drops=rejected)
    checks['hairpin'] = ((len(received), rejected) == ((4, 0) if scenario == 'hairpin-on' else (0, 4)))


def conntrack_stats():
    output = subprocess.check_output(command('edge1', 'conntrack', '-S'), text=True)
    totals = {}
    for key, value in re.findall(r'(\w+)=(\d+)', output):
        if key != 'cpu':
            totals[key] = totals.get(key, 0) + int(value)
    return totals


@contextlib.contextmanager
def capture(tool, *args):
    # Neither observer may block on a full stdout pipe during the transfer.
    log = resources.enter_context(tempfile.TemporaryFile(mode='w+'))
    with subprocess.Popen(command('edge1', tool, *args), stdout=log, stderr=subprocess.PIPE,
                          text=True, env={**os.environ, 'LC_ALL': 'C'}) as child:
        try:
            if tool == 'tcpdump':
                startup = []
                for line in child.stderr:
                    startup.append(line)
                    if 'listening on' in line:
                        break
                else:
                    raise RuntimeError('tcpdump did not start on edge1: ' + ''.join(startup))
            yield log
        finally:
            child.send_signal(signal.SIGINT)
            errors = child.stderr.read()
            child.wait()
        if child.returncode or (tool == 'tcpdump' and not re.search(r'^0 packets dropped by kernel', errors, re.M)):
            raise RuntimeError(f'{tool} capture failed: {errors}')
        log.seek(0)


def packet_headers(log):
    # Keep tcpdump's timestamp and tuple. Number QUIC v1 Initial DCIDs
    # within this sample only: never serialize packet bytes or actual CIDs.
    cids = {}
    for packet in re.split(r'\n(?=\d+\.)', log.read().strip()):
        if not packet:
            continue
        summary, *hex_lines = packet.splitlines()
        data = bytes.fromhex(''.join(line.partition(':')[2] for line in hex_lines))
        # The lab generates IPv4 without options. -x excludes the SLL2 header.
        udp = data[28:]
        if len(udp) >= 6 and udp[0] & 0xf0 == 0xc0 and udp[1:5] == b'\0\0\0\1':
            size = udp[5]
            if 0 < size <= 20 and len(udp) >= 6 + size:
                group = cids.setdefault(udp[6:6+size], len(cids) + 1)
                summary += f' initial_dcid_group={group}'
        yield summary


def trace_hairpin():
    # Passive observation only: no synchronization between the peers. The
    # shared router sees both original tuples and the translated LAN egress.
    # Snaplen = SLL2 + IPv4 + UDP + QUIC long-header prefix + maximum DCID.
    snaplen = 20 + 20 + 8 + 6 + 20
    before = conntrack_stats()
    with capture('conntrack', '-E', '-p', 'udp', '-o', 'timestamp,id') as events, \
         capture('tcpdump', '-i', 'any', '-y', 'LINUX_SLL2', '-p', '-nn', '-tt', '-q', '-x',
                 '-s', str(snaplen), '--immediate-mode', 'udp and net 10.1.0.0/16 and not host ' + RV) as log:
        result = run_peers()
        table = subprocess.check_output(command('edge1', 'conntrack', '-L', '-p', 'udp', '-o', 'id'),
                                        text=True, stderr=subprocess.DEVNULL)
    after = conntrack_stats()
    candidates = {side: result[side].get('candidate') for side in SIDES}
    packets = list(packet_headers(log))
    unexpected = set()
    for line in packets:
        match = re.search(r'\b(lan[12])\s+(In|Out)\s+IP\s+([\d.]+)\.(\d+) > ', line)
        if not match:
            raise ValueError(f'unexpected hairpin capture: {line}')
        lan, direction, ip, port = match.groups()
        source = f'{ip}:{port}'
        if direction == 'Out' and source != candidates['a' if lan == 'lan1' else 'b']:
            unexpected.add(source)
    evidence['production_hairpin'] = dict(
        candidates=candidates, unexpected_sources=sorted(unexpected), packets=packets,
        events=events.read().splitlines(), table=table.splitlines(),
        stats_delta={key: count - before[key] for key, count in after.items()})
    return result


def isolated_samples():
    if scenario in ('hairpin-on', 'hairpin-off'):
        return hairpin()
    if scenario not in FILTERS and scenario not in ('preserve-sym', 'block-random-dual', 'hard-sym-full-random'):
        return
    if variant == 'conflict':
        return
    observers = [udp('rv', RV, 45000), udp('rv', RV, 45001), udp('rv', ALTERNATE, 45000)]
    if scenario in ('block-random-dual', 'hard-sym-full-random'):
        observers.extend(udp('rv', RV, port) for port in range(45002, 45031))
    evidence['destinations'] = [sock.getsockname() for sock in observers]
    for i, side in enumerate(SIDES):
        sample = evidence[side] = {}
        if scenario in FILTERS:
            sample['filter_trials'] = filtering(i, observers)
            checks[f'{side}_filter'] = all(t['filtering'] == FILTERS[scenario] for t in sample['filter_trials'])
        source = udp(side, f'10.1.{i+1}.2', 47010)
        if scenario == 'preserve-sym':
            contender = udp(side, f'10.1.{i+1}.3', 47010)
            sample['competing_mapping'] = observed(contender, observers[1])
        rounds = [[observed(source, o) for o in observers] for _ in range(2)]
        sample['mapping_trials'] = rounds
        checks[f'{side}_repeat'] = rounds[0] == rounds[1]
        ports = [addr[1] for addr in rounds[0]]
        if scenario in FILTERS:
            checks[f'{side}_eim'] = len(set(rounds[0])) == 1
        elif scenario == 'preserve-sym':
            checks[f'{side}_preservation'] = (sample['competing_mapping'][1] == ports[0] == ports[2]
                                               == 47010 and ports[1] != 47010)
        elif scenario == 'hard-sym-full-random':
            # These checks rule out preserved, incremental and confined-block
            # allocation; a finite sample is not a proof of uniform randomness.
            deltas = {(b - a) % 64512 for a, b in zip(ports, ports[1:])}
            sample['distinct_steps'] = len(deltas)
            checks[f'{side}_spread'] = (all(1024 <= p <= 65535 for p in ports)
                and ports.count(47010) < len(ports) // 2 and len(deltas) > 8
                and len({p // 16384 for p in ports}) >= 3)
        else:
            counts = [sum(base <= p < base + 1000 for p in ports) for base in (20000, 40000)]
            sample['block_counts'] = counts
            checks[f'{side}_blocks'] = min(counts) > 0 and sum(counts) == len(ports)


def counters(edge, chain='forward'):
    rules = json.loads(subprocess.check_output(command(edge, 'nft', '-j', 'list', 'chain', 'ip', 'lab', chain)))
    return sum(expr['counter']['packets'] for item in rules['nftables']
               for expr in item.get('rule', {}).get('expr', []) if 'counter' in expr)


def mappings(i, layer='edge'):
    output = subprocess.check_output(command(f'{layer}{i+1}', 'conntrack', '-L', '-p', 'udp'),
                                     text=True, stderr=subprocess.DEVNULL)
    entries = []
    for line in output.splitlines():
        pairs = re.findall(r'src=(\S+) dst=(\S+) sport=(\d+) dport=(\d+)', line)
        if len(pairs) != 2:
            raise ValueError(f'unexpected conntrack row: {line}')
        (src, dst, sport, dport), (_, external, _, port) = pairs
        if int(sport) in (40001 + i, 46000):
            entries.append(dict(source=src, sport=int(sport), destination=dst, dport=int(dport),
                                external=external, port=int(port)))
    return entries


def mapped(entries, destination, source, dport):
    return next((x['port'] for x in entries if x['destination'] == destination
                 and x['source'] == source and x['dport'] == dport), None)


def before_punch():
    if scenario == 'easy-sym-drift':
        listener = udp('rv', RV, 46000)
        for i, side in enumerate(SIDES):
            sample = evidence[side] = {'before': mappings(i)}
            contender = udp(side, f'10.1.{i+1}.2', 46000)
            sample['concurrent_mapping'] = observed(contender, listener)
    if variant == 'conflict':
        contender = udp('a', '10.1.1.3', 40001)
        contender.sendto(b'competing allocation', (PUBLIC[1], 40002))
        evidence['before'] = mappings(0)


def double_nat():
    for i, side in enumerate(SIDES):
        inner = mappings(i, 'inner')
        outer = mappings(i)
        evidence[side] = dict(inner=inner, outer=outer)
        for target, destination, port in [('rv', RV, 4433), ('peer', PUBLIC[1-i], 40002-i)]:
            # Join the two conntrack observations on the intermediate address
            # and port. Both chains must start at the production socket.
            checks[f'{side}_two_hops_{target}'] = any(
                first['source'] == f'10.1.{i+1}.2' and first['sport'] == 40001+i
                and first['destination'] == second['destination'] == destination
                and first['dport'] == second['dport'] == port
                and first['external'] == second['source'] == f'100.64.{i+1}.2'
                and first['port'] == second['sport']
                and second['external'] == PUBLIC[i] and second['port'] == 40001+i
                for first in inner for second in outer)


def after_punch(result):
    if scenario == 'open':
        for i, side in enumerate(SIDES):
            address = f'[2001:db8:{i+1}::2]' if addresses[2*i].startswith('[') else PUBLIC[i]
            checks[f'{side}_untranslated'] = result[SIDES[1-i]].get('candidate') == f'{address}:{40001+i}'
    if scenario == 'min-ipv6-mtu-1280':
        mtus = {}
        for ns in ('a', 'b', 'edge1', 'edge2', 'gw', 'rv'):
            links = json.loads(subprocess.check_output(command(ns, 'ip', '-j', '-6', 'addr', 'show', 'scope', 'global')))
            mtus[ns] = {link['ifname']: link['mtu'] for link in links}
            expected_links = 3 if ns == 'gw' else 2 if ns.startswith('edge') else 1
            checks[f'{ns}_ipv6_mtu'] = len(links) == expected_links and set(mtus[ns].values()) == {1280}
        evidence['ipv6_mtu'] = mtus
    if scenario == 'ipv6-only-nat64':
        ipv4 = json.loads(subprocess.check_output(command('a', 'ip', '-j', '-4', 'addr', 'show', 'dev', 'eth0')))
        checks['ipv6_only'] = not any(link.get('addr_info') for link in ipv4)
        checks['translated'] = (result['a'].get('candidate', '').startswith('[2001:db8:64::')
                                and result['b'].get('candidate', '').startswith(PUBLIC[0] + ':'))
    if scenario == 'double-nat':
        double_nat()
    if scenario == 'enterprise-http-connect':
        for i, side in enumerate(SIDES):
            # The session must not even try to pass the proxy by. Then show that the router
            # would have refused and counted such packets.
            edge = f'edge{i+1}'
            bypassed = counters(edge)
            udp(side, f'10.1.{i+1}.2').sendto(b'bypass', (RV, 4433))
            tcp = subprocess.run(command(side, 'timeout', '3', 'bash', '-c', f'exec 3<>/dev/tcp/{RV}/443'),
                                 stderr=subprocess.DEVNULL)
            blocked = counters(edge) - bypassed
            evidence[side] = dict(bypassed=bypassed, blocked=blocked)
            checks[f'{side}_only_proxy'] = bypassed == 0
            checks[f'{side}_enforced'] = tcp.returncode != 0 and blocked >= 2
    if scenario == 'easy-sym-drift':
        for i, side in enumerate(SIDES):
            sample = evidence[side]
            entries = sample['after'] = mappings(i)
            source = f'10.1.{i+1}.2'
            ports = [mapped(sample['before'], RV, source, 4433), sample['concurrent_mapping'][1],
                     mapped(entries, PUBLIC[1-i], source, 41000)]
            sample['sequence'] = ports
            checks[f'{side}_drift'] = ports == [41000, 41001, 41002]
    if scenario in ('block-random-dual', 'hard-sym-full-random'):
        for i, side in enumerate(SIDES):
            entries = evidence.setdefault(side, {})['production_mappings'] = mappings(i)
            source = f'10.1.{i+1}.2'
            live = [e for e in entries if e['source'] == source and e['sport'] == 40001+i]
            checks[f'{side}_both_mappings'] = (mapped(live, RV, source, 4433) is not None
                and any(e['destination'] == PUBLIC[1-i] for e in live))
            if scenario == 'block-random-dual':
                checks[f'{side}_production_blocks'] = bool(live) and all(
                    20000 <= e['port'] < 21000 or 40000 <= e['port'] < 41000 for e in live)
    if variant == 'conflict':
        evidence['topology'] = 'PreserveSym × EIF'
        entries = evidence['after'] = mappings(0)
        original = mapped(evidence['before'], RV, '10.1.1.2', 4433)
        competitor = mapped(evidence['before'], PUBLIC[1], '10.1.1.3', 40002)
        actual = mapped(entries, PUBLIC[1], '10.1.1.2', 40002)
        evidence['admitted_remapped_packets'] = counters('edge2')
        checks['collision'] = original == competitor == 40001 and actual not in (None, original)
        checks['remapped_arrived'] = evidence['admitted_remapped_packets'] > 0


def queue(i):
    items = json.loads(subprocess.check_output(command(f'edge{i+1}', 'tc', '-s', '-j', 'qdisc', 'show', 'dev', 'wan')))
    main = next(q for q in items if q['kind'] == 'netem' and q['root'])
    return dict(tail_drops=main['drops'], backlog=main['backlog'], qlen=main['qlen'])


def loss_counts(i, category):
    # The shared deep queue is downstream and never contributes here.
    first_band = {'production': 2, 'background': 4, 'calibration': 6}[category]
    node, device = (f'edge{i+1}', 'wan') if scenario == 'udp-qos-throttled' else (SIDES[i], 'eth0')
    items = json.loads(subprocess.check_output(command(node, 'tc', '-s', '-j', 'qdisc', 'show', 'dev', device)))
    data = {q['parent']: q for q in items if q['kind'] == 'netem'}
    primary = data[f'1:{first_band}']
    classes = [primary]
    if variant == 'baseline':
        classes.append(data[f'1:{first_band+1}'])
    return dict(drops=sum(q['drops'] for q in classes),
                sent=sum(q['packets'] + q['drops'] + q['qlen'] for q in classes),
                seed=primary['options']['seed'])


def calibrate_loss():
    # Use a separate known-size sample after the production trial. Send below
    # the link budget so tail drops cannot masquerade as configured loss.
    observers = [udp('rv', RV, 48000 + i) for i in range(2)]
    clients = [udp(side, f'10.1.{i+1}.2', 48000) for i, side in enumerate(SIDES)]
    for _ in range(100):
        for source, dest in zip(clients, observers):
            address = dest.getsockname()
            for _ in range(20):
                source.sendto(b'calibration', address)
        time.sleep(.015)
    for i, side in enumerate(SIDES):
        stats = loss_counts(i, 'calibration')
        sent = stats['sent']
        lost = stats['drops']
        rate = lost / sent
        expected = loss / 10000
        tolerance = 1 / sent if variant != 'random' else 4 * (expected * (1 - expected) / sent) ** .5
        evidence[side]['calibration'] = dict(stats, actual_bps=round(10000 * rate),
                                             tolerance_bps=round(tolerance * 10000, 2))
        checks[f'{side}_loss'] = sent == 2000 and abs(rate - expected) <= tolerance


def fill_queue(release):
    # One congested uplink. Timestamp every competing datagram on the same
    # monotonic clock, and count late arrivals, not just sequence gaps.
    sender = udp('a', '10.1.1.2', 49000)
    receiver = udp('rv', RV, 49000)
    receiver.setblocking(False)
    destination = receiver.getsockname()
    frame = bytearray(1472)
    sample = evidence['queue'] = dict(peak_bytes=0, peak_packets=0, max_delay_ms=0,
                                      reordered=0, received=0, sent=0)
    highest = -1

    def drain():
        nonlocal highest
        while True:
            try:
                packet = receiver.recv(1472)
            except BlockingIOError:
                return
            seq, timestamp = struct.unpack_from('!QQ', packet)
            delay = (time.monotonic_ns() - timestamp) / 1e6
            sample['max_delay_ms'] = max(sample['max_delay_ms'], round(delay, 2))
            sample['received'] += 1
            sample['reordered'] += int(seq < highest)
            highest = max(seq, highest)

    start = time.monotonic()
    while time.monotonic() - start < 6:
        for _ in range(500):
            struct.pack_into('!QQ', frame, 0, sample['sent'], time.monotonic_ns())
            sender.sendto(frame, destination)
            sample['sent'] += 1
        drain()
        state = queue(0)
        sample['peak_bytes'] = max(sample['peak_bytes'], state['backlog'])
        sample['peak_packets'] = max(sample['peak_packets'], state['qlen'])
        if state['qlen'] >= 9850:
            break
        time.sleep(.04)
    sample['load_ms'] = round((time.monotonic() - start) * 1000)
    # Release the real streams into a full queue, not after the measurement.
    release()
    deadline = time.monotonic() + 7
    while time.monotonic() < deadline and select.select([receiver], [], [], .5)[0]:
        drain()
    checks['backlog'] = sample['peak_packets'] >= 9850 and sample['peak_bytes'] >= 14_000_000
    checks['delay'] = sample['max_delay_ms'] >= 3700
    checks['reordering'] = sample['reordered'] > 0


def run_peers():
    gate = ''
    if scenario == 'udp-blocked':
        gate = 'refusal'
    elif scenario == 'easy-sym-drift' or variant in ('staggered', 'conflict'):
        gate = 'punch'
    elif loss:
        gate = 'connected'
    peers = []
    for i, side in enumerate(SIDES):
        cmd = command(side, 'timeout', '55', probe, 'peer', side, addresses[2*i], addresses[2*i+1],
                      instance, issued, mode)
        env = {**os.environ, 'FLUXLINK_LAB_GATE': gate}
        if scenario == 'enterprise-http-connect':
            env['FLUXLINK_LAB_PROXY'] = f'10.1.{i+1}.1:3128'
        peers.append(subprocess.Popen(cmd, text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE, env=env))

    def release():
        for i, child in enumerate(peers):
            if i == 1 and variant == 'staggered':
                time.sleep(2)
                evidence['head_start_ms'] = round((time.monotonic() - started) * 1000)
                checks['head_start'] = evidence['head_start_ms'] >= 2000
            started = time.monotonic()
            child.stdin.write('continue\n')
            child.stdin.flush()

    if gate:
        ready = [child.stderr.readline().strip() for child in peers]
        checks['checkpoint'] = ready == [f'ready {gate}'] * 2
        if not checks['checkpoint']:
            for child in peers:
                child.stdin.close()
        else:
            if gate == 'refusal':
                hits = evidence['production_rejects'] = [counters('edge1'), counters('edge2')]
                checks['production_rejection'] = min(hits) > 0
            elif gate == 'punch':
                before_punch()
            elif gate == 'connected':
                for i, side in enumerate(SIDES):
                    evidence[side] = {'handshake': loss_counts(i, 'production')}
                if variant == 'random':
                    checks['handshake_loss'] = any(evidence[s]['handshake']['drops'] for s in SIDES)
            if scenario == 'deep-bufferbloat-4s':
                fill_queue(release)
            else:
                release()
    result = {}
    for child, side in zip(peers, SIDES):
        code = child.wait()
        output = child.stdout.read()
        result[side] = json.loads(output) if output else dict(actual='failed', reason=child.stderr.read() or 'no report')
        result[side]['exit'] = code
    if checks.get('checkpoint', True):
        after_punch(result)
    if loss:
        for i, side in enumerate(SIDES):
            sample = evidence.setdefault(side, {})
            sample['production'] = loss_counts(i, 'production')
            sample['background'] = loss_counts(i, 'background')
            if scenario == 'deep-bufferbloat-4s':
                sample['wan'] = queue(i)
            expected = evidence.get('queue', {}).get('sent', 0) if i == 0 else 0
            checks[f'{side}_background'] = sample['background']['sent'] == expected
            checks[f'{side}_production_loss'] = 0 < sample['production']['drops'] < sample['production']['sent']
        calibrate_loss()
    result['evidence'] = evidence
    result['checks'] = checks
    result['netem_drops'] = sum(evidence.get(s, {}).get('production', {}).get('drops', 0) for s in SIDES)
    return result


if __name__ == '__main__':
    prefix, scenario, variant, loss, probe, instance, issued, mode, *addresses = sys.argv[1:]
    loss = int(loss)
    checks = {}
    evidence = {}
    with contextlib.ExitStack() as resources:
        isolated_samples()
        print(json.dumps(trace_hairpin() if scenario == 'hairpin-on' else run_peers()))
