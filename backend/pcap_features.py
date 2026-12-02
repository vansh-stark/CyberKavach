"""Offline TCP/UDP flow extraction. Schema-compatible, not CICFlowMeter parity-certified."""
from collections import OrderedDict
from dataclasses import dataclass
import math
import statistics

EXTRACTOR = 'cyberkavach-pcap-v1-experimental'

@dataclass
class Packet:
    time: float
    length: int
    header: int
    flags: int
    window: int
    wire: int
    direction: int

def summary(values):
    if not values:
        return dict(Mean=0., Std=0., Max=0., Min=0.)
    return dict(Mean=statistics.mean(values), Std=statistics.stdev(values) if len(values)>1 else 0.,
                Max=max(values), Min=min(values))

def differences(times):
    return [(b-a)*1e6 for a,b in zip(times,times[1:])]

def features(packets, port):
    result = {'Destination Port': port}
    duration = packets[-1].time-packets[0].time
    result['Flow Duration'] = duration*1e6
    lengths = [p.length for p in packets]
    def put(prefix, values):
        for key,value in summary(values).items(): result[f'{prefix} {key}'] = value
    put('Flow IAT', differences([p.time for p in packets]))
    totals = []
    counts = []
    # Split activity at 5 seconds and subflows at 1 second, using capture timestamps.
    active, idle, start, last, subflows = [], [], packets[0].time, packets[0].time, 1
    for p in packets[1:]:
        gap = p.time-last
        if gap>1: subflows += 1
        if gap>5:
            active.append((last-start)*1e6)
            idle.append(gap*1e6)
            start = p.time
        last = p.time
    active.append((last-start)*1e6)
    put('Active', active)
    put('Idle', idle)
    for direction, prefix, long_name in [(0,'Fwd','forward'), (1,'Bwd','backward')]:
        group = [p for p in packets if p.direction==direction]
        sizes = [p.length for p in group]
        count, total = len(group), sum(sizes)
        counts.append(count); totals.append(total)
        result['Total Fwd Packets' if direction==0 else 'Total Backward Packets'] = count
        result[f'Total Length of {prefix} Packets'] = total
        put(f'{prefix} Packet Length', sizes)
        iats = differences([p.time for p in group])
        put(f'{prefix} IAT', iats)
        result[f'{prefix} IAT Total'] = sum(iats)
        result[f'{prefix} Header Length'] = sum(p.header for p in group)
        result[f'{prefix} Packets/s'] = count/duration if duration else 0
        result[f'{prefix} PSH Flags'] = sum(bool(p.flags & 8) for p in group)
        result[f'{prefix} URG Flags'] = sum(bool(p.flags & 32) for p in group)
        result[f'Avg {prefix} Segment Size'] = total/count if count else 0
        result[f'Init_Win_bytes_{long_name}'] = group[0].window if group else -1
        result[f'Subflow {prefix} Packets'] = count/subflows
        result[f'Subflow {prefix} Bytes'] = total/subflows
        # A bulk is >=4 data-bearing packets in one direction, <=1s apart,
        # broken by payload traffic in the other direction.
        bulks, run = [], []
        for p in packets:
            if not p.length: continue
            if p.direction != direction or (run and p.time-run[-1].time>1):
                if len(run)>=4: bulks.append(run)
                run=[]
            if p.direction==direction: run.append(p)
        if len(run)>=4: bulks.append(run)
        bulk_bytes=sum(sum(p.length for p in group) for group in bulks)
        bulk_packets=sum(len(group) for group in bulks)
        bulk_duration=sum(group[-1].time-group[0].time for group in bulks)
        result[f'{prefix} Avg Bytes/Bulk']=bulk_bytes/len(bulks) if bulks else 0
        result[f'{prefix} Avg Packets/Bulk']=bulk_packets/len(bulks) if bulks else 0
        result[f'{prefix} Avg Bulk Rate']=bulk_bytes/bulk_duration if bulk_duration else 0
    result['Flow Bytes/s']=sum(totals)/duration if duration else 0
    result['Flow Packets/s']=len(packets)/duration if duration else 0
    put('Packet Length', lengths)
    result['Min Packet Length']=result.pop('Packet Length Min')
    result['Max Packet Length']=result.pop('Packet Length Max')
    result['Packet Length Variance']=result['Packet Length Std']**2
    result['Average Packet Size']=sum(lengths)/len(packets)
    result['Down/Up Ratio']=counts[1]/counts[0] if counts[0] else 0
    for name,flag in [('FIN',1),('SYN',2),('RST',4),('PSH',8),('ACK',16),('URG',32),('CWE',128),('ECE',64)]:
        result[f'{name} Flag Count']=sum(bool(p.flags & flag) for p in packets)
    result['Fwd Header Length.1']=result['Fwd Header Length']
    result['act_data_pkt_fwd']=sum(p.direction==0 and p.length>0 for p in packets)
    result['min_seg_size_forward']=min(p.header for p in packets if p.direction==0)
    if not all(math.isfinite(v) for v in result.values()):
        raise ValueError('Non-finite extracted feature')
    return result

def extract(path, packet_limit, stop, progress):
    from scapy.all import PcapReader, IP, IPv6, TCP, UDP
    flows = OrderedDict()
    last_time = -math.inf
    def emit(key, item, reason):
        origin, packets = item
        src, sport, dst, dport, protocol = origin
        return dict(srcIp=src, dstIp=dst, srcPort=sport, dstPort=dport, proto=protocol,
                    len=sum(p.wire for p in packets), features=features(packets,dport),
                    capturedAt=packets[0].time, packetCount=len(packets), flowEndReason=reason,
                    extractor=EXTRACTOR, featureParityValidated=False)
    with PcapReader(str(path)) as reader:
        for raw in reader:
            if stop.is_set(): return
            progress['packetsRead'] += 1
            timestamp=float(raw.time)
            # Backward timestamps cannot produce meaningful IATs in streaming mode.
            if not math.isfinite(timestamp) or timestamp<last_time:
                progress['packetsSkipped'] += 1
                if progress['packetsRead']>=packet_limit: break
                continue
            last_time=timestamp
            while flows and timestamp-next(iter(flows.values()))[1][-1].time>30:
                key,item=flows.popitem(last=False)
                yield emit(key,item,'idle_timeout')
            ip = raw.getlayer(IP) or raw.getlayer(IPv6)
            transport = ip.payload if ip is not None else None
            if (not isinstance(transport,(TCP,UDP)) or
                    (isinstance(ip,IP) and (ip.frag or int(ip.flags)&1))):
                progress['packetsSkipped']+=1
            else:
                protocol='TCP' if isinstance(transport,TCP) else 'UDP'
                origin=(ip.src,int(transport.sport),ip.dst,int(transport.dport),protocol)
                key=(protocol,tuple(sorted(((ip.src,int(transport.sport)),(ip.dst,int(transport.dport))))))
                if key in flows and (timestamp-flows[key][1][0].time>=120 or len(flows[key][1])>=2000):
                    yield emit(key,flows.pop(key),'resource_or_duration_limit')
                if key not in flows:
                    if len(flows)>=2000:
                        old,item=flows.popitem(last=False)
                        yield emit(old,item,'active_flow_limit')
                    flows[key]=(origin,[])
                initial,packets=flows[key]
                header=int(transport.dataofs or 5)*4 if protocol=='TCP' else 8
                captured=len(bytes(transport))
                declared=(int(ip.len)-int(ip.ihl)*4) if isinstance(ip,IP) else int(ip.plen)
                if captured<declared or header>captured:
                    progress['packetsSkipped']+=1
                    if not packets: flows.pop(key)
                else:
                    packets.append(Packet(timestamp,max(0,declared-header),header,
                        int(transport.flags) if protocol=='TCP' else 0,
                        int(transport.window) if protocol=='TCP' else -1,len(raw),0 if origin==initial else 1))
                    flows.move_to_end(key)
                    if protocol=='TCP' and (int(transport.flags)&4 or sum(bool(p.flags&1) for p in packets)>=2):
                        yield emit(key,flows.pop(key),'tcp_close')
            if progress['packetsRead']>=packet_limit:
                progress['packetLimitReached']=True
                break
    for key,item in flows.items():
        if stop.is_set(): return
        if item[1]: yield emit(key,item,'end_of_input')
