#!/usr/bin/env python3
from scapy.all import rdpcap, IP, TCP, UDP
import sys
import pandas as pd
from collections import defaultdict

def extract_features(pcap_file, label):
    packets = rdpcap(pcap_file)
    flows = defaultdict(lambda: {
        'total_pkts': 0,
        'tcp_pkts': 0,
        'udp_pkts': 0,
        'other_pkts': 0,
        'unique_dports': set(),
        'total_bytes': 0,
        'start_time': None,
        'end_time': None,
        'syn_count': 0
    })

    for pkt in packets:
        if IP not in pkt:
            continue
        src = pkt[IP].src
        size = len(pkt)
        ts = pkt.time

        flows[src]['total_pkts'] += 1
        flows[src]['total_bytes'] += size
        if flows[src]['start_time'] is None:
            flows[src]['start_time'] = ts
        flows[src]['end_time'] = ts

        if TCP in pkt:
            flows[src]['tcp_pkts'] += 1
            dport = pkt[TCP].dport
            flows[src]['unique_dports'].add(dport)
            if pkt[TCP].flags & 0x02:  # SYN flag
                flows[src]['syn_count'] += 1
        elif UDP in pkt:
            flows[src]['udp_pkts'] += 1
            flows[src]['unique_dports'].add(pkt[UDP].dport)
        else:
            flows[src]['other_pkts'] += 1

    rows = []
    for ip, d in flows.items():
        total = d['total_pkts']
        tcp = d['tcp_pkts']
        udp = d['udp_pkts']
        other = d['other_pkts']
        unique_ports = len(d['unique_dports'])
        syn = d['syn_count']
        syn_ratio = syn / tcp if tcp > 0 else 0
        avg_pkt_size = d['total_bytes'] / total if total > 0 else 0
        duration = d['end_time'] - d['start_time'] if d['start_time'] else 0
        bytes_per_sec = d['total_bytes'] / duration if duration > 0 else 0
        port_scan_score = unique_ports / total if total > 0 else 0
        small_syn_score = (syn_ratio / avg_pkt_size) * 10000 if avg_pkt_size > 0 else 0
        potential_flood = 1 if (syn_ratio > 0.5 and total > 500) else 0
        potential_scan = 1 if unique_ports > 100 else 0

        rows.append({
            'src_ip': ip,
            'total_pkts': total,
            'tcp_pkts': tcp,
            'udp_pkts': udp,
            'other_pkts': other,
            'unique_dports_count': unique_ports,
            'syn_ratio': syn_ratio,
            'avg_pkt_size': avg_pkt_size,
            'duration_sec': duration,
            'bytes_per_sec': bytes_per_sec,
            'port_scan_score': port_scan_score,
            'small_syn_score': small_syn_score,
            'potential_flood': potential_flood,
            'potential_scan': potential_scan,
            'label': label
        })
    return rows

if __name__ == '__main__':
    if len(sys.argv) != 3:
        print("Uso: python3 extract_features.py <archivo.pcap> <normal/attack>")
        sys.exit(1)
    pcap_file = sys.argv[1]
    label = sys.argv[2]
    features = extract_features(pcap_file, label)
    df = pd.DataFrame(features)
    df.to_csv(sys.stdout, index=False)
