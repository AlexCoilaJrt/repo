#!/usr/bin/env python3
import sys
from scapy.all import rdpcap, IP, TCP, UDP
from collections import defaultdict
import pandas as pd

def extract_features_from_interval(packets, label):
    flows = defaultdict(lambda: {
        'total_pkts': 0, 'tcp_pkts': 0, 'udp_pkts': 0, 'other_pkts': 0,
        'unique_dports': set(), 'total_bytes': 0, 'syn_count': 0
    })
    for pkt in packets:
        if IP not in pkt:
            continue
        src = pkt[IP].src
        size = len(pkt)
        flows[src]['total_pkts'] += 1
        flows[src]['total_bytes'] += size
        if TCP in pkt:
            flows[src]['tcp_pkts'] += 1
            dport = pkt[TCP].dport
            flows[src]['unique_dports'].add(dport)
            if pkt[TCP].flags & 0x02:
                flows[src]['syn_count'] += 1
        elif UDP in pkt:
            flows[src]['udp_pkts'] += 1
            flows[src]['unique_dports'].add(pkt[UDP].dport)
        else:
            flows[src]['other_pkts'] += 1

    rows = []
    for ip, d in flows.items():
        total = d['total_pkts']
        if total == 0:
            continue
        tcp = d['tcp_pkts']
        udp = d['udp_pkts']
        other = d['other_pkts']
        unique_ports = len(d['unique_dports'])
        syn = d['syn_count']
        syn_ratio = syn / tcp if tcp > 0 else 0.0
        avg_pkt_size = d['total_bytes'] / total if total > 0 else 0.0
        duration = 1.0
        bytes_per_sec = d['total_bytes'] / duration
        port_scan_score = unique_ports / total if total > 0 else 0.0
        small_syn_score = (syn_ratio / avg_pkt_size) * 10000 if avg_pkt_size > 0 else 0.0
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

def main():
    if len(sys.argv) != 4:
        sys.stderr.write("Uso: python3 expand_dataset.py <pcap_file> <normal/attack> <window_sec>\n")
        sys.exit(1)
    pcap_file = sys.argv[1]
    label = sys.argv[2]
    window = int(sys.argv[3])

    sys.stderr.write(f"Leyendo {pcap_file}...\n")
    packets = rdpcap(pcap_file)
    if not packets:
        sys.stderr.write("No se encontraron paquetes.\n")
        sys.exit(1)

    start_time = packets[0].time
    end_time = packets[-1].time
    total_duration = end_time - start_time
    sys.stderr.write(f"Duración total: {total_duration:.2f} segundos\n")

    all_rows = []
    current_start = start_time
    while current_start < end_time:
        current_end = current_start + window
        interval_packets = [p for p in packets if current_start <= p.time < current_end]
        if interval_packets:
            rows = extract_features_from_interval(interval_packets, label)
            all_rows.extend(rows)
        current_start = current_end

    df = pd.DataFrame(all_rows)
    df.to_csv(sys.stdout, index=False)

if __name__ == '__main__':
    main()
