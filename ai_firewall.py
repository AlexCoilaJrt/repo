#!/usr/bin/env python3
import subprocess
import sys
import os
import logging
import pandas as pd
import joblib
from scapy.utils import PcapReader
from scapy.layers.inet import IP, TCP, UDP
from scapy.config import conf
conf.load_layers = []
from collections import defaultdict

# Rutas absolutas a los modelos (ajusta si es necesario)
MODEL_PATH = '/home/alex/firewall_ia/models/best_model.joblib'
SCALER_PATH = '/home/alex/firewall_ia/models/scaler.joblib'

# Configuración de logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    handlers=[
        logging.FileHandler('/var/log/ai_firewall.log'),
        logging.StreamHandler()
    ]
)
log = logging.getLogger('ai_firewall')

# Lista blanca (IPs que nunca se bloquean)
WHITELIST = {'127.0.0.1', '192.168.1.1', '192.168.1.20'}
log.warning(f"WHITELIST ACTIVADA: {WHITELIST}")
# Historial de sospecha para zona gris (persistente entre ventanas)
HISTORIAL_GRIS = defaultdict(int)

# Parámetros de la zona gris
UMBRAL_CRITICO = 85.0          # bloqueo directo si confianza >= 85%
UMBRAL_GRIS_INFERIOR = 50.0    # a partir de 50% entra en zona gris
MAX_REINCIDENCIAS = 3          # tras 3 reincidencias en zona gris -> bloqueo

def extract_flows_from_pcap(pcap_file):
    """
    Lee un pcap en streaming y retorna:
        - lista de IPs origen
        - DataFrame con las 13 características (sin escalar)
    """
    flows = defaultdict(lambda: {
        'total_pkts': 0, 'tcp_pkts': 0, 'udp_pkts': 0, 'other_pkts': 0,
        'unique_dports': set(), 'total_bytes': 0, 'syn_count': 0
    })
    packet_count = 0
    with PcapReader(pcap_file) as pcap_reader:
        for pkt in pcap_reader:
            packet_count += 1
            if packet_count % 10000 == 0:
                log.info(f"Procesados {packet_count} paquetes...")
            if IP not in pkt:
                continue
            src = pkt[IP].src
            size = len(pkt)
            f = flows[src]
            f['total_pkts'] += 1
            f['total_bytes'] += size
            if TCP in pkt:
                f['tcp_pkts'] += 1
                dport = pkt[TCP].dport
                f['unique_dports'].add(dport)
                if pkt[TCP].flags & 0x02:
                    f['syn_count'] += 1
            elif UDP in pkt:
                f['udp_pkts'] += 1
                f['unique_dports'].add(pkt[UDP].dport)
            else:
                f['other_pkts'] += 1

    log.info(f"Total paquetes leídos: {packet_count}")

    rows = []
    ips = []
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
        duration = 1.0  # duración fija (1 segundo por ventana)
        bytes_per_sec = d['total_bytes'] / duration
        port_scan_score = unique_ports / total if total > 0 else 0.0
        small_syn_score = (syn_ratio / avg_pkt_size) * 10000 if avg_pkt_size > 0 else 0.0
        potential_flood = 1 if (syn_ratio > 0.5 and total > 500) else 0
        potential_scan = 1 if unique_ports > 100 else 0

        rows.append({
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
            'potential_scan': potential_scan
        })
        ips.append(ip)
    df = pd.DataFrame(rows)
    return ips, df

def block_ip_nft(ip: str) -> None:
    """Añade IP al set ia_blocklist con timeout de 1 hora."""
    if ip in WHITELIST:
        log.info(f"IP {ip} en whitelist, no se bloquea.")
        return
    cmd = ['sudo', 'nft', 'add', 'element', 'inet filter', 'ia_blocklist', f'{{{ip}}}']
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode == 0:
        log.warning(f"BLOQUEADO: {ip}")
    else:
        log.error(f"Error al bloquear {ip}: {result.stderr}")

def run(pcap_file: str) -> None:
    if not os.path.exists(pcap_file):
        log.error(f"Archivo {pcap_file} no encontrado.")
        return
    log.info(f"Procesando {pcap_file}...")

    clf = joblib.load(MODEL_PATH)
    scaler = joblib.load(SCALER_PATH)

    ips, df = extract_flows_from_pcap(pcap_file)
    if df.empty:
        log.info("No se encontraron flujos válidos.")
        return

    feature_order = [
        'total_pkts', 'tcp_pkts', 'udp_pkts', 'other_pkts',
        'unique_dports_count', 'syn_ratio', 'avg_pkt_size',
        'duration_sec', 'bytes_per_sec', 'port_scan_score',
        'small_syn_score', 'potential_flood', 'potential_scan'
    ]
    df = df[feature_order]

    X_sc = scaler.transform(df.values)
    preds = clf.predict(X_sc)
    probas = clf.predict_proba(X_sc)

    for ip, pred, proba in zip(ips, preds, probas):
        conf = max(proba) * 100
        if pred == 'attack':
            if conf >= UMBRAL_CRITICO:
                log.warning(f"ATAQUE confirmado (confianza alta: {conf:.1f}%) -> BLOQUEANDO {ip}")
                block_ip_nft(ip)
                HISTORIAL_GRIS[ip] = 0
            elif conf >= UMBRAL_GRIS_INFERIOR:
                HISTORIAL_GRIS[ip] += 1
                log.info(f"ZONA GRIS: {ip} (confianza={conf:.1f}%) - Sospecha {HISTORIAL_GRIS[ip]}/{MAX_REINCIDENCIAS}")
                if HISTORIAL_GRIS[ip] >= MAX_REINCIDENCIAS:
                    log.warning(f"Reincidencias alcanzadas ({MAX_REINCIDENCIAS}) -> bloqueando {ip}")
                    block_ip_nft(ip)
                    HISTORIAL_GRIS[ip] = 0
            else:
                log.info(f"Confianza baja ({conf:.1f}%) para {ip} -> NO bloqueado (falso positivo probable)")
                HISTORIAL_GRIS[ip] = 0
        else:   # normal
            log.info(f"Normal: {ip} (confianza={conf:.1f}%)")
            HISTORIAL_GRIS[ip] = 0

if __name__ == '__main__':
    if len(sys.argv) != 2:
        print("Uso: sudo python3 ai_firewall.py <archivo.pcap>")
        sys.exit(1)
    run(sys.argv[1])
