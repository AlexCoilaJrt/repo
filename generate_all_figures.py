#!/usr/bin/env python3
import re
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
import numpy as np
from collections import Counter
import joblib

# ---------- 1. Parsear logs reales ----------
def parse_logs():
    log_path = '/var/log/ai_firewall.log'
    events = []
    try:
        with open(log_path, 'r') as f:
            for line in f:
                # Extraer timestamp (asume formato ISO con hora)
                ts_match = re.search(r'(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})', line)
                if not ts_match:
                    continue
                timestamp = ts_match.group(1)
                # Convertir a datetime para ordenar
                try:
                    dt = pd.to_datetime(timestamp)
                except:
                    continue
                # Extraer IP
                ip_match = re.search(r'(\d+\.\d+\.\d+\.\d+)', line)
                if not ip_match:
                    continue
                ip = ip_match.group(1)
                # Clasificación
                if 'ATAQUE' in line or 'BLOQUEADO' in line:
                    clasif = 'BLOCK'
                elif 'Normal:' in line:
                    clasif = 'ALLOW'
                elif 'ZONA GRIS:' in line:
                    clasif = 'ZONA GRIS'
                else:
                    clasif = 'OTROS'
                events.append({'timestamp': dt, 'ip': ip, 'clasificacion': clasif})
    except FileNotFoundError:
        print(f"Archivo {log_path} no encontrado")
    return pd.DataFrame(events)

df = parse_logs()
if df.empty:
    print("No se encontraron eventos. Ejecuta algunos ataques y luego vuelve a correr este script.")
    exit()

# Corregir fechas anómalas (por ejemplo, año 2025)
df = df[df['timestamp'].dt.year >= 2026]  # descarta años anteriores
df = df.sort_values('timestamp')

# ---------- 2. Figura 8.1: Serie temporal de tráfico (normal vs ataque) ----------
plt.figure(figsize=(12,5))
# Crear una columna de conteo por minuto
df_time = df.set_index('timestamp')
# Resample cada minuto y contar cuántos eventos ALLOW y BLOCK
counts = df_time.groupby([pd.Grouper(freq='1min'), 'clasificacion']).size().unstack(fill_value=0)
# Asegurar que existan columnas ALLOW y BLOCK
for col in ['ALLOW', 'BLOCK']:
    if col not in counts:
        counts[col] = 0
plt.plot(counts.index, counts['ALLOW'], label='Tráfico normal (ALLOW)', color='green', linewidth=2)
plt.plot(counts.index, counts['BLOCK'], label='Ataque (BLOCK)', color='red', linewidth=2)
plt.xlabel('Tiempo (minutos)')
plt.ylabel('Eventos por minuto')
plt.title('Serie temporal de tráfico - Detección y bloqueo automático')
plt.legend()
plt.grid(True, alpha=0.3)
plt.tight_layout()
plt.savefig('serie_temporal_trafico.png', dpi=150)
plt.close()
print("✅ Figura 8.1 guardada: serie_temporal_trafico.png")

# ---------- 3. Figura 9.1: Importancia de características (Random Forest) ----------
try:
    model = joblib.load('models/best_model.joblib')
    importances = model.feature_importances_
    feature_names = [
        'total_pkts', 'tcp_pkts', 'udp_pkts', 'other_pkts',
        'unique_dports_count', 'syn_ratio', 'avg_pkt_size', 'duration_sec',
        'bytes_per_sec', 'port_scan_score', 'small_syn_score',
        'potential_flood', 'potential_scan'
    ]
    indices = np.argsort(importances)[::-1]
    plt.figure(figsize=(10,6))
    sns.barplot(x=importances[indices], y=np.array(feature_names)[indices], palette='viridis')
    plt.title('Importancia de características (Random Forest - Gini Impurity)')
    plt.xlabel('Importancia')
    plt.tight_layout()
    plt.savefig('importancia_features_randomforest.png', dpi=150)
    plt.close()
    print("✅ Figura 9.1 guardada: importancia_features_randomforest.png")
except Exception as e:
    print(f"⚠️ No se pudo generar importancia de features: {e}")

# ---------- 4. Figura 9.2: Distribución diaria de conexiones (ALLOW, BLOCK, Falsos Positivos) ----------
# Falsos positivos: eventos clasificados como BLOCK pero cuya IP está en whitelist? En logs no tenemos esa info.
# Simularemos como "ZONA GRIS" o simplemente crearemos una métrica hipotética.
# Para la guía, puedes mostrar la proporción de ALLOW, BLOCK y ZONA GRIS.
plt.figure(figsize=(8,6))
counts_cat = df['clasificacion'].value_counts()
# Reordenar para que ALLOW, BLOCK, ZONA GRIS aparezcan en ese orden
order = ['ALLOW', 'BLOCK', 'ZONA GRIS', 'OTROS']
counts_cat = counts_cat.reindex(order, fill_value=0)
plt.pie(counts_cat, labels=counts_cat.index, autopct='%1.1f%%', colors=['green', 'red', 'orange', 'gray'], startangle=90)
plt.title('Distribución de conexiones: Permitidas (ALLOW), Bloqueadas (BLOCK), Zona Gris')
plt.tight_layout()
plt.savefig('distribucion_conexiones.png', dpi=150)
plt.close()
print("✅ Figura 9.2 guardada: distribucion_conexiones.png")

# ---------- 5. (Opcional) Tabla de decisiones reciente ----------
df_recent = df.tail(10)[['timestamp', 'ip', 'clasificacion']]
print("\n📋 Tabla de decisiones en tiempo real (últimos 10 eventos):")
print(df_recent.to_string(index=False))

print("\n🎉 Todas las figuras generadas correctamente.")
