from flask import Flask, render_template
import pandas as pd
import re
from collections import Counter

app = Flask(__name__)

def parsear_logs():
    """Lee /var/log/ai_firewall.log y extrae eventos con clasificación correcta."""
    log_path = '/var/log/ai_firewall.log'
    eventos = []
    try:
        with open(log_path, 'r') as f:
            for linea in f:
                # Timestamp (formato ISO)
                ts_match = re.search(r'(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})', linea)
                if not ts_match:
                    continue
                timestamp = ts_match.group(1)
                # IP origen
                ip_match = re.search(r'(\d+\.\d+\.\d+\.\d+)', linea)
                if not ip_match:
                    continue
                ip = ip_match.group(1)
                # Clasificación
                if 'ATAQUE' in linea or 'BLOQUEADO' in linea:
                    clasificacion = 'BLOCK'
                elif 'Normal:' in linea:
                    clasificacion = 'ALLOW'
                elif 'ZONA GRIS:' in linea:
                    clasificacion = 'ZONA GRIS'
                else:
                    clasificacion = 'OTROS'
                eventos.append({
                    'timestamp': timestamp,
                    'ip': ip,
                    'clasificacion': clasificacion
                })
    except FileNotFoundError:
        print(f"Error: Archivo {log_path} no encontrado")
    return eventos

@app.route('/')
def index():
    eventos = parsear_logs()
    if not eventos:
        return render_template('index.html', sin_datos=True)

    df = pd.DataFrame(eventos)
    df['datetime'] = pd.to_datetime(df['timestamp'])
    df = df.sort_values('datetime')

    # ---- Gráfico de series temporales (eventos por minuto) ----
    df['minuto'] = df['datetime'].dt.floor('1min')
    conteo_minuto = df.groupby(['minuto', 'clasificacion']).size().unstack(fill_value=0)

    if not conteo_minuto.empty:
        minutos = conteo_minuto.index.astype(str).tolist()
        # Obtener las columnas (pueden no existir)
        allow_counts = list(conteo_minuto.get('ALLOW', [0] * len(minutos)))
        block_counts = list(conteo_minuto.get('BLOCK', [0] * len(minutos)))
    else:
        minutos = []
        allow_counts = []
        block_counts = []

    # ---- Distribución general (gráfico de pastel) ----
    distribucion = df['clasificacion'].value_counts().to_dict()
    pie_labels = list(distribucion.keys())
    pie_values = list(distribucion.values())

    # ---- Top 10 IPs más hostiles (BLOCK) ----
    ips_block = df[df['clasificacion'] == 'BLOCK']['ip'].value_counts().head(10).to_dict()
    top_ips = list(ips_block.keys())
    top_counts = list(ips_block.values())

    # ---- Tabla de eventos recientes (últimos 15) ----
    eventos_recientes = df.tail(15)[['timestamp', 'ip', 'clasificacion']].to_dict('records')[::-1]

    return render_template('index.html',
                           sin_datos=False,
                           minutos=minutos,
                           allow_counts=allow_counts,
                           block_counts=block_counts,
                           pie_labels=pie_labels,
                           pie_values=pie_values,
                           top_ips=top_ips,
                           top_counts=top_counts,
                           eventos_recientes=eventos_recientes)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8080, debug=True)
