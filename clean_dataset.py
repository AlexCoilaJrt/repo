import pandas as pd

# Cargar el dataset
df = pd.read_csv('/home/alex/pcap/dataset_clean.csv')

# Mostrar información antes
print("Antes de limpiar:")
print(df['label'].value_counts())
print(f"Total filas: {len(df)}")

# 1. Eliminar filas donde label no sea 'normal' o 'attack'
df = df[df['label'].isin(['normal', 'attack'])]

# 2. Eliminar filas donde src_ip sea la del firewall (192.168.1.1) o loopback (127.0.0.1)
df = df[~df['src_ip'].isin(['192.168.1.1', '127.0.0.1'])]

# 3. Eliminar posibles duplicados de encabezado (si alguna fila tiene 'src_ip' como valor)
df = df[df['src_ip'] != 'src_ip']

# 4. Convertir columnas numéricas (excepto src_ip y label) a float/int
for col in df.columns:
    if col not in ['src_ip', 'label']:
        df[col] = pd.to_numeric(df[col], errors='coerce')

# 5. Eliminar filas con valores nulos que pudieron quedar
df = df.dropna()

print("\nDespués de limpiar:")
print(df['label'].value_counts())
print(f"Total filas: {len(df)}")

# Guardar el dataset limpio
df.to_csv('/home/alex/firewall_ia/dataset_clean.csv', index=False)
print("\nDataset limpio guardado en /home/alex/firewall_ia/dataset_clean.csv")
