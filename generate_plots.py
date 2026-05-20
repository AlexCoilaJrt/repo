#!/usr/bin/env python3
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.metrics import confusion_matrix, roc_curve, auc
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split
import joblib
import os

# 1. Cargar dataset limpio
df = pd.read_csv('dataset_clean.csv')
df = df[df['label'].isin(['normal', 'attack'])]

FEATURES = [
    'total_pkts', 'tcp_pkts', 'udp_pkts', 'other_pkts',
    'unique_dports_count', 'syn_ratio', 'avg_pkt_size',
    'duration_sec', 'bytes_per_sec', 'port_scan_score',
    'small_syn_score', 'potential_flood', 'potential_scan'
]

X = df[FEATURES]
y = df['label']
y_bin = y.map({'normal': 0, 'attack': 1})

# 2. Dividir en train/test (igual que en train_model.py)
X_train, X_test, y_train, y_test = train_test_split(
    X, y_bin, test_size=0.30, random_state=42, stratify=y_bin
)

# Escalar
scaler = StandardScaler()
X_train_sc = scaler.fit_transform(X_train)
X_test_sc = scaler.transform(X_test)

# 3. Definir y entrenar los tres modelos
models = {
    'Random Forest': RandomForestClassifier(n_estimators=100, max_depth=12, class_weight='balanced', random_state=42),
    'Gradient Boosting': GradientBoostingClassifier(n_estimators=100, max_depth=5, subsample=0.8, random_state=42),
    'Logistic Regression': LogisticRegression(class_weight='balanced', max_iter=1000, random_state=42)
}

# Diccionario para guardar las predicciones de probabilidad
probas = {}

for name, clf in models.items():
    clf.fit(X_train_sc, y_train)
    proba = clf.predict_proba(X_test_sc)[:, 1]
    probas[name] = proba

# 4. Gráfico de curvas ROC comparativas
plt.figure(figsize=(10, 8))
colors = ['darkorange', 'green', 'blue']
for (name, proba), color in zip(probas.items(), colors):
    fpr, tpr, _ = roc_curve(y_test, proba)
    roc_auc = auc(fpr, tpr)
    plt.plot(fpr, tpr, color=color, lw=2, label=f'{name} (AUC = {roc_auc:.2f})')

plt.plot([0, 1], [0, 1], color='navy', lw=2, linestyle='--')
plt.xlim([0.0, 1.0])
plt.ylim([0.0, 1.05])
plt.xlabel('Tasa de Falsos Positivos (FPR)', fontsize=12)
plt.ylabel('Tasa de Verdaderos Positivos (TPR)', fontsize=12)
plt.title('Curvas ROC Comparativas de los Modelos', fontsize=14)
plt.legend(loc="lower right")
plt.grid(True)
plt.savefig('curvas_roc_comparativas.png', dpi=300, bbox_inches='tight')
plt.close()


