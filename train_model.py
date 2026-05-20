#!/usr/bin/env python3
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score, confusion_matrix
import joblib
import os
import sys

DATA_PATH = 'dataset_clean.csv'
MODELS_DIR = 'models'
os.makedirs(MODELS_DIR, exist_ok=True)

df = pd.read_csv(DATA_PATH)
df = df[df['label'].isin(['normal', 'attack'])]
df = df.dropna()

if len(df) < 20:
    print(f"Dataset pequeño ({len(df)} filas). Aplicando data augmentation...")
    np.random.seed(42)
    feature_cols = [c for c in df.columns if c not in ['src_ip', 'label']]
    augmented = []
    for _, row in df.iterrows():
        for _ in range(20):
            new_row = row.to_dict()
            for col in feature_cols:
                val = row[col]
                noise = np.random.normal(0, 0.05 * max(abs(val), 1.0))
                new_val = val + noise
                if col in ['total_pkts', 'tcp_pkts', 'udp_pkts', 'other_pkts', 'unique_dports_count', 'potential_flood', 'potential_scan']:
                    new_val = max(0, round(new_val))
                elif col in ['syn_ratio', 'port_scan_score', 'small_syn_score']:
                    new_val = max(0.0, min(1.0, new_val))
                elif col == 'avg_pkt_size':
                    new_val = max(20.0, new_val)
                elif col == 'bytes_per_sec':
                    new_val = max(0.0, new_val)
                if np.isnan(new_val):
                    new_val = val
                new_row[col] = new_val
            augmented.append(new_row)
    df = pd.concat([df, pd.DataFrame(augmented)], ignore_index=True)
    print(f"Dataset después de aumentación: {len(df)} filas")

FEATURES = [
    'total_pkts', 'tcp_pkts', 'udp_pkts', 'other_pkts',
    'unique_dports_count', 'syn_ratio', 'avg_pkt_size',
    'duration_sec', 'bytes_per_sec', 'port_scan_score',
    'small_syn_score', 'potential_flood', 'potential_scan'
]

X = df[FEATURES].copy()
y = df['label'].copy()
X = X.fillna(0)

y_bin = y.map({'normal': 0, 'attack': 1})

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.30, random_state=42, stratify=y
)
_, y_test_bin = train_test_split(y_bin, test_size=0.30, random_state=42, stratify=y_bin)

scaler = StandardScaler()
X_train_sc = scaler.fit_transform(X_train)
X_test_sc = scaler.transform(X_test)

models = {
    'Random Forest': RandomForestClassifier(n_estimators=100, max_depth=12, class_weight='balanced', random_state=42),
    'Gradient Boosting': GradientBoostingClassifier(n_estimators=100, max_depth=5, subsample=0.8, random_state=42),
    'Logistic Regression': LogisticRegression(class_weight='balanced', max_iter=1000, random_state=42)
}

results = []
best_recall = -1
best_model = None
best_name = ""

for name, clf in models.items():
    clf.fit(X_train_sc, y_train)
    y_pred = clf.predict(X_test_sc)
    y_proba = clf.predict_proba(X_test_sc)[:, 1] if hasattr(clf, "predict_proba") else None

    acc = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred, pos_label='attack', zero_division=0)
    rec = recall_score(y_test, y_pred, pos_label='attack', zero_division=0)
    f1 = f1_score(y_test, y_pred, pos_label='attack', zero_division=0)
    auc = roc_auc_score(y_test_bin, y_proba) if y_proba is not None else 0.0

    results.append({'Modelo': name, 'Accuracy': acc, 'Precision': prec, 'Recall': rec, 'F1-Score': f1, 'AUC-ROC': auc})

    if rec > best_recall:
        best_recall = rec
        best_model = clf
        best_name = name

df_results = pd.DataFrame(results)
print("\n" + "="*80)
print("TABLA COMPARATIVA DE MÉTRICAS")
print("="*80)
print(df_results.to_string(index=False))

if best_model is not None:
    joblib.dump(best_model, os.path.join(MODELS_DIR, 'best_model.joblib'))
    joblib.dump(scaler, os.path.join(MODELS_DIR, 'scaler.joblib'))
    print(f"\nMejor modelo: {best_name} (Recall={best_recall:.4f})")
    print(f"Guardado en {MODELS_DIR}/best_model.joblib")

df_results.to_csv(os.path.join(MODELS_DIR, 'model_comparison.csv'), index=False)
print("\nTabla exportada a models/model_comparison.csv")
