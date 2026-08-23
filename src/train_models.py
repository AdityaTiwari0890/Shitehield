import os
import sys
from pathlib import Path
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.linear_model import LogisticRegression
from sklearn.naive_bayes import GaussianNB
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score
import joblib

ROOT = Path(__file__).resolve().parents[1]
models_dir = ROOT / 'models'
models_dir.mkdir(exist_ok=True)

feature_cols = ['url_length', 'num_digits', 'num_special', 'has_ip', 'path_length', 'domain_length', 'num_subdomains', 'has_suspicious_words', 'entropy']

csv_path = ROOT / 'url_features.csv'
if csv_path.exists():
    print(f"Loading dataset from {csv_path}...")
    df = pd.read_csv(csv_path)
else:
    print(f"Dataset {csv_path} not found. Generating synthetic dataset for model training...")
    np.random.seed(42)
    n_half = 1000
    benign_data = {
        'url_length': np.random.randint(15, 45, n_half),
        'num_digits': np.random.randint(0, 4, n_half),
        'num_special': np.random.randint(3, 9, n_half),
        'has_ip': np.zeros(n_half, dtype=int),
        'path_length': np.random.randint(0, 20, n_half),
        'domain_length': np.random.randint(8, 22, n_half),
        'num_subdomains': np.random.randint(0, 2, n_half),
        'has_suspicious_words': np.random.choice([0, 1], p=[0.95, 0.05], size=n_half),
        'entropy': np.random.uniform(2.5, 3.8, n_half)
    }
    malicious_data = {
        'url_length': np.random.randint(55, 180, n_half),
        'num_digits': np.random.randint(8, 45, n_half),
        'num_special': np.random.randint(12, 35, n_half),
        'has_ip': np.random.choice([0, 1], p=[0.7, 0.3], size=n_half),
        'path_length': np.random.randint(25, 90, n_half),
        'domain_length': np.random.randint(20, 55, n_half),
        'num_subdomains': np.random.randint(1, 5, n_half),
        'has_suspicious_words': np.random.choice([0, 1], p=[0.3, 0.7], size=n_half),
        'entropy': np.random.uniform(4.0, 5.6, n_half)
    }
    df_b = pd.DataFrame(benign_data)
    df_b['label'] = 0
    df_m = pd.DataFrame(malicious_data)
    df_m['label'] = 1
    df = pd.concat([df_b, df_m], ignore_index=True)

X = df[feature_cols]
y = df['label']

X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)

models = {
    'logistic_regression': LogisticRegression(random_state=42, max_iter=1000),
    'naive_bayes': GaussianNB(),
    'random_forest': RandomForestClassifier(random_state=42, n_estimators=100)
}

for name, model in models.items():
    print(f"Training {name}...")
    model.fit(X_train, y_train)
    
    y_pred = model.predict(X_test)
    y_proba = model.predict_proba(X_test)[:, 1]
    
    acc = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred)
    rec = recall_score(y_test, y_pred)
    f1 = f1_score(y_test, y_pred)
    auc = roc_auc_score(y_test, y_proba)
    
    print(f"{name} - Acc: {acc:.4f}, Prec: {prec:.4f}, Rec: {rec:.4f}, F1: {f1:.4f}, AUC: {auc:.4f}")
    
    joblib.dump(model, models_dir / f'{name}.pkl')

# Train Isolation Forest
print("Training isolation_forest...")
iso = IsolationForest(random_state=42, contamination=0.1)
iso.fit(X)
joblib.dump(iso, models_dir / 'isolation_forest.pkl')

print("All models successfully trained and saved to models/ directory.")