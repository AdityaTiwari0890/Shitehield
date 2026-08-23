import os
import time
import socket
from urllib.parse import urlparse
from collections import Counter
import numpy as np
import pandas as pd
import joblib
import requests
from requests.exceptions import RequestException
from src.config import API_KEYS, TRUSTED_DOMAINS


def _ensure_models_exist(models_dir: str):
    """Auto-train and save missing models if pickled model files are absent."""
    rf_path = os.path.join(models_dir, 'random_forest.pkl')
    log_reg_path = os.path.join(models_dir, 'logistic_regression.pkl')
    nb_path = os.path.join(models_dir, 'naive_bayes.pkl')
    iso_path = os.path.join(models_dir, 'isolation_forest.pkl')

    if os.path.exists(rf_path) and os.path.exists(log_reg_path) and os.path.exists(nb_path) and os.path.exists(iso_path):
        return

    os.makedirs(models_dir, exist_ok=True)
    np.random.seed(42)
    n_samples = 1000
    n_half = n_samples // 2

    feature_cols = ['url_length', 'num_digits', 'num_special', 'has_ip', 'path_length', 'domain_length', 'num_subdomains', 'has_suspicious_words', 'entropy']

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

    df_full = pd.concat([df_b, df_m], ignore_index=True)
    X = df_full[feature_cols]
    y = df_full['label']

    if not os.path.exists(rf_path):
        from sklearn.ensemble import RandomForestClassifier
        rf = RandomForestClassifier(n_estimators=100, random_state=42)
        rf.fit(X, y)
        joblib.dump(rf, rf_path)

    if not os.path.exists(log_reg_path):
        from sklearn.linear_model import LogisticRegression
        lr = LogisticRegression(random_state=42, max_iter=1000)
        lr.fit(X, y)
        joblib.dump(lr, log_reg_path)

    if not os.path.exists(nb_path):
        from sklearn.naive_bayes import GaussianNB
        nb = GaussianNB()
        nb.fit(X, y)
        joblib.dump(nb, nb_path)

    if not os.path.exists(iso_path):
        from sklearn.ensemble import IsolationForest
        iso = IsolationForest(random_state=42, contamination=0.1)
        iso.fit(X)
        joblib.dump(iso, iso_path)


def is_trusted_domain(url: str) -> bool:
    try:
        test_url = url if url.startswith(('http://', 'https://')) else 'https://' + url
        parsed = urlparse(test_url)
        domain = parsed.netloc.lower()
        if not domain:
            domain = parsed.path.lower().split('/')[0]
        if ':' in domain:
            domain = domain.split(':')[0]
        return any(td in domain for td in TRUSTED_DOMAINS)
    except Exception:
        return False


def is_url_alive(url: str) -> bool:
    test_url = url if url.startswith(('http://', 'https://')) else 'https://' + url
    headers = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'}
    try:
        r = requests.head(test_url, timeout=5, allow_redirects=True, headers=headers)
        return r.status_code < 400
    except Exception:
        try:
            r = requests.get(test_url, timeout=5, allow_redirects=True, headers=headers, stream=True)
            return r.status_code < 400
        except Exception:
            return False


def extract_features(url: str) -> dict:
    features = {}
    features['url_length'] = len(url)
    features['num_digits'] = sum(c.isdigit() for c in url)
    special_chars = ['@', '?', '-', '_', '.', '/', '=', '&', '%', '+', '$', '#', '!', '*', '(', ')', '[', ']', '{', '}', '|', '\\', ':', ';', '"', "'", '<', '>', ',']
    features['num_special'] = sum(url.count(char) for char in special_chars)

    test_url = url if url.startswith(('http://', 'https://')) else 'https://' + url
    parsed = urlparse(test_url)
    domain = parsed.netloc.split(':')[0] if parsed.netloc else parsed.path.split('/')[0]

    try:
        import ipaddress
        ipaddress.ip_address(domain)
        features['has_ip'] = 1
    except Exception:
        features['has_ip'] = 0

    features['path_length'] = len(parsed.path)
    features['domain_length'] = len(domain)
    features['num_subdomains'] = max(0, domain.count('.') - 1) if domain else 0

    suspicious_words = ['login', 'verify', 'secure', 'account', 'update', 'bank', 'paypal', 'free', 'win', 'password']
    features['has_suspicious_words'] = int(any(word in url.lower() for word in suspicious_words))

    def entropy(s):
        p, lns = Counter(s), float(len(s))
        return -sum(count/lns * np.log2(count/lns) for count in p.values()) if lns > 0 else 0

    features['entropy'] = entropy(url)
    return features


def load_models():
    base = os.path.join(os.path.dirname(__file__), '..', 'models')
    _ensure_models_exist(base)
    models = {}
    models['log_reg'] = joblib.load(os.path.join(base, 'logistic_regression.pkl'))
    models['nb'] = joblib.load(os.path.join(base, 'naive_bayes.pkl'))
    models['rf'] = joblib.load(os.path.join(base, 'random_forest.pkl'))
    models['iso'] = joblib.load(os.path.join(base, 'isolation_forest.pkl'))
    return models


def _check_virustotal(url: str, api_key: str, timeout: int = 10) -> dict:
    if not api_key:
        return {'malicious': False, 'confidence': 0.0, 'details': 'VirusTotal: API key not provided'}

    headers = {'x-apikey': api_key}
    try:
        resp = requests.post('https://www.virustotal.com/api/v3/urls', data={'url': url}, headers=headers, timeout=timeout)
        if resp.status_code not in (200, 201):
            return {'malicious': False, 'confidence': 0.0, 'details': f'VirusTotal: submit failed ({resp.status_code})'}

        url_id = resp.json().get('data', {}).get('id')
        if not url_id:
            return {'malicious': False, 'confidence': 0.0, 'details': 'VirusTotal: no id returned'}

        time.sleep(2)
        rep = requests.get(f'https://www.virustotal.com/api/v3/urls/{url_id}', headers=headers, timeout=timeout)
        if rep.status_code != 200:
            return {'malicious': False, 'confidence': 0.0, 'details': f'VirusTotal: report fetch failed ({rep.status_code})'}

        data = rep.json().get('data', {}).get('attributes', {})
        stats = data.get('last_analysis_stats') or data.get('last_analysis_results') or {}
        if isinstance(stats, dict):
            positives = stats.get('malicious', 0)
            total = sum(v for v in stats.values() if isinstance(v, int)) or 0
            confidence = (positives / total) if total > 0 else 0.0
            malicious = positives > 0
            return {'malicious': malicious, 'confidence': float(confidence), 'details': f'VirusTotal: {positives}/{total} engines flagged'}

        return {'malicious': False, 'confidence': 0.0, 'details': 'VirusTotal: unexpected report format'}
    except RequestException as e:
        return {'malicious': False, 'confidence': 0.0, 'details': f'VirusTotal: Error - {e}'}


def _check_urlscan(url: str, api_key: str, timeout: int = 15) -> dict:
    if not api_key:
        return {'malicious': False, 'confidence': 0.0, 'details': 'URLScan: API key not provided'}

    headers = {'API-Key': api_key, 'Content-Type': 'application/json'}
    try:
        resp = requests.post('https://urlscan.io/api/v1/scan/', json={'url': url, 'visibility': 'public'}, headers=headers, timeout=timeout)
        if resp.status_code not in (200, 201):
            return {'malicious': False, 'confidence': 0.0, 'details': f'URLScan: submit failed ({resp.status_code})'}

        uuid = resp.json().get('uuid')
        if not uuid:
            return {'malicious': False, 'confidence': 0.0, 'details': 'URLScan: no uuid returned'}

        result_url = f'https://urlscan.io/api/v1/result/{uuid}/'
        for _ in range(6):
            time.sleep(3)
            r = requests.get(result_url, headers=headers, timeout=timeout)
            if r.status_code == 200:
                report = r.json()
                verdicts = report.get('verdicts') or {}
                overall = verdicts.get('overall', {}) if isinstance(verdicts, dict) else {}
                malicious = overall.get('malicious', False)
                score = overall.get('score', 0) or report.get('score', 0)
                confidence = min(float(score) / 100.0, 1.0) if score else (1.0 if malicious else 0.0)
                return {'malicious': bool(malicious), 'confidence': confidence, 'details': f'URLScan: {"Malicious" if malicious else "Clean"} (score={score})'}

        return {'malicious': False, 'confidence': 0.0, 'details': 'URLScan: result unavailable after polling'}
    except RequestException as e:
        return {'malicious': False, 'confidence': 0.0, 'details': f'URLScan: Error - {e}'}


def _check_abuseipdb(url: str, api_key: str, timeout: int = 10) -> dict:
    if not api_key:
        return {'malicious': False, 'confidence': 0.0, 'details': 'AbuseIPDB: API key not provided'}

    try:
        test_url = url if url.startswith(('http://', 'https://')) else 'https://' + url
        parsed = urlparse(test_url)
        host = parsed.netloc.split(':')[0] if parsed.netloc else parsed.path.split('/')[0]
        try:
            socket.inet_aton(host)
            ip = host
        except Exception:
            ip = socket.gethostbyname(host)
    except Exception as e:
        return {'malicious': False, 'confidence': 0.0, 'details': f'AbuseIPDB: host parse/resolve error - {e}'}

    headers = {'Key': api_key, 'Accept': 'application/json'}
    params = {'ipAddress': ip, 'maxAgeInDays': 90}
    try:
        resp = requests.get('https://api.abuseipdb.com/api/v2/check', headers=headers, params=params, timeout=timeout)
        if resp.status_code != 200:
            return {'malicious': False, 'confidence': 0.0, 'details': f'AbuseIPDB: check failed ({resp.status_code})'}

        data = resp.json().get('data', {})
        score = data.get('abuseConfidenceScore', 0)
        malicious = score > 50
        confidence = min(float(score) / 100.0, 1.0)
        return {'malicious': malicious, 'confidence': confidence, 'details': f'AbuseIPDB: abuseScore={score}'}
    except RequestException as e:
        return {'malicious': False, 'confidence': 0.0, 'details': f'AbuseIPDB: Error - {e}'}


def threat_api_check(url: str):
    results = []
    vt_key = API_KEYS.get('virustotal')
    results.append(_check_virustotal(url, vt_key))

    urlscan_key = API_KEYS.get('urlscan')
    results.append(_check_urlscan(url, urlscan_key))

    abuse_key = API_KEYS.get('abuseipdb')
    results.append(_check_abuseipdb(url, abuse_key))

    return results


def predict_url_detailed(url: str, models=None):
    url = url.strip()
    details = {'model_predictions': {}, 'checks': {'valid': False, 'trusted': False, 'api_flag': False, 'anomaly': False}}

    if is_trusted_domain(url):
        details['checks']['trusted'] = True
        return 'SAFE', 'Trusted domain', details

    is_valid = is_url_alive(url)
    details['checks']['valid'] = is_valid
    if not is_valid:
        return 'SUSPICIOUS', 'URL not reachable', details

    api_results = threat_api_check(url)
    details['api_results'] = api_results
    if any(r.get('malicious') for r in api_results):
        details['checks']['api_flag'] = True
        return 'MALICIOUS', 'Flagged by threat intelligence', details

    features = extract_features(url)
    X = pd.DataFrame([features])
    feature_cols = ['url_length', 'num_digits', 'num_special', 'has_ip', 'path_length', 'domain_length', 'num_subdomains', 'has_suspicious_words', 'entropy']
    X = X[feature_cols]

    if models is None:
        models = load_models()

    pred_log = models['log_reg'].predict(X)[0]
    pred_nb = models['nb'].predict(X)[0]
    pred_rf = models['rf'].predict(X)[0]

    details['model_predictions'] = {'Logistic Regression': int(pred_log), 'Naive Bayes': int(pred_nb), 'Random Forest': int(pred_rf)}

    votes = [pred_log, pred_nb, pred_rf]
    majority = 1 if sum(votes) >= 2 else 0

    iso_pred = models['iso'].predict(X)[0]
    anomaly = 1 if iso_pred == -1 else 0
    details['checks']['anomaly'] = anomaly

    if majority == 1 or anomaly == 1:
        return 'MALICIOUS', f'ML majority or anomaly (votes {sum(votes)}/3, anomaly {anomaly})', details
    return 'SAFE', 'No flags detected', details

