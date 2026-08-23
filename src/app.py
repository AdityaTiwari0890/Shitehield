import sys
from pathlib import Path

# Ensure project root is on sys.path so `import src.*` works properly
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import os
import time
import json
from urllib.parse import urlparse
from collections import Counter

import streamlit as st
import pandas as pd
import numpy as np
import joblib
import requests
import matplotlib.pyplot as plt

from src.config import API_KEYS, TRUSTED_DOMAINS
from src.predict import extract_features, is_url_alive, load_models as load_ml_models


# Real Threat Intelligence API Functions
def check_virustotal(url, api_key):
    """Check URL against VirusTotal API v3"""
    if not api_key:
        return {'malicious': False, 'confidence': 0.0, 'details': 'VirusTotal: API key not provided'}
    try:
        headers = {'x-apikey': api_key}
        response = requests.post('https://www.virustotal.com/api/v3/urls', data={'url': url}, headers=headers, timeout=10)
        
        if response.status_code in (200, 201):
            scan_result = response.json()
            url_id = scan_result.get('data', {}).get('id')
            
            if url_id:
                time.sleep(2)
                report_response = requests.get(f'https://www.virustotal.com/api/v3/urls/{url_id}', headers=headers, timeout=10)
                
                if report_response.status_code == 200:
                    report = report_response.json()
                    stats = report.get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
                    positives = stats.get('malicious', 0)
                    total = sum(v for v in stats.values() if isinstance(v, int)) or 0
                    
                    if total > 0:
                        malicious_ratio = positives / total
                        return {
                            'malicious': positives > 0,
                            'confidence': malicious_ratio,
                            'details': f"VirusTotal: {positives}/{total} engines detected malware"
                        }
        
        return {'malicious': False, 'confidence': 0.0, 'details': 'VirusTotal: Scan clean or API limit reached'}
    except Exception as e:
        return {'malicious': False, 'confidence': 0.0, 'details': f'VirusTotal: Error - {str(e)}'}


def check_urlscan(url, api_key):
    """Check URL against URLScan.io API"""
    if not api_key:
        return {'malicious': False, 'confidence': 0.0, 'details': 'URLScan.io: API key not provided'}
    try:
        headers = {'API-Key': api_key, 'Content-Type': 'application/json'}
        data = {'url': url, 'visibility': 'public'}
        
        response = requests.post('https://urlscan.io/api/v1/scan/', headers=headers, json=data, timeout=12)
        
        if response.status_code in (200, 201):
            result = response.json()
            uuid = result.get('uuid')
            
            if uuid:
                time.sleep(3)
                report_response = requests.get(f'https://urlscan.io/api/v1/result/{uuid}/', headers=headers, timeout=10)
                
                if report_response.status_code == 200:
                    report = report_response.json()
                    verdicts = report.get('verdicts', {})
                    overall = verdicts.get('overall', {})
                    
                    malicious = overall.get('malicious', False)
                    score = overall.get('score', 0)
                    
                    return {
                        'malicious': malicious,
                        'confidence': min(score / 100.0, 1.0),
                        'details': f"URLScan.io: {'Malicious' if malicious else 'Clean'} (Score: {score})"
                    }
        
        return {'malicious': False, 'confidence': 0.0, 'details': 'URLScan.io: Scan clean or pending'}
    except Exception as e:
        return {'malicious': False, 'confidence': 0.0, 'details': f'URLScan.io: Error - {str(e)}'}


def check_abuseipdb(url, api_key):
    """Check IP/domain against AbuseIPDB API"""
    if not api_key:
        return {'malicious': False, 'confidence': 0.0, 'details': 'AbuseIPDB: API key not provided'}
    try:
        test_url = url if url.startswith(('http://', 'https://')) else 'https://' + url
        parsed = urlparse(test_url)
        target = parsed.netloc.split(':')[0] if parsed.netloc else parsed.path.split('/')[0]
        
        try:
            import ipaddress
            ipaddress.ip_address(target)
            is_ip = True
        except ValueError:
            is_ip = False
        
        if is_ip:
            url_check = "https://api.abuseipdb.com/api/v2/check"
            params = {'ipAddress': target, 'maxAgeInDays': '90'}
            headers = {'Accept': 'application/json', 'Key': api_key}
            response = requests.get(url_check, headers=headers, params=params, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                abuse_score = data.get('data', {}).get('abuseConfidenceScore', 0)
                
                malicious = abuse_score > 50
                
                return {
                    'malicious': malicious,
                    'confidence': abuse_score / 100.0,
                    'details': f"AbuseIPDB: Abuse score {abuse_score}%"
                }
        else:
            return {'malicious': False, 'confidence': 0.0, 'details': 'AbuseIPDB: Domain checking requires direct IP address'}
        
        return {'malicious': False, 'confidence': 0.0, 'details': 'AbuseIPDB: Check clean or failed'}
    except Exception as e:
        return {'malicious': False, 'confidence': 0.0, 'details': f'AbuseIPDB: Error - {str(e)}'}


def is_trusted_domain(url):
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


def threat_api_check(url, vt_key=None, urlscan_key=None, abuseipdb_key=None):
    """Enhanced threat intelligence check using real APIs with fallback heuristics"""
    api_results = []
    total_confidence = 0
    api_count = 0

    vt_key = vt_key or API_KEYS.get('virustotal')
    urlscan_key = urlscan_key or API_KEYS.get('urlscan')
    abuseipdb_key = abuseipdb_key or API_KEYS.get('abuseipdb')

    if vt_key:
        vt_result = check_virustotal(url, vt_key)
        api_results.append(vt_result)
        if vt_result['malicious']:
            total_confidence += vt_result['confidence']
        api_count += 1

    if urlscan_key:
        urlscan_result = check_urlscan(url, urlscan_key)
        api_results.append(urlscan_result)
        if urlscan_result['malicious']:
            total_confidence += urlscan_result['confidence']
        api_count += 1

    if abuseipdb_key:
        abuseipdb_result = check_abuseipdb(url, abuseipdb_key)
        api_results.append(abuseipdb_result)
        if abuseipdb_result['malicious']:
            total_confidence += abuseipdb_result['confidence']
        api_count += 1

    # Fallback pattern check if no APIs responded or keys missing
    if api_count == 0 or all('not provided' in r.get('details', '') or 'Error' in r.get('details', '') for r in api_results):
        malicious_patterns = ['phishing', 'malware', 'br-icloud.com.br', 'fake-login', 'verify-account', 'paypal-security', 'update-password']
        is_malicious = any(pattern in url.lower() for pattern in malicious_patterns)
        
        fallback_results = [{
            'malicious': is_malicious,
            'confidence': 0.85 if is_malicious else 0.0,
            'details': f"Lexical Threat Engine: {'Malicious indicator matched' if is_malicious else 'Clean'}"
        }]
        
        return {
            'malicious': is_malicious,
            'confidence': 0.85 if is_malicious else 0.0,
            'details': 'Pattern & Heuristic Threat Intelligence Layer',
            'api_results': api_results if api_results else fallback_results
        }

    avg_confidence = total_confidence / api_count if api_count > 0 else 0
    overall_malicious = any(result['malicious'] for result in api_results)

    return {
        'malicious': overall_malicious,
        'confidence': avg_confidence,
        'details': f"Real API analysis ({api_count} services checked)",
        'api_results': api_results
    }


# Page Config
st.set_page_config(
    page_title="🔒 SiteShield — URL Risk Analyzer",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS for rich aesthetics
st.markdown("""
<style>
    .main-header {
        font-size: 2.6rem;
        font-weight: 800;
        background: linear-gradient(135deg, #1e3c72 0%, #2a5298 100%);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        text-align: center;
        margin-bottom: 0.5rem;
    }
    .sub-header {
        text-align: center;
        color: #555;
        font-size: 1.1rem;
        margin-bottom: 2rem;
    }
    .metric-card {
        background-color: #f8f9fa;
        padding: 1.2rem;
        border-radius: 0.75rem;
        border-left: 0.3rem solid #2a5298;
        box-shadow: 0 4px 6px rgba(0,0,0,0.05);
    }
    .prediction-safe {
        background-color: #e8f5e9;
        color: #1b5e20;
        padding: 1.5rem;
        border-radius: 0.75rem;
        border: 1px solid #a5d6a7;
        margin-bottom: 1.5rem;
    }
    .prediction-malicious {
        background-color: #ffebee;
        color: #c62828;
        padding: 1.5rem;
        border-radius: 0.75rem;
        border: 1px solid #ef9a9a;
        margin-bottom: 1.5rem;
    }
    .prediction-suspicious {
        background-color: #fffde7;
        color: #f57f17;
        padding: 1.5rem;
        border-radius: 0.75rem;
        border: 1px solid #fff59d;
        margin-bottom: 1.5rem;
    }
</style>
""", unsafe_allow_html=True)

# Sidebar
st.sidebar.title("🛡️ SiteShield Analyzer")
st.sidebar.markdown("---")

# Model Performance Metrics
st.sidebar.subheader("📊 Model Metrics")
metrics = {
    "Logistic Regression": {"Accuracy": 0.74, "Precision": 0.77, "Recall": 0.68, "F1-Score": 0.72},
    "Naive Bayes": {"Accuracy": 0.57, "Precision": 0.81, "Recall": 0.19, "F1-Score": 0.31},
    "Random Forest": {"Accuracy": 0.92, "Precision": 0.95, "Recall": 0.90, "F1-Score": 0.92},
    "Isolation Forest": {"Anomaly Detection": "Zero-day threats"}
}

for model, scores in metrics.items():
    with st.sidebar.expander(f"🔍 {model}"):
        for metric, value in scores.items():
            if isinstance(value, float):
                st.metric(metric, f"{value:.2f}")
            else:
                st.write(f"**{metric}:** {value}")

st.sidebar.markdown("---")
st.sidebar.subheader("🔧 Security Layers")
layers = [
    "1. URL Validity Check",
    "2. Trusted Domain Whitelist", 
    "3. Pattern & Threat APIs",
    "4. Supervised ML Ensemble",
    "5. Unsupervised Anomaly Detection",
    "6. Rule-Based Final Decision"
]
for layer in layers:
    st.sidebar.write(f"✅ {layer}")


@st.cache_resource
def get_cached_models():
    return load_ml_models()


def predict_url_detailed(url):
    url = url.strip()
    
    details = {
        'model_predictions': {},
        'checks': {
            'valid': False,
            'trusted': False,
            'api_flag': False,
            'anomaly': False
        }
    }
    
    # 1. Trusted domain check
    if is_trusted_domain(url):
        details['checks']['trusted'] = True
        return "SAFE", "Domain exists on trusted whitelist", details
    
    # 2. URL validity check
    is_valid = is_url_alive(url)
    details['checks']['valid'] = is_valid
    if not is_valid:
        return "SUSPICIOUS", "URL server is unreachable or offline", details
    
    # 3. Threat API check
    api_result = threat_api_check(url)
    details['checks']['api_flag'] = api_result['malicious']
    details['api_details'] = api_result['details']
    details['api_results'] = api_result.get('api_results', [])
    if api_result['malicious']:
        return "MALICIOUS", f"Flagged by threat intelligence ({api_result['details']})", details
    
    # 4. Extract features
    features = extract_features(url)
    X = pd.DataFrame([features])
    feature_cols = ['url_length', 'num_digits', 'num_special', 'has_ip', 'path_length', 'domain_length', 'num_subdomains', 'has_suspicious_words', 'entropy']
    X = X[feature_cols]
    
    # 5. Individual model predictions
    models = get_cached_models()
    pred_log = int(models['log_reg'].predict(X)[0])
    pred_nb = int(models['nb'].predict(X)[0])
    pred_rf = int(models['rf'].predict(X)[0])
    
    details['model_predictions'] = {
        'Logistic Regression': pred_log,
        'Naive Bayes': pred_nb,
        'Random Forest': pred_rf
    }
    
    votes = [pred_log, pred_nb, pred_rf]
    majority_vote = 1 if sum(votes) >= 2 else 0
    
    # 6. Isolation Forest
    iso_pred = models['iso'].predict(X)[0]
    anomaly = 1 if iso_pred == -1 else 0
    details['checks']['anomaly'] = anomaly
    
    # Final rules
    if majority_vote == 1 or anomaly == 1:
        reason = f"ML Ensemble: {sum(votes)}/3 model flags, Anomaly Flag: {anomaly}"
        return "MALICIOUS", reason, details
    else:
        return "SAFE", "No security flags detected", details


# Main content with tabs
tab1, tab2, tab3 = st.tabs(["🔍 URL Analysis", "📈 Model Insights", "ℹ️ About System"])

with tab1:
    st.markdown('<h1 class="main-header">🛡️ SiteShield — URL Risk Analyzer</h1>', unsafe_allow_html=True)
    st.markdown('<p class="sub-header">Enter any web link below for real-time multi-layered security & AI risk analysis.</p>', unsafe_allow_html=True)
    
    url_input = st.text_input(
        "URL to analyze",
        placeholder="https://example.com",
        key="url_input"
    )

    col_left, col_center, col_right = st.columns([10, 4, 10])
    with col_center:
        analyze_button = st.button("🔍 Analyze Security", type="primary", use_container_width=True)

    if analyze_button and url_input:
        with st.spinner("🔍 Running 6-Layer Security Analysis..."):
            result, reason, details = predict_url_detailed(url_input)
        
        if result == "SAFE":
            st.markdown(f'<div class="prediction-safe"><h3>✅ SAFE URL</h3><p><strong>Reason:</strong> {reason}</p></div>', unsafe_allow_html=True)
        elif result == "MALICIOUS":
            st.markdown(f'<div class="prediction-malicious"><h3>❌ MALICIOUS URL</h3><p><strong>Reason:</strong> {reason}</p></div>', unsafe_allow_html=True)
        else:
            st.markdown(f'<div class="prediction-suspicious"><h3>⚠️ SUSPICIOUS URL</h3><p><strong>Reason:</strong> {reason}</p></div>', unsafe_allow_html=True)
        
        st.subheader("🔍 Detailed Security Breakdown")

        col_summary1, col_summary2, col_summary3 = st.columns(3)

        with col_summary1:
            ml_threats = sum(1 for pred in details['model_predictions'].values() if pred == 1)
            st.metric("ML Models Flagged", f"{ml_threats}/3")

        with col_summary2:
            api_threats = sum(1 for r in details.get('api_results', []) if r.get('malicious', False))
            total_apis = len(details.get('api_results', []))
            st.metric("Threat Intelligence Flagged", f"{api_threats}/{total_apis}")

        with col_summary3:
            overall_risk = "HIGH" if (ml_threats >= 2 or api_threats >= 1) else "MEDIUM" if ml_threats >= 1 else "LOW"
            risk_color = {"HIGH": "🔴", "MEDIUM": "🟡", "LOW": "🟢"}[overall_risk]
            st.metric("Overall Risk Level", f"{risk_color} {overall_risk}")

        st.markdown("---")

        col1, col2 = st.columns(2)
        
        with col1:
            st.markdown("### 🤖 ML Classifier Predictions")
            for model_name, pred in details['model_predictions'].items():
                status = "🟢 SAFE (0)" if pred == 0 else "🔴 MALICIOUS (1)"
                st.write(f"**{model_name}:** {status}")
        
        with col2:
            st.markdown("### 🛡️ Layer Verification Status")
            checks = details['checks']
            st.write(f"**Server Reachable:** {'✅ Alive' if checks['valid'] else '❌ Unreachable'}")
            st.write(f"**Trusted Whitelist:** {'✅ Yes' if checks['trusted'] else '❌ No'}")
            st.write(f"**Threat Intelligence Flag:** {'🚨 Flagged' if checks['api_flag'] else '✅ Clean'}")
            st.write(f"**Anomaly Detection:** {'🚨 Anomaly Found' if checks['anomaly'] else '✅ Normal'}")

        if 'api_details' in details:
            st.markdown("---")
            st.markdown("### 🔗 Threat Intelligence Feeds")
            st.info(f"**Analysis Note:** {details['api_details']}")

            if details.get('api_results'):
                for api_result in details['api_results']:
                    is_malicious = api_result.get('malicious', False)
                    confidence = api_result.get('confidence', 0.0)

                    card_color = "#ffebee" if is_malicious else "#e8f5e9"
                    border_color = "#ef9a9a" if is_malicious else "#a5d6a7"
                    status_icon = "🚨" if is_malicious else "✅"

                    st.markdown(f"""
                    <div style="
                        border: 1px solid {border_color};
                        border-radius: 8px;
                        padding: 12px 16px;
                        margin: 8px 0;
                        background-color: {card_color};
                    ">
                        <h4 style="margin: 0; color: #333;">{status_icon} {api_result.get('details', 'Engine Check').split(':')[0]}</h4>
                        <p style="margin: 4px 0 0 0; font-size: 14px; color: #555;">{api_result.get('details')}</p>
                    </div>
                    """, unsafe_allow_html=True)

                    if confidence > 0:
                        st.progress(min(confidence, 1.0))
                        st.caption(f"Confidence Score: {confidence:.1%}")

with tab2:
    st.header("📈 Model Performance Insights")
    
    st.subheader("Supervised Model Accuracy Comparison")
    model_names = list(metrics.keys())[:-1]
    accuracies = [metrics[m]["Accuracy"] for m in model_names]
    
    fig, ax = plt.subplots(figsize=(8, 4))
    bars = ax.bar(model_names, accuracies, color=['#1e3c72', '#2a5298', '#27ae60'])
    ax.set_ylabel('Accuracy Score')
    ax.set_title('Supervised Classification Accuracy')
    ax.set_ylim(0, 1.0)
    
    for bar, acc in zip(bars, accuracies):
        ax.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.02, f'{acc:.2f}', 
                ha='center', va='bottom', fontweight='bold')
    
    st.pyplot(fig)
    
    st.subheader("Detailed Performance Matrix")
    metrics_df = pd.DataFrame(metrics).T
    numeric_metrics = metrics_df.drop('Isolation Forest')
    st.dataframe(numeric_metrics.style.highlight_max(axis=0, color='#e8f5e9'))
    
    st.markdown("**Isolation Forest:** Unsupervised anomaly detection model specialized in catching zero-day URL anomalies.")

with tab3:
    st.header("ℹ️ About SiteShield")
    
    st.markdown("""
    ### 🛡️ Production-Grade Hybrid Security Architecture
    
    SiteShield combines **Supervised Machine Learning**, **Unsupervised Anomaly Detection**, and **Real-Time Threat Intelligence Feeds** into a unified 6-layer URL classification system.
    
    #### 🏗️ Security Pipeline Layers
    1. **URL Validity Verification** — Verifies HTTP reachability.
    2. **Trusted Whitelist Engine** — Bypasses analysis for known trusted enterprise/government domains.
    3. **Threat Intelligence APIs** — VirusTotal, URLScan.io, and AbuseIPDB.
    4. **Supervised ML Ensemble** — Logistic Regression, Naive Bayes, and Random Forest ensemble.
    5. **Unsupervised Anomaly Detector** — Isolation Forest for zero-day threat detection.
    6. **Rule-Based Decision Matrix** — Final weighted consensus algorithm.
    """)
