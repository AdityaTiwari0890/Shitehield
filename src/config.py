from dotenv import load_dotenv
import os
from pathlib import Path

# Load .env from repository root
ROOT = Path(__file__).resolve().parents[1]
load_dotenv(dotenv_path=ROOT / '.env')

# API keys and configuration (kept out of VCS)
API_KEYS = {
    'virustotal': os.getenv('VIRUSTOTAL_API_KEY'),
    'urlscan': os.getenv('URLSCAN_API_KEY'),
    'abuseipdb': os.getenv('ABUSEIPDB_API_KEY')
}

# Default trusted domains (expanded list)
DEFAULT_TRUSTED_DOMAINS = {
    # Search Engines & Web Portals
    "google.com",
    "www.google.com",
    "bing.com",
    "yahoo.com",
    "duckduckgo.com",
    "baidu.com",
    "yandex.com",
    "naver.com",
    "ask.com",
    "aol.com",
    # Big Tech & Enterprise Platforms
    "microsoft.com",
    "apple.com",
    "amazon.com",
    "meta.com",
    "ibm.com",
    "oracle.com",
    "salesforce.com",
    "adobe.com",
    "sap.com",
    "cisco.com",
    # Cloud Infrastructure, Hosting & CDNs
    "aws.amazon.com",
    "azure.com",
    "cloud.google.com",
    "cloudflare.com",
    "fastly.com",
    "digitalocean.com",
    "heroku.com",
    "akamai.com",
    "godaddy.com",
    "vultr.com",
    # Developer, Code & Data Repositories
    "github.com",
    "gitlab.com",
    "bitbucket.org",
    "stackoverflow.com",
    "stackexchange.com",
    "npmjs.com",
    "pypi.org",
    "docker.com",
    "kaggle.com",
    "huggingface.co",
    # Social Media & Media Sharing
    "youtube.com",
    "facebook.com",
    "instagram.com",
    "twitter.com",
    "x.com",
    "linkedin.com",
    "reddit.com",
    "pinterest.com",
    "tiktok.com",
    "tumblr.com",
    # Messaging & Collaboration
    "whatsapp.com",
    "telegram.org",
    "slack.com",
    "zoom.us",
    "discord.com",
    "notion.so",
    "trello.com",
    "figma.com",
    "canva.com",
    "dropbox.com",
    # Knowledge, News & Reference
    "wikipedia.org",
    "wikimedia.org",
    "archive.org",
    "nytimes.com",
    "bbc.com",
    "bbc.co.uk",
    "cnn.com",
    "reuters.com",
    "bloomberg.com",
    "forbes.com",
    # Security, DNS & Infrastructure
    "virustotal.com",
    "urlscan.io",
    "abuseipdb.com",
    "shodan.io",
    "digicert.com",
    "letsencrypt.org",
    "quad9.net",
    "opendns.com",
    "ciscoverified.com",
    "qualys.com",
    # Financial Services & Payment Gateways
    "paypal.com",
    "stripe.com",
    "visa.com",
    "mastercard.com",
    "americanexpress.com",
    "chase.com",
    "bankofamerica.com",
    "revolut.com",
    "wise.com",
    "square.com",
    # E-Commerce & Retail
    "ebay.com",
    "walmart.com",
    "target.com",
    "aliexpress.com",
    "shopify.com",
    "etsy.com",
    "bestbuy.com",
    "ikea.com",
    "rakuten.com",
    "homedepot.com",
}

# Comma-separated trusted domains in .env (e.g. example.com,gov.example)
ENV_TRUSTED = [d.strip().lower() for d in os.getenv('TRUSTED_DOMAINS', '').split(',') if d.strip()]
TRUSTED_DOMAINS = set(ENV_TRUSTED) | DEFAULT_TRUSTED_DOMAINS

# Server port for Docker / hosting
PORT = int(os.getenv('PORT', 8501))
