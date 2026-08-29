import re
import socket
from urllib.parse import urlparse
import requests
from bs4 import BeautifulSoup
import whois

SHORTENERS = r"bit\.ly|goo\.gl|shorte\.st|x\.co|ow\.ly|t\.co|tinyurl|is\.gd|buff\.ly|adf\.ly|bit\.do|cutt\.ly|rb\.gy"

def get_domain(url):
    parsed = urlparse(url)
    return parsed.hostname or ""

def using_ip(domain):
    try:
        socket.inet_aton(domain)
        return -1
    except socket.error:
        return 1

def long_url(url):
    l = len(url)
    if l < 54:
        return 1
    elif l <= 75:
        return 0
    return -1

def short_url(url):
    return -1 if re.search(SHORTENERS, url) else 1

def has_at_symbol(url):
    return -1 if "@" in url else 1

def redirecting_slash(url):
    return -1 if url.rfind("//") > 7 else 1

def prefix_suffix(domain):
    return -1 if "-" in domain else 1

def sub_domains(domain):
    dots = domain.count(".")
    if dots <= 1:
        return 1
    elif dots == 2:
        return 0
    return -1

def https_check(url):
    return 1 if url.startswith("https://") else -1

def domain_reg_len(w):
    try:
        c = w.creation_date
        e = w.expiration_date
        if isinstance(c, list): c = c[0]
        if isinstance(e, list): e = e[0]
        days = (e - c).days
        return 1 if days / 365 >= 1 else -1
    except Exception:
        return -1

def age_of_domain(w):
    try:
        from datetime import datetime
        c = w.creation_date
        if isinstance(c, list): c = c[0]
        age_days = (datetime.now() - c).days
        return 1 if age_days >= 180 else -1
    except Exception:
        return -1

def dns_record(w):
    try:
        return 1 if w.domain_name else -1
    except Exception:
        return -1

def extract_features(url):
    """Returns a dict of all 30 features for the given URL."""
    domain = get_domain(url)

    # Try to fetch the page (used for several content-based features)
    soup = None
    response = None
    try:
        response = requests.get(url, timeout=5, headers={"User-Agent": "Mozilla/5.0"})
        soup = BeautifulSoup(response.text, "html.parser")
    except Exception:
        pass

    # Try WHOIS lookup (used for domain-age features)
    try:
        w = whois.whois(domain)
    except Exception:
        w = None

    features = {}
    features["UsingIP"] = using_ip(domain)
    features["LongURL"] = long_url(url)
    features["ShortURL"] = short_url(url)
    features["Symbol@"] = has_at_symbol(url)
    features["Redirecting//"] = redirecting_slash(url)
    features["PrefixSuffix-"] = prefix_suffix(domain)
    features["SubDomains"] = sub_domains(domain)
    features["HTTPS"] = https_check(url)
    features["DomainRegLen"] = domain_reg_len(w) if w else -1
    features["Favicon"] = 1  # simplified fallback
    features["NonStdPort"] = 1 if (":" not in domain) else -1
    features["HTTPSDomainURL"] = -1 if "https" in domain else 1

    # Content-based features (need the fetched page)
    if soup:
        total_links = soup.find_all(["img", "script", "link"])
        external = 0
        for tag in total_links:
            src = tag.get("src") or tag.get("href") or ""
            if src.startswith("http") and domain not in src:
                external += 1
        features["RequestURL"] = 1 if total_links == [] or external / max(len(total_links), 1) < 0.3 else -1

        anchors = soup.find_all("a", href=True)
        ext_anchors = sum(1 for a in anchors if a["href"].startswith("http") and domain not in a["href"])
        features["AnchorURL"] = 1 if anchors == [] or ext_anchors / max(len(anchors), 1) < 0.3 else -1

        features["LinksInScriptTags"] = features["RequestURL"]

        forms = soup.find_all("form")
        bad_form = any((f.get("action") in [None, "", "#"]) for f in forms)
        features["ServerFormHandler"] = -1 if bad_form else 1

        features["InfoEmail"] = -1 if "mailto:" in response.text else 1
        features["WebsiteForwarding"] = 1 if len(response.history) <= 1 else -1
        features["StatusBarCust"] = -1 if "onmouseover" in response.text.lower() else 1
        features["DisableRightClick"] = -1 if "event.button==2" in response.text.lower() else 1
        features["UsingPopupWindow"] = -1 if "window.open" in response.text.lower() else 1
        features["IframeRedirection"] = -1 if "<iframe" in response.text.lower() else 1
        features["LinksPointingToPage"] = 1 if len(anchors) > 2 else 0
    else:
        # Page couldn't be fetched — use neutral/safe defaults
        for key in ["RequestURL", "AnchorURL", "LinksInScriptTags", "ServerFormHandler",
                    "InfoEmail", "WebsiteForwarding", "StatusBarCust", "DisableRightClick",
                    "UsingPopupWindow", "IframeRedirection", "LinksPointingToPage"]:
            features[key] = -1

    features["AbnormalURL"] = 1 if w else -1
    features["AgeofDomain"] = age_of_domain(w) if w else -1
    features["DNSRecording"] = dns_record(w) if w else -1

    # Features with no free reliable API — documented simplification
    features["WebsiteTraffic"] = 0
    features["PageRank"] = 0
    features["GoogleIndex"] = 1
    features["StatsReport"] = 1

    return features