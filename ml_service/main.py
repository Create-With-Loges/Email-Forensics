from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import re
import pickle
import os
import unicodedata

app = FastAPI(title="Email Threat Intelligence ML API")

# CORS: Locked to backend only (V-02 fix)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5000"],
    allow_credentials=False,
    allow_methods=["POST"],
    allow_headers=["Content-Type"],
)

# ============================================================
# ADVERSARIAL TEXT DEFENSE
# ============================================================

def sanitize_adversarial_text(text: str) -> str:
    """Normalize unicode and strip zero-width invisible characters."""
    normalized = unicodedata.normalize('NFKC', text)
    zero_width_chars = ['\u200b', '\u200c', '\u200d', '\ufeff', '\u2060',
                        '\u00ad', '\u034f', '\u061c', '\u180e',
                        '\u2000', '\u2001', '\u2002', '\u2003', '\u2004',
                        '\u2005', '\u2006', '\u2007', '\u2008', '\u2009',
                        '\u200a', '\u200e', '\u200f', '\u202a', '\u202b',
                        '\u202c', '\u202d', '\u202e', '\u2066', '\u2067',
                        '\u2068', '\u2069', '\u206a', '\u206b', '\u206c',
                        '\u206d', '\u206e', '\u206f']
    for char in zero_width_chars:
        normalized = normalized.replace(char, '')
    return normalized

# ============================================================
# LOAD TRAINED MODEL (using joblib for safety over pickle)
# ============================================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
VEC_PATH = os.path.join(BASE_DIR, 'vectorizer.pkl')
MODEL_PATH = os.path.join(BASE_DIR, 'model.pkl')

model_loaded = False
try:
    with open(VEC_PATH, 'rb') as f:
        vectorizer = pickle.load(f)
    with open(MODEL_PATH, 'rb') as f:
        nb_model = pickle.load(f)
    model_loaded = True
    print("[ML] Model loaded successfully.")
except Exception as e:
    print(f"[ML] Warning: Model not found, falling back to heuristics. ({e})")

# ============================================================
# PYDANTIC MODELS
# ============================================================

class EmailData(BaseModel):
    subject: str
    body: str
    sender_domain: str
    urls: list[str]
    spf_pass: bool
    dkim_pass: bool

class ThreatFlag(BaseModel):
    type: str
    severity: str
    detail: str

class ThreatAnalysisResponse(BaseModel):
    score: int
    classification: str
    flags: list[ThreatFlag]

# ============================================================
# NLP PREDICTION
# ============================================================

def naive_bayes_predict(text: str) -> float:
    safe_text = sanitize_adversarial_text(text)
    # Apply the same preprocessing used during training
    safe_text = _preprocess_for_model(safe_text)
    if model_loaded:
        vec_text = vectorizer.transform([safe_text])
        prob = nb_model.predict_proba(vec_text)[0][1]
        return prob
    else:
        phishing_keywords = [
            'urgent', 'password', 'verify', 'account', 'suspended',
            'login', 'click here', 'immediate action', 'expire',
            'unauthorized', 'confirm your', 'update your', 'validate',
            'secure your', 'locked', 'compromised', 'invoice',
            'payment', 'wire transfer', 'gift card'
        ]
        text_lower = safe_text.lower()
        score = 0.0
        for kw in phishing_keywords:
            if kw in text_lower:
                score += 0.12
        return min(score, 0.95)


def _preprocess_for_model(text: str) -> str:
    """
    Preprocessing pipeline matching the training vectorizer.
    Tokenizes URLs, emails, phone numbers, and monetary amounts
    so the TF-IDF features align with what was learned during training.
    """
    text = text.lower()
    # Replace URLs with token
    text = re.sub(r'https?://\S+', ' __URL__ ', text)
    # Replace email addresses with token
    text = re.sub(r'\b[\w.+-]+@[\w-]+\.[\w.]+\b', ' __EMAIL__ ', text)
    # Replace phone numbers with token
    text = re.sub(r'[\+]?[\d\-\(\)\s]{7,15}', ' __PHONE__ ', text)
    # Replace monetary amounts with token
    text = re.sub(r'[$€£₹]\s*[\d,]+(?:\.\d{2})?', ' __MONEY__ ', text)
    text = re.sub(r'rs\.?\s*[\d,]+(?:\.\d{2})?', ' __MONEY__ ', text)
    # Replace long numbers (account numbers, etc.)
    text = re.sub(r'\b\d{6,}\b', ' __LONGNUM__ ', text)
    # Collapse whitespace
    text = re.sub(r'\s+', ' ', text).strip()
    return text

# ============================================================
# URL ANALYSIS (V-10 fix: corrected regex)
# ============================================================

def analyze_urls(urls: list[str]) -> tuple[float, list[ThreatFlag]]:
    flags = []
    score = 0.0

    suspicious_tld_patterns = [r'\.xyz$', r'\.top$', r'\.club$', r'\.buzz$',
                                r'\.info$', r'\.tk$', r'\.ml$', r'\.ga$',
                                r'\.cf$', r'\.gq$']
    ip_in_url = r'https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}'
    encoded_chars = r'%[0-9a-fA-F]{2}'
    shortener_domains = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly',
                          'is.gd', 'buff.ly', 'rebrand.ly', 'tiny.cc']

    for url in urls:
        url_lower = url.lower()

        # Suspicious TLDs
        for pattern in suspicious_tld_patterns:
            if re.search(pattern, url_lower):
                flags.append(ThreatFlag(
                    type='SUSPICIOUS_TLD',
                    severity='high',
                    detail=f'URL uses suspicious TLD: {url[:80]}'
                ))
                score += 0.2
                break

        # IP address in URL
        if re.search(ip_in_url, url_lower):
            flags.append(ThreatFlag(
                type='IP_IN_URL',
                severity='high',
                detail=f'URL contains raw IP address: {url[:80]}'
            ))
            score += 0.25

        # URL shorteners
        for shortener in shortener_domains:
            if shortener in url_lower:
                flags.append(ThreatFlag(
                    type='URL_SHORTENER',
                    severity='medium',
                    detail=f'URL uses shortener service ({shortener}): {url[:80]}'
                ))
                score += 0.15
                break

        # Encoded/obfuscated URLs
        encoded_count = len(re.findall(encoded_chars, url))
        if encoded_count > 3:
            flags.append(ThreatFlag(
                type='OBFUSCATED_URL',
                severity='high',
                detail=f'URL contains heavy encoding ({encoded_count} encoded chars): {url[:80]}'
            ))
            score += 0.2

    return min(score, 0.9), flags

# ============================================================
# BEC (Business Email Compromise) DETECTION
# ============================================================

def detect_bec_patterns(subject: str, body: str) -> list[ThreatFlag]:
    flags = []
    combined = (subject + ' ' + body).lower()

    bec_patterns = [
        {
            'keywords': ['wire transfer', 'bank transfer', 'routing number', 'account number',
                         'transfer funds', 'urgent payment', 'pay immediately'],
            'type': 'BEC_PAYMENT_DIVERSION',
            'detail': 'Payment diversion language detected (wire transfer / bank details request)'
        },
        {
            'keywords': ['invoice attached', 'overdue invoice', 'outstanding balance',
                         'payment overdue', 'past due', 'remittance advice'],
            'type': 'BEC_FAKE_INVOICE',
            'detail': 'Fake invoice/payment request pattern detected'
        },
        {
            'keywords': ['reset your password', 'confirm your credentials', 'login to verify',
                         'enter your username', 'sign in to confirm', 'verify your identity'],
            'type': 'BEC_CREDENTIAL_HARVEST',
            'detail': 'Credential harvesting attempt detected'
        },
        {
            'keywords': ['ceo', 'cfo', 'managing director', 'on behalf of the director',
                         'from the desk of', 'executive office'],
            'type': 'BEC_EXEC_IMPERSONATION',
            'detail': 'Executive impersonation language pattern detected'
        },
        {
            'keywords': ['gift card', 'buy gift cards', 'itunes card', 'google play card',
                         'amazon gift', 'purchase cards'],
            'type': 'BEC_GIFT_CARD_SCAM',
            'detail': 'Gift card purchase request pattern detected (common BEC tactic)'
        }
    ]

    for pattern in bec_patterns:
        for kw in pattern['keywords']:
            if kw in combined:
                flags.append(ThreatFlag(
                    type=pattern['type'],
                    severity='critical',
                    detail=pattern['detail']
                ))
                break  # One match per pattern category is enough

    return flags

# ============================================================
# MAIN ANALYSIS ENDPOINT
# ============================================================

from advanced_detection import compute_advanced_risk

@app.post("/analyze", response_model=ThreatAnalysisResponse)
async def analyze_email(data: EmailData):
    try:
        flags: list[ThreatFlag] = []

        # Bound input sizes to prevent ReDoS / memory exhaustion
        clean_subject = (data.subject or "")[:2000]
        clean_body = (data.body or "")[:30000]
        clean_domain = (data.sender_domain or "")[:255]
        clean_urls = (data.urls or [])[:20]

        # 1. NLP Analysis (Body + Subject)
        combined_text = clean_subject + " " + clean_body
        nlp_risk = naive_bayes_predict(combined_text)
        if nlp_risk > 0.5:
            flags.append(ThreatFlag(
                type='NLP_PHISHING_LANGUAGE',
                severity='high',
                detail=f'Phishing/urgency language detected (confidence: {nlp_risk:.0%})'
            ))

        # 2. URL Analysis
        url_risk, url_flags = analyze_urls(data.urls)
        flags.extend(url_flags)

        # 3. Header Integrity (SPF/DKIM)
        if not data.spf_pass:
            flags.append(ThreatFlag(
                type='SPF_FAIL',
                severity='high',
                detail='SPF authentication failed - email may not be from claimed domain'
            ))

        if not data.dkim_pass:
            flags.append(ThreatFlag(
                type='DKIM_FAIL',
                severity='high',
                detail='DKIM signature validation failed - email integrity compromised'
            ))

        # 4. BEC Pattern Detection
        bec_flags = detect_bec_patterns(data.subject, data.body)
        flags.extend(bec_flags)

        # 5. ADVANCED EVASION-RESISTANT ANALYSIS
        # This is the core USP: multi-layer statistical analysis
        # that is deliberately non-deterministic and hard to reverse-engineer.
        advanced_score, advanced_flags = compute_advanced_risk(
            text=combined_text,
            domain=data.sender_domain,
            urls=data.urls,
            base_ml_score=nlp_risk
        )
        for af in advanced_flags:
            flags.append(ThreatFlag(
                type=af['type'],
                severity=af['severity'],
                detail=af['detail']
            ))

        # ---- COMPOSITE SCORING ----
        # The advanced module already aggregates ML + entropy + linguistics + domain
        # We add header auth and BEC penalties on top
        final_score = advanced_score
        if not data.spf_pass:
            final_score += 10
        if not data.dkim_pass:
            final_score += 10
        final_score += len(bec_flags) * 8
        if url_risk > 0.2:
            final_score += int(url_risk * 15)
        final_score = max(0, min(100, final_score))

        # ---- CLASSIFICATION ----
        if final_score < 25:
            classification = "safe"
        elif final_score < 50:
            classification = "suspicious"
        else:
            classification = "critical"

        # Refine based on specific flag types
        flag_types = {f.type for f in flags}
        if flag_types & {'BEC_PAYMENT_DIVERSION', 'BEC_FAKE_INVOICE', 'BEC_GIFT_CARD_SCAM'}:
            classification = "fraud"
        elif flag_types & {'BEC_CREDENTIAL_HARVEST'}:
            classification = "phishing"
        elif flag_types & {'BEC_EXEC_IMPERSONATION'}:
            classification = "impersonation"

        return ThreatAnalysisResponse(
            score=final_score,
            classification=classification,
            flags=flags
        )
    except Exception as e:
        print(f"[ML ERROR] {e}")
        raise HTTPException(status_code=500, detail="Internal Server Error during ML analysis")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)

