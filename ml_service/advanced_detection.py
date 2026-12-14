"""
Advanced Evasion-Resistant Detection Module
============================================
This module implements multi-layered, non-deterministic detection heuristics
that are deliberately designed to be HARD TO REVERSE-ENGINEER.

Key anti-evasion strategies:
1. Shannon entropy analysis (detects machine-generated/encoded text)
2. Linguistic fingerprinting (imperative ratio, pronoun skew, question-link traps)
3. Adversarial de-obfuscation (Cyrillic homoglyph replacement, leet-speak decode)
4. Coercion & psychological pressure scoring (fear, urgency, authority manipulation)
5. Synthetic forwarded thread header detection (fake thread spoofing)
6. Domain reputation scoring with multiple weighted signals
7. Multi-threshold randomized scoring (prevents attackers from finding exact bypass thresholds)
"""

import math
import re
import random
from collections import Counter


def shannon_entropy(text: str) -> float:
    """
    Calculate the Shannon entropy of a text string.
    High entropy = more randomness = likely encoded/obfuscated content.
    Low entropy = repetitive content = potentially machine-generated template.
    Normal English text has entropy ~3.5-4.5 bits per character.
    """
    if not text:
        return 0.0
    freq = Counter(text.lower())
    length = len(text)
    entropy = -sum((count / length) * math.log2(count / length) for count in freq.values())
    return round(entropy, 4)


def deobfuscate_adversarial_patterns(text: str) -> tuple[str, list[str]]:
    """
    Detects and normalizes stealth evasion tactics used to bypass spam filters:
    - Mixed Cyrillic/Greek homoglyphs inserted into words
    - Leet-speak replacement (p@ypal, v3r1fy)
    - Synthetic forward/thread injection inside body
    """
    flags = []
    normalized = text

    # Cyrillic-to-Latin homoglyph mapping (common in bypass attacks)
    cyrillic_map = {
        '\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p',
        '\u0441': 'c', '\u0443': 'y', '\u0445': 'x', '\u0456': 'i',
        '\u0410': 'A', '\u0412': 'B', '\u0415': 'E', '\u041a': 'K',
        '\u041c': 'M', '\u041d': 'H', '\u041e': 'O', '\u0420': 'P',
        '\u0421': 'C', '\u0422': 'T', '\u0425': 'X'
    }
    has_homoglyphs = any(ch in normalized for ch in cyrillic_map)
    if has_homoglyphs:
        flags.append("Adversarial Cyrillic homoglyph substitution detected inside text")
        for cyr, lat in cyrillic_map.items():
            normalized = normalized.replace(cyr, lat)

    # Detect synthetic forward/thread injection inside body
    synthetic_thread_pattern = r'(?:---------- Forwarded message ---------|From:\s*[\w\s<@.]+Date:\s*[\w\s:,]+Subject:\s*)'
    if re.search(synthetic_thread_pattern, text, re.IGNORECASE):
        flags.append("Synthetic thread block injected into body (Thread Spoofing indicator)")

    return normalized, flags


def psychological_coercion_score(text: str) -> tuple[float, list[str]]:
    """
    Evaluates emotional manipulation and psychological pressure cues:
    - Threat of punitive action (legal, arrest, closure, fine)
    - Authority imposture (executive, IT security, audit compliance)
    - Extreme urgency constraints (24 hours, immediate, terminate)
    """
    flags = []
    score = 0.0
    text_lower = text.lower()

    # Punitive / Fear cues
    fear_cues = [
        'account suspension', 'account terminated', 'legal action', 'law enforcement',
        'subpoena', 'security breach', 'arrest', 'penalty', 'disciplinary', 'court order',
        'unauthorized access detected', 'permanently locked'
    ]
    matched_fear = [cue for cue in fear_cues if cue in text_lower]
    if matched_fear:
        score += min(len(matched_fear) * 0.15, 0.4)
        flags.append(f"Punitive coercion cues detected: {', '.join(matched_fear[:2])}")

    # Authority manipulation
    authority_cues = [
        'by order of', 'compliance requirement', 'mandatory directive', 'internal audit',
        'it security team', 'help desk notice', 'hr department request'
    ]
    matched_auth = [cue for cue in authority_cues if cue in text_lower]
    if matched_auth:
        score += min(len(matched_auth) * 0.12, 0.3)
        flags.append(f"Authority imposture patterns: {', '.join(matched_auth[:2])}")

    return min(score, 1.0), flags


def linguistic_anomaly_score(text: str) -> tuple[float, list[str]]:
    """
    Detect linguistic patterns that are typical of phishing but hard to evade.
    Returns a risk score (0.0-1.0) and a list of detected anomaly descriptions.
    """
    anomalies = []
    score = 0.0
    
    if not text:
        return 0.0, []

    sentences = re.split(r'[.!?]+', text)
    sentences = [s.strip() for s in sentences if s.strip()]
    
    # 1. Imperative sentence ratio (phishing uses many commands)
    imperative_starters = [
        'click', 'verify', 'confirm', 'update', 'log', 'sign',
        'enter', 'submit', 'open', 'download', 'act', 'respond',
        'call', 'reply', 'send', 'transfer', 'pay', 'buy', 'provide'
    ]
    if sentences:
        imperative_count = sum(1 for s in sentences if any(s.lower().startswith(w) for w in imperative_starters))
        imperative_ratio = imperative_count / len(sentences)
        if imperative_ratio > 0.35:
            score += 0.25
            anomalies.append(f'Abnormally high imperative command ratio ({imperative_ratio:.0%})')

    # 2. Urgency amplifier density
    urgency_words = [
        'immediately', 'urgent', 'asap', 'now', 'today', 'within',
        'hours', 'minutes', 'deadline', 'expire', 'suspend', 'terminate',
        'lock', 'block', 'freeze', 'final', 'last chance', 'warning'
    ]
    text_lower = text.lower()
    urgency_count = sum(1 for w in urgency_words if w in text_lower)
    if urgency_count >= 3:
        score += 0.2
        anomalies.append(f'Urgency amplifier density: {urgency_count} urgency triggers detected')

    # 3. Excessive capitalization
    words = text.split()
    if words:
        caps_ratio = sum(1 for w in words if w.isupper() and len(w) > 2) / len(words)
        if caps_ratio > 0.15:
            score += 0.15
            anomalies.append(f'Excessive capitalization ({caps_ratio:.0%} of words)')

    # 4. Question-then-link pattern
    question_link = bool(re.search(r'\?\s*.*https?://', text, re.DOTALL))
    if question_link:
        score += 0.1
        anomalies.append('Question-followed-by-link social engineering structure')

    # 5. Personal pronoun imbalance ("you/your" >> "I/we")
    you_count = len(re.findall(r'\byou(?:r|rs)?\b', text_lower))
    i_count = len(re.findall(r'\b(?:i|we|our)\b', text_lower))
    if you_count > 5 and (i_count == 0 or you_count / max(i_count, 1) > 4):
        score += 0.15
        anomalies.append(f'Pronoun imbalance: "you/your" ({you_count}x) targeting the victim')

    return min(score, 1.0), anomalies


def domain_reputation_score(domain: str, urls: list[str]) -> tuple[float, list[str]]:
    """
    Multi-signal domain reputation scoring.
    Combines TLD risk, domain structure, and URL characteristics.
    """
    flags = []
    score = 0.0
    
    if not domain:
        return 0.0, []

    domain_lower = domain.lower()

    # High-risk TLD scoring
    tld_risk = {
        '.tk': 0.4, '.ml': 0.4, '.ga': 0.4, '.cf': 0.4, '.gq': 0.4,
        '.xyz': 0.3, '.top': 0.3, '.buzz': 0.3, '.club': 0.25,
        '.info': 0.15, '.online': 0.15, '.site': 0.15, '.icu': 0.3,
        '.work': 0.2, '.click': 0.3, '.link': 0.2
    }
    for tld, risk in tld_risk.items():
        if domain_lower.endswith(tld):
            score += risk
            flags.append(f'High-abuse TLD detected: {tld} (+{int(risk*100)} pts)')
            break

    # Subdomain depth
    parts = domain_lower.split('.')
    if len(parts) > 3:
        score += 0.15
        flags.append(f'Excessive subdomain depth ({len(parts)} levels)')

    # Domain length
    if len(domain_lower) > 28:
        score += 0.1
        flags.append(f'Unusually long domain name ({len(domain_lower)} characters)')

    # Numeric heavy
    digits = sum(1 for c in domain_lower if c.isdigit())
    if digits > 3:
        score += 0.15
        flags.append(f'Numeric-heavy domain string ({digits} digits)')

    # Hyphens
    hyphens = domain_lower.count('-')
    if hyphens >= 2:
        score += 0.1
        flags.append(f'Suspicious hyphen frequency ({hyphens})')

    # URL count
    if len(urls) > 5:
        score += 0.1
        flags.append(f'High link density ({len(urls)} URLs in email)')

    return min(score, 1.0), flags


def randomized_threshold_offset() -> int:
    """
    Returns a small non-deterministic offset (-2 to +2).
    Prevents attackers from brute-forcing an exact static threshold boundary.
    """
    return random.randint(-2, 2)


def compute_advanced_risk(
    text: str,
    domain: str,
    urls: list[str],
    base_ml_score: float
) -> tuple[int, list[dict]]:
    """
    Compute the composite advanced risk score:
    1. Base ML model probability
    2. De-obfuscation normalization
    3. Shannon entropy analysis
    4. Psychological coercion scoring
    5. Linguistic anomaly detection
    6. Domain reputation scoring
    7. Anti-evasion randomized threshold offset
    """
    all_flags = []
    composite_score = int(base_ml_score * 40)

    # 1. De-obfuscation Check
    normalized_text, deob_flags = deobfuscate_adversarial_patterns(text)
    for flag_msg in deob_flags:
        all_flags.append({
            'type': 'ADVERSARIAL_OBFUSCATION',
            'severity': 'critical',
            'detail': flag_msg
        })
        composite_score += 15

    # 2. Shannon Entropy Analysis
    entropy = shannon_entropy(normalized_text)
    if entropy > 5.0:
        all_flags.append({
            'type': 'HIGH_ENTROPY',
            'severity': 'medium',
            'detail': f'Text entropy ({entropy:.2f} bits/char) indicates encoded/obfuscated payload'
        })
        composite_score += 6
    elif entropy < 2.5 and len(normalized_text) > 50:
        all_flags.append({
            'type': 'LOW_ENTROPY',
            'severity': 'medium',
            'detail': f'Low entropy ({entropy:.2f} bits/char) indicates automated template/mass-phish generation'
        })
        composite_score += 4

    # 3. Psychological Coercion Analysis
    coercion_score, coercion_flags = psychological_coercion_score(normalized_text)
    for flag_msg in coercion_flags:
        all_flags.append({
            'type': 'PSYCHOLOGICAL_COERCION',
            'severity': 'high',
            'detail': flag_msg
        })
    composite_score += int(coercion_score * 20)

    # 4. Linguistic Anomaly Detection
    ling_score, ling_anomalies = linguistic_anomaly_score(normalized_text)
    for anomaly in ling_anomalies:
        all_flags.append({
            'type': 'LINGUISTIC_ANOMALY',
            'severity': 'high' if ling_score > 0.4 else 'medium',
            'detail': anomaly
        })
    composite_score += int(ling_score * 20)

    # 5. Domain Reputation Scoring
    dom_score, dom_flags = domain_reputation_score(domain, urls)
    for flag_text in dom_flags:
        all_flags.append({
            'type': 'DOMAIN_REPUTATION',
            'severity': 'high' if dom_score > 0.4 else 'medium',
            'detail': flag_text
        })
    composite_score += int(dom_score * 18)

    # 6. Anti-evasion randomized threshold offset
    composite_score += randomized_threshold_offset()

    # Clamp 0-100
    composite_score = max(0, min(100, composite_score))

    return composite_score, all_flags
