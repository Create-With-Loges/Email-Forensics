/**
 * Identity Correlation & Attribution Engine
 * Meets SIH Problem Statement Requirement:
 * "Support for flagging whether the email likely originated from a
 * compromised account, spoofed domain, anonymized infrastructure,
 * or direct malicious actor environment."
 */

function determineAttribution({ authentication, senderMismatches, geoResults, domainIntel, flags, mlClassification }) {
    const auth = authentication || { spf: {}, dkim: {}, dmarc: {} };
    const mismatches = senderMismatches || [];
    const geos = geoResults || [];
    const intel = domainIntel || {};
    const allFlags = flags || [];

    const hasSpoofing = mismatches.some(m => m.type === 'DISPLAY_NAME_SPOOFING' || m.type === 'RETURN_PATH_MISMATCH') ||
                        allFlags.some(f => f.type === 'TYPOSQUATTING_SUSPECTED' || f.type === 'BRAND_HOMOGLYPH_IMPERSONATION' || f.type === 'PUNYCODE_IDN_HOMOGRAPH');

    const authFailed = (!auth.spf?.pass && auth.spf?.present) || (!auth.dkim?.pass && auth.dkim?.present) || (!auth.dmarc?.pass && auth.dmarc?.present);
    const authPassed = auth.spf?.pass && auth.dkim?.pass;

    const hasAnonymizer = geos.some(g => g.proxy) || allFlags.some(f => f.type === 'TOR_EXIT_NODE' || f.type === 'PROXY_DETECTED');
    const isHostingOnly = geos.some(g => g.hosting && !g.proxy);

    const isNewlyRegistered = intel.whois?.ageDays != null && intel.whois.ageDays < 45;
    const isEstablishedDomain = intel.whois?.ageDays != null && intel.whois.ageDays > 365;

    const hasBEC = allFlags.some(f => f.type?.startsWith('BEC_') || f.type === 'NLP_PHISHING_LANGUAGE');

    // Rule 1: Anonymized Infrastructure (Tor / VPN / Bulletproof Proxies)
    if (hasAnonymizer) {
        return {
            type: 'ANONYMIZED_INFRASTRUCTURE',
            confidence: 88,
            title: 'Anonymized Proxy / TOR Origin',
            rationale: 'Sending node traced to an active VPN, TOR exit node, or anonymizing proxy service intended to mask the operator\'s physical identity.',
            threatActorClass: 'Evasive Operator / Cybercrime Actor',
            evidence: geos.filter(g => g.proxy).map(g => `${g.ip} (${g.isp || 'Proxy'})`)
        };
    }

    // Rule 2: Spoofed Domain (Forged headers, display name trick, domain look-alike)
    if (hasSpoofing || (authFailed && hasBEC)) {
        return {
            type: 'SPOOFED_DOMAIN',
            confidence: 92,
            title: 'Spoofed Domain / Forged Identity',
            rationale: 'Email headers reveal forged sender fields, Return-Path discrepancies, or visual look-alike domain designed to impersonate a trusted entity.',
            threatActorClass: 'Impersonation / Phishing Campaigner',
            evidence: mismatches.map(m => m.detail).concat(allFlags.filter(f => f.type?.includes('SPOOF') || f.type?.includes('HOMOGLYPH')).map(f => f.detail))
        };
    }

    // Rule 3: Compromised Legitimate Account (High Risk content sent from valid, authenticated enterprise/free email domain)
    if (authPassed && hasBEC && (isEstablishedDomain || !intel.whois?.ageDays)) {
        return {
            type: 'COMPROMISED_ACCOUNT',
            confidence: 85,
            title: 'Compromised Legitimate Account (BEC)',
            rationale: 'Authentic cryptographic signatures (SPF and DKIM pass) from an established domain, but message body exhibits high-risk BEC, payment diversion, or credential harvesting payloads.',
            threatActorClass: 'Account Takeover (ATO) / BEC Syndicate',
            evidence: ['Valid SPF & DKIM passing authentic infrastructure', 'Social engineering / BEC fraud pattern in payload']
        };
    }

    // Rule 4: Direct Malicious Actor Infrastructure (Throwaway domain, newly registered, no proper mail setup)
    if (isNewlyRegistered || allFlags.some(f => f.type === 'NEWLY_REGISTERED_DOMAIN' || f.type === 'NO_MX_RECORDS')) {
        return {
            type: 'DIRECT_MALICIOUS_INFRASTRUCTURE',
            confidence: 90,
            title: 'Disposable Attack Infrastructure',
            rationale: 'Sender domain was registered recently with minimal legitimate infrastructure, typical of newly weaponized phishing or ransomware delivery domains.',
            threatActorClass: 'Direct Threat Actor / Malware Distributor',
            evidence: [`Domain age: ${intel.whois?.ageDays ?? 'unknown'} days`, 'Disposable or bulletproof DNS deployment']
        };
    }

    // Rule 5: Legitimate / Low Risk
    if (mlClassification === 'safe' || (!hasBEC && !authFailed)) {
        return {
            type: 'LEGITIMATE_INFRASTRUCTURE',
            confidence: 95,
            title: 'Legitimate Authorized Mail Server',
            rationale: 'Transmission path matches authorized MX/SPF records for domain with no deceptive anomalies detected.',
            threatActorClass: 'Benign / Verified Sender',
            evidence: ['Authentication alignment verified', 'Standard relay path topology']
        };
    }

    // Default Suspicious fallback
    return {
        type: 'UNRESOLVED_SUSPICIOUS',
        confidence: 65,
        title: 'Unverified Infrastructure',
        rationale: 'Anomalous routing or content flags observed; insufficient telemetry to definitively classify as account takeover or direct forgery.',
        threatActorClass: 'Unclassified Threat',
        evidence: allFlags.map(f => f.detail).slice(0, 3)
    };
}

module.exports = { determineAttribution };
