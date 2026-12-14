/**
 * Email Header Forensic Analyzer
 * Parses raw email headers to extract:
 * - SMTP relay path (Received chain)
 * - Originating IP addresses
 * - SPF/DKIM/DMARC validation results
 * - Return-Path vs From mismatch detection
 * - Message-ID anomaly detection
 */

/**
 * Parse a raw email header string into structured key-value pairs.
 * Handles multi-line (folded) headers per RFC 5322.
 */
function parseRawHeaders(rawHeaderString) {
    if (!rawHeaderString || typeof rawHeaderString !== 'string') return {};
    
    const headers = {};
    const lines = rawHeaderString.split(/\r?\n/);
    let currentKey = '';
    let currentValue = '';

    for (const line of lines) {
        // Folded header continuation (starts with whitespace)
        if (/^\s+/.test(line) && currentKey) {
            currentValue += ' ' + line.trim();
        } else {
            // Save previous header
            if (currentKey) {
                if (headers[currentKey]) {
                    if (Array.isArray(headers[currentKey])) {
                        headers[currentKey].push(currentValue);
                    } else {
                        headers[currentKey] = [headers[currentKey], currentValue];
                    }
                } else {
                    headers[currentKey] = currentValue;
                }
            }
            // Parse new header
            const match = line.match(/^([A-Za-z0-9-]+):\s*(.*)/);
            if (match) {
                currentKey = match[1].toLowerCase();
                currentValue = match[2].trim();
            } else {
                currentKey = '';
                currentValue = '';
            }
        }
    }
    // Save last header
    if (currentKey) {
        if (headers[currentKey]) {
            if (Array.isArray(headers[currentKey])) {
                headers[currentKey].push(currentValue);
            } else {
                headers[currentKey] = [headers[currentKey], currentValue];
            }
        } else {
            headers[currentKey] = currentValue;
        }
    }
    return headers;
}

/**
 * Extract the SMTP relay path from Received headers.
 * Returns array of hops in chronological order (oldest first).
 */
function extractRelayPath(parsedHeaders) {
    let received = parsedHeaders['received'];
    if (!received) return [];
    if (!Array.isArray(received)) received = [received];

    const hops = received.map((header, index) => {
        const fromMatch = header.match(/from\s+([\w.-]+)/i);
        const byMatch = header.match(/by\s+([\w.-]+)/i);
        const ipMatch = header.match(/\[(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\]/);
        const dateMatch = header.match(/;\s*(.+)$/);

        return {
            hop: index + 1,
            from: fromMatch ? fromMatch[1] : 'unknown',
            by: byMatch ? byMatch[1] : 'unknown',
            ip: ipMatch ? ipMatch[1] : null,
            timestamp: dateMatch ? dateMatch[1].trim() : null,
            raw: header
        };
    });

    // Received headers are in reverse chronological order, reverse them
    return hops.reverse();
}

/**
 * Extract all IP addresses from the Received header chain.
 * Returns array of unique IPs, filtering out private/reserved ranges.
 */
function extractOriginatingIPs(parsedHeaders) {
    let received = parsedHeaders['received'];
    if (!received) return [];
    if (!Array.isArray(received)) received = [received];

    const allIPs = [];
    const ipRegex = /\[?(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\]?/g;

    for (const header of received) {
        let match;
        while ((match = ipRegex.exec(header)) !== null) {
            const ip = match[1];
            if (!isPrivateIP(ip) && !allIPs.includes(ip)) {
                allIPs.push(ip);
            }
        }
    }
    return allIPs;
}

/**
 * Check if an IP address is in a private/reserved/cloud-metadata range.
 * Defends against SSRF, internal network scanning, and cloud metadata theft.
 */
function isPrivateIP(ip) {
    if (!ip || typeof ip !== 'string') return true;
    const parts = ip.split('.').map(Number);
    if (parts.length !== 4 || parts.some(p => isNaN(p) || p < 0 || p > 255)) return true;
    // RFC 1918 Private Ranges
    if (parts[0] === 10) return true;
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
    if (parts[0] === 192 && parts[1] === 168) return true;
    // Loopback
    if (parts[0] === 127) return true;
    if (parts[0] === 0) return true;
    // Link-Local / Cloud Metadata (AWS, Azure, GCP 169.254.169.254)
    if (parts[0] === 169 && parts[1] === 254) return true;
    // Multicast (224.0.0.0/4) & Reserved (240.0.0.0/4)
    if (parts[0] >= 224) return true;
    return false;
}

/**
 * Detect Email Thread Hijacking & Fake Reply/Forward Patterns.
 * Threat actors prepend "Re:" or "Fwd:" to bypass spam filters and deceive users.
 */
function analyzeThreadIntegrity(parsedHeaders, subject = '') {
    const flags = [];
    const inReplyTo = parsedHeaders['in-reply-to'];
    const references = parsedHeaders['references'];
    const subjectClean = (subject || '').trim();

    const isReplySubject = /^(?:re|aw|antwort|r\u00e9p)\s*:/i.test(subjectClean);
    const isForwardSubject = /^(?:fwd|fw|wg|wtr)\s*:/i.test(subjectClean);

    // If subject claims to be a reply but lacks In-Reply-To and References headers
    if (isReplySubject && !inReplyTo && !references) {
        flags.push({
            type: 'FAKE_THREAD_REPLY',
            severity: 'high',
            detail: 'Email claims to be a reply ("Re:") but has no In-Reply-To or References headers (Thread Spoofing tactic)'
        });
    }

    // If subject claims to be a forward with urgency or financial terms
    if (isForwardSubject && !references && /(?:urgent|payment|invoice|wire|bank)/i.test(subjectClean)) {
        flags.push({
            type: 'SUSPICIOUS_FORWARDED_THREAD',
            severity: 'medium',
            detail: 'Forwarded email without message thread references containing financial/urgent cues'
        });
    }

    return {
        isReply: isReplySubject,
        isForward: isForwardSubject,
        hasValidParent: !!(inReplyTo || references),
        inReplyTo: inReplyTo || null,
        flags
    };
}

/**
 * Validate SPF from raw headers.
 */
function validateSPF(parsedHeaders) {
    const spf = parsedHeaders['received-spf'];
    if (!spf) return { present: false, pass: false, raw: null };
    const spfStr = Array.isArray(spf) ? spf[0] : spf;
    return {
        present: true,
        pass: /pass/i.test(spfStr),
        softfail: /softfail/i.test(spfStr),
        fail: /fail/i.test(spfStr) && !/softfail/i.test(spfStr),
        raw: spfStr
    };
}

/**
 * Validate DKIM from raw headers.
 */
function validateDKIM(parsedHeaders) {
    const dkimSig = parsedHeaders['dkim-signature'];
    const authResults = parsedHeaders['authentication-results'];
    
    let dkimPresent = !!dkimSig;
    let dkimPass = false;

    if (authResults) {
        const authStr = Array.isArray(authResults) ? authResults.join(' ') : authResults;
        dkimPass = /dkim=pass/i.test(authStr);
    }

    return {
        present: dkimPresent,
        pass: dkimPass,
        raw: dkimSig || null
    };
}

/**
 * Validate DMARC from raw headers.
 */
function validateDMARC(parsedHeaders) {
    const authResults = parsedHeaders['authentication-results'];
    if (!authResults) return { present: false, pass: false, raw: null };

    const authStr = Array.isArray(authResults) ? authResults.join(' ') : authResults;
    const dmarcMatch = authStr.match(/dmarc=(\w+)/i);

    return {
        present: !!dmarcMatch,
        pass: dmarcMatch ? /pass/i.test(dmarcMatch[1]) : false,
        policy: dmarcMatch ? dmarcMatch[1] : null,
        raw: authStr
    };
}

/**
 * Detect sender field mismatches (spoofing indicators).
 * Compares From, Return-Path, Reply-To, and envelope sender.
 */
function detectSenderMismatch(parsedHeaders) {
    const flags = [];
    const from = parsedHeaders['from'] || '';
    const returnPath = parsedHeaders['return-path'] || '';
    const replyTo = parsedHeaders['reply-to'] || '';

    const extractDomain = (str) => {
        const emailMatch = str.match(/@([\w.-]+)/);
        return emailMatch ? emailMatch[1].toLowerCase() : null;
    };

    const fromDomain = extractDomain(from);
    const returnPathDomain = extractDomain(returnPath);
    const replyToDomain = extractDomain(replyTo);

    if (fromDomain && returnPathDomain && fromDomain !== returnPathDomain) {
        flags.push({
            type: 'RETURN_PATH_MISMATCH',
            severity: 'high',
            detail: `From domain (${fromDomain}) does not match Return-Path domain (${returnPathDomain})`
        });
    }

    if (replyToDomain && fromDomain && replyToDomain !== fromDomain) {
        flags.push({
            type: 'REPLY_TO_MISMATCH',
            severity: 'medium',
            detail: `Reply-To domain (${replyToDomain}) does not match From domain (${fromDomain})`
        });
    }

    // Check for display name spoofing (display name contains an email address different from actual)
    const displayNameEmailMatch = from.match(/([\w.+-]+@[\w.-]+)\s*<([\w.+-]+@[\w.-]+)>/);
    if (displayNameEmailMatch && displayNameEmailMatch[1] !== displayNameEmailMatch[2]) {
        flags.push({
            type: 'DISPLAY_NAME_SPOOFING',
            severity: 'critical',
            detail: `Display name contains deceptive email: ${displayNameEmailMatch[1]} but actual sender is ${displayNameEmailMatch[2]}`
        });
    }

    return flags;
}

/**
 * Detect Message-ID anomalies.
 */
function analyzeMessageID(parsedHeaders) {
    const messageId = parsedHeaders['message-id'];
    const flags = [];
    if (!messageId) {
        flags.push({ type: 'MISSING_MESSAGE_ID', severity: 'medium', detail: 'Email has no Message-ID header (common in spoofed emails)' });
        return flags;
    }
    // Check if Message-ID domain matches From domain
    const from = parsedHeaders['from'] || '';
    const fromDomain = (from.match(/@([\w.-]+)/) || [])[1];
    const midDomain = (messageId.match(/@([\w.-]+)/) || [])[1];

    if (fromDomain && midDomain && fromDomain !== midDomain) {
        flags.push({
            type: 'MESSAGE_ID_DOMAIN_MISMATCH',
            severity: 'low',
            detail: `Message-ID domain (${midDomain}) differs from From domain (${fromDomain})`
        });
    }
    return flags;
}

/**
 * Full forensic analysis pipeline.
 * Takes raw header string and optional subject, returns comprehensive analysis object.
 */
function analyzeHeaders(rawHeaders, subject = '') {
    const parsed = parseRawHeaders(rawHeaders);
    const relayPath = extractRelayPath(parsed);
    const originatingIPs = extractOriginatingIPs(parsed);
    const spf = validateSPF(parsed);
    const dkim = validateDKIM(parsed);
    const dmarc = validateDMARC(parsed);
    const senderMismatches = detectSenderMismatch(parsed);
    const messageIdFlags = analyzeMessageID(parsed);
    const threadAnalysis = analyzeThreadIntegrity(parsed, subject);

    const allFlags = [...senderMismatches, ...messageIdFlags, ...threadAnalysis.flags];

    // Authentication score
    let authScore = 0;
    if (spf.pass) authScore += 33;
    if (dkim.pass) authScore += 33;
    if (dmarc.pass) authScore += 34;

    return {
        parsedHeaders: parsed,
        relayPath,
        originatingIPs,
        authentication: { spf, dkim, dmarc, score: authScore },
        senderMismatches,
        messageIdFlags,
        threadAnalysis,
        allFlags,
        fromDomain: (parsed['from'] || '').match(/@([\w.-]+)/)?.[1] || null,
        returnPathDomain: (parsed['return-path'] || '').match(/@([\w.-]+)/)?.[1] || null
    };
}

module.exports = {
    parseRawHeaders,
    extractRelayPath,
    extractOriginatingIPs,
    validateSPF,
    validateDKIM,
    validateDMARC,
    detectSenderMismatch,
    analyzeMessageID,
    analyzeThreadIntegrity,
    isPrivateIP,
    analyzeHeaders
};
