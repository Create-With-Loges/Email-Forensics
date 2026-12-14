/**
 * Domain Intelligence Module
 * Provides:
 * - WHOIS registration data lookup
 * - DNS/MX record analysis
 * - Domain age and registrar intelligence
 * - Typosquatting detection via Levenshtein distance
 */

const dns = require('dns').promises;
let whois;
try {
    whois = require('whois-json');
} catch (e) {
    console.warn('whois-json not available, WHOIS lookups will be skipped.');
    whois = null;
}

/**
 * Perform WHOIS lookup on a domain.
 */
async function whoisLookup(domain) {
    if (!domain || !whois) {
        return { domain, error: 'WHOIS unavailable' };
    }

    try {
        const result = await whois(domain);
        const created = result.creationDate || result.createdDate || result.domainCreatedDate;
        const registrar = result.registrar || result.registrarName || 'Unknown';
        const country = result.registrantCountry || result.country || 'Unknown';

        // Calculate domain age in days
        let ageDays = null;
        if (created) {
            const createdDate = new Date(created);
            ageDays = Math.floor((Date.now() - createdDate.getTime()) / (1000 * 60 * 60 * 24));
        }

        return {
            domain,
            registrar,
            creationDate: created || null,
            ageDays,
            registrantCountry: country,
            expirationDate: result.expirationDate || result.registryExpiryDate || null,
            nameServers: result.nameServer || [],
            status: result.domainStatus || result.status || 'Unknown',
            raw: result
        };
    } catch (err) {
        return { domain, error: err.message };
    }
}

/**
 * Lookup MX records for a domain.
 */
async function mxLookup(domain) {
    if (!domain) return [];
    try {
        const records = await dns.resolveMx(domain);
        return records.sort((a, b) => a.priority - b.priority).map(r => ({
            exchange: r.exchange,
            priority: r.priority
        }));
    } catch (err) {
        return [];
    }
}

/**
 * Lookup SPF TXT record for a domain.
 */
async function spfLookup(domain) {
    if (!domain) return null;
    try {
        const records = await dns.resolveTxt(domain);
        const flat = records.map(r => r.join('')).filter(r => r.startsWith('v=spf1'));
        return flat.length > 0 ? flat[0] : null;
    } catch (err) {
        return null;
    }
}

/**
 * Lookup DMARC record for a domain.
 */
async function dmarcLookup(domain) {
    if (!domain) return null;
    try {
        const records = await dns.resolveTxt(`_dmarc.${domain}`);
        const flat = records.map(r => r.join('')).filter(r => r.startsWith('v=DMARC1'));
        return flat.length > 0 ? flat[0] : null;
    } catch (err) {
        return null;
    }
}

/**
 * Levenshtein distance between two strings.
 */
function levenshtein(a, b) {
    const matrix = [];
    for (let i = 0; i <= b.length; i++) matrix[i] = [i];
    for (let j = 0; j <= a.length; j++) matrix[0][j] = j;
    for (let i = 1; i <= b.length; i++) {
        for (let j = 1; j <= a.length; j++) {
            if (b[i - 1] === a[j - 1]) {
                matrix[i][j] = matrix[i - 1][j - 1];
            } else {
                matrix[i][j] = Math.min(
                    matrix[i - 1][j - 1] + 1,
                    matrix[i][j - 1] + 1,
                    matrix[i - 1][j] + 1
                );
            }
        }
    }
    return matrix[b.length][a.length];
}

/**
 * Detect typosquatting / domain look-alikes.
 * Compares a domain against a list of legitimate known domains.
 */
function detectTyposquatting(domain) {
    const legitimateDomains = [
        'google.com', 'gmail.com', 'microsoft.com', 'outlook.com',
        'apple.com', 'amazon.com', 'paypal.com', 'facebook.com',
        'netflix.com', 'linkedin.com', 'twitter.com', 'instagram.com',
        'sbi.co.in', 'onlinesbi.com', 'hdfcbank.com', 'icicibank.com',
        'axisbank.com', 'rbi.org.in', 'gov.in', 'nic.in',
        'irctc.co.in', 'incometax.gov.in', 'uidai.gov.in',
        'yahoo.com', 'hotmail.com', 'dropbox.com', 'chase.com',
        'bankofamerica.com', 'wellsfargo.com', 'citibank.com'
    ];

    const flags = [];
    const domainLower = (domain || '').toLowerCase().trim();
    if (!domainLower) return flags;

    // Check Punycode / IDN homograph attack
    if (domainLower.includes('xn--')) {
        flags.push({
            type: 'PUNYCODE_IDN_HOMOGRAPH',
            severity: 'critical',
            detail: `Domain "${domain}" uses Punycode (xn--) encoding — common vehicle for visual spoofing`
        });
    }

    for (const legit of legitimateDomains) {
        if (domainLower === legit) continue; // Exact match = safe
        const distance = levenshtein(domainLower, legit);
        // Flag if very close but not identical (1-2 character difference)
        if (distance > 0 && distance <= 2) {
            flags.push({
                type: 'TYPOSQUATTING_SUSPECTED',
                severity: 'critical',
                detail: `Domain "${domain}" is suspiciously similar to legitimate brand "${legit}" (edit distance: ${distance})`
            });
        }
    }

    // Contextual brand substitution (e.g. g00gle.com, paypa1.com, micros0ft.com)
    // Normalize confusable characters and check if the result impersonates a protected brand
    const normalized = domainLower
        .replace(/0/g, 'o')
        .replace(/1/g, 'l')
        .replace(/rn/g, 'm')
        .replace(/vv/g, 'w');

    if (normalized !== domainLower) {
        for (const legit of legitimateDomains) {
            if (normalized === legit) {
                flags.push({
                    type: 'BRAND_HOMOGLYPH_IMPERSONATION',
                    severity: 'critical',
                    detail: `Domain "${domain}" uses character substitution (0->o, 1->l, etc.) to visually impersonate "${legit}"`
                });
                break;
            }
        }
    }

    return flags;
}

/**
 * Full domain intelligence analysis.
 */
async function analyzeDomain(domain) {
    const [whoisData, mxRecords, spfRecord, dmarcRecord] = await Promise.all([
        whoisLookup(domain),
        mxLookup(domain),
        spfLookup(domain),
        dmarcLookup(domain)
    ]);

    const typosquattingFlags = detectTyposquatting(domain);
    const flags = [...typosquattingFlags];

    // Flag newly registered domains (< 30 days)
    if (whoisData.ageDays !== null && whoisData.ageDays < 30) {
        flags.push({
            type: 'NEWLY_REGISTERED_DOMAIN',
            severity: 'high',
            detail: `Domain "${domain}" was registered only ${whoisData.ageDays} days ago`
        });
    }

    // Flag domains with no SPF
    if (!spfRecord) {
        flags.push({
            type: 'NO_SPF_RECORD',
            severity: 'medium',
            detail: `Domain "${domain}" has no SPF record configured`
        });
    }

    // Flag domains with no DMARC
    if (!dmarcRecord) {
        flags.push({
            type: 'NO_DMARC_RECORD',
            severity: 'medium',
            detail: `Domain "${domain}" has no DMARC record configured`
        });
    }

    return {
        domain,
        whois: whoisData,
        mxRecords,
        spfRecord,
        dmarcRecord,
        typosquattingFlags,
        flags
    };
}

module.exports = { whoisLookup, mxLookup, spfLookup, dmarcLookup, detectTyposquatting, analyzeDomain, levenshtein };
