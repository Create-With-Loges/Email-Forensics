/**
 * IP Geolocation & Threat Intelligence Module
 * Provides:
 * - IP to geolocation mapping (country, city, ISP, coordinates)
 * - VPN/TOR/Proxy detection indicators
 * - IP reputation lookup
 */

const geoip = require('geoip-lite');

const IPV4_REGEX = /^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/;

/**
 * Resolve an IP address to geolocation data using local GeoIP database and safe enrichment.
 */
async function resolveIPGeo(ip) {
    if (!ip || typeof ip !== 'string' || !IPV4_REGEX.test(ip.trim())) {
        return { ip, error: 'Invalid IP address format' };
    }
    const cleanIP = ip.trim();

    // Try local geoip-lite first (fast, zero latency, no network call)
    let localGeo = null;
    try {
        localGeo = geoip.lookup(cleanIP);
    } catch (e) {
        localGeo = null;
    }
    
    let result = {
        ip: cleanIP,
        country: localGeo?.country || 'Unknown',
        region: localGeo?.region || 'Unknown',
        city: localGeo?.city || 'Unknown',
        lat: localGeo?.ll?.[0] || 0,
        lng: localGeo?.ll?.[1] || 0,
        timezone: localGeo?.timezone || 'Unknown',
        isp: 'Unknown',
        org: 'Unknown',
        as: 'Unknown',
        proxy: false,
        hosting: false
    };

    // Enrich with ip-api.com for ISP, org, and proxy detection (timeout protected)
    try {
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 2000);
        
        const response = await fetch(
            `http://ip-api.com/json/${cleanIP}?fields=status,country,regionName,city,lat,lon,timezone,isp,org,as,proxy,hosting`,
            { signal: controller.signal }
        );
        clearTimeout(timeout);

        if (response.ok) {
            const data = await response.json();
            if (data.status === 'success') {
                result = {
                    ip: cleanIP,
                    country: data.country || result.country,
                    region: data.regionName || result.region,
                    city: data.city || result.city,
                    lat: data.lat || result.lat,
                    lng: data.lon || result.lng,
                    timezone: data.timezone || result.timezone,
                    isp: data.isp || 'Unknown',
                    org: data.org || 'Unknown',
                    as: data.as || 'Unknown',
                    proxy: !!data.proxy,
                    hosting: !!data.hosting
                };
            }
        }
    } catch (err) {
        // Silently fall back to local data without blocking
    }

    return result;
}

/**
 * Resolve multiple IPs in parallel (capped at 5 to avoid DoS/rate limits).
 */
async function resolveMultipleIPs(ips) {
    if (!Array.isArray(ips)) return [];
    // Deduplicate and cap to at most 5 hops (oldest to newest)
    const uniqueIPs = [...new Set(ips.filter(ip => typeof ip === 'string' && IPV4_REGEX.test(ip.trim())))].slice(0, 5);
    if (uniqueIPs.length === 0) return [];

    try {
        const results = await Promise.all(uniqueIPs.map(ip => resolveIPGeo(ip)));
        return results;
    } catch (err) {
        console.warn(`[GEO] Multiple IP resolution error: ${err.message}`);
        return [];
    }
}

/**
 * Detect known anonymization indicators.
 */
function detectAnonymization(geoResults) {
    const flags = [];
    for (const geo of geoResults) {
        if (geo.proxy) {
            flags.push({
                type: 'PROXY_DETECTED',
                severity: 'high',
                detail: `IP ${geo.ip} is associated with a known proxy/VPN service (ISP: ${geo.isp})`
            });
        }
        if (geo.hosting) {
            flags.push({
                type: 'HOSTING_PROVIDER',
                severity: 'medium',
                detail: `IP ${geo.ip} belongs to a hosting/cloud provider (${geo.org}), not a typical email sender`
            });
        }
        // TOR exit node detection via known AS names
        if (geo.org && /tor|onion/i.test(geo.org)) {
            flags.push({
                type: 'TOR_EXIT_NODE',
                severity: 'critical',
                detail: `IP ${geo.ip} is associated with the TOR network`
            });
        }
    }
    return flags;
}

module.exports = { resolveIPGeo, resolveMultipleIPs, detectAnonymization };
