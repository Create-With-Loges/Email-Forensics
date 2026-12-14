/**
 * Graph-Based Threat Correlation & Campaign Clustering Engine
 * Meets SIH Problem Statement Requirement:
 * "Graph-based relationship analysis between sender domains, IP addresses,
 * aliases, reply chains, and linked infrastructure... Searchable case
 * management view for grouping related fraudulent emails into campaigns."
 */

const crypto = require('crypto');

/**
 * Assign or correlate an incoming threat to a campaign cluster based on shared infrastructure.
 * @param {Object} threatData Current scan telemetry
 * @param {Array} existingLogs Historical threat logs
 */
function correlateCampaign(threatData, existingLogs = []) {
    const { senderDomain, originatingIPs, subject, classification, threatScore } = threatData;
    
    // Only group malicious or suspicious emails into campaigns
    if (threatScore < 40 || classification === 'safe') {
        return { campaignId: null, campaignName: 'Standalone Clean' };
    }

    const currentIPs = (originatingIPs || []).map(g => g.ip).filter(Boolean);
    const domainLower = (senderDomain || '').toLowerCase();
    const cleanSubject = (subject || '').toLowerCase();

    // Check for existing campaign match by shared IP or domain
    for (const log of existingLogs) {
        if (!log.campaignId) continue;
        
        // Match 1: Same sender domain
        if (log.senderDomain && log.senderDomain.toLowerCase() === domainLower) {
            return {
                campaignId: log.campaignId,
                campaignName: log.campaignName || `Campaign ${log.campaignId}`,
                matchType: 'SHARED_DOMAIN'
            };
        }

        // Match 2: Shared originating IP address (infrastructure reuse)
        const pastIPs = (log.originatingIPs || []).map(g => g.ip).filter(Boolean);
        const sharedIP = currentIPs.find(ip => pastIPs.includes(ip));
        if (sharedIP) {
            return {
                campaignId: log.campaignId,
                campaignName: log.campaignName || `Cluster ${sharedIP}`,
                matchType: 'SHARED_IP_INFRASTRUCTURE'
            };
        }
    }

    // No existing cluster found -> Create new campaign cluster
    let prefix = 'CAMP-GENERIC';
    if (cleanSubject.includes('invoice') || cleanSubject.includes('payment') || cleanSubject.includes('remittance')) {
        prefix = 'CAMP-FIN-FRAUD';
    } else if (cleanSubject.includes('password') || cleanSubject.includes('verify') || cleanSubject.includes('login') || cleanSubject.includes('account')) {
        prefix = 'CAMP-CRED-HARVEST';
    } else if (cleanSubject.includes('wire') || cleanSubject.includes('transfer') || cleanSubject.includes('urgent')) {
        prefix = 'CAMP-BEC-DIVERSION';
    } else if (classification === 'phishing') {
        prefix = 'CAMP-PHISH-NET';
    }

    const hashSuffix = crypto.createHash('md5').update(`${domainLower}:${currentIPs.join(',')}:${Date.now()}`).digest('hex').slice(0, 4).toUpperCase();
    const newCampaignId = `${prefix}-${hashSuffix}`;
    const newCampaignName = `${prefix.replace('CAMP-', '')} Cluster #${hashSuffix}`;

    return {
        campaignId: newCampaignId,
        campaignName: newCampaignName,
        matchType: 'NEW_CAMPAIGN_CLUSTER'
    };
}

/**
 * Build graph representation (nodes & links) from threat logs.
 * Formats data for graph-based visualization of actor infrastructure.
 */
function buildGraphData(logs = []) {
    const nodes = [];
    const links = [];
    const nodeMap = new Set();

    const addNode = (id, label, type, val = 1) => {
        if (!nodeMap.has(id)) {
            nodeMap.add(id);
            nodes.push({ id, label, type, val });
        }
    };

    const addLink = (source, target, relationship) => {
        if (source && target && source !== target) {
            links.push({ source, target, relationship });
        }
    };

    for (const log of logs) {
        if (!log || log.classification === 'safe') continue;

        // Domain node
        const domainId = `domain:${log.senderDomain}`;
        addNode(domainId, log.senderDomain, 'domain', 3);

        // Campaign node
        if (log.campaignId) {
            const campId = `camp:${log.campaignId}`;
            addNode(campId, log.campaignName || log.campaignId, 'campaign', 5);
            addLink(domainId, campId, 'PART_OF_CAMPAIGN');
        }

        // IP nodes & Geolocation
        if (log.originatingIPs && Array.isArray(log.originatingIPs)) {
            for (const geo of log.originatingIPs) {
                if (geo.ip) {
                    const ipId = `ip:${geo.ip}`;
                    addNode(ipId, geo.ip, geo.proxy ? 'proxy_ip' : 'ip', 2);
                    addLink(domainId, ipId, 'ROUTED_THROUGH');

                    if (geo.country && geo.country !== 'Unknown') {
                        const countryId = `geo:${geo.country}`;
                        addNode(countryId, geo.country, 'country', 4);
                        addLink(ipId, countryId, 'HOSTED_IN');
                    }
                }
            }
        }

        // Classification node
        const classId = `class:${log.classification}`;
        addNode(classId, log.classification.toUpperCase(), 'threat_type', 4);
        addLink(domainId, classId, 'CLASSIFIED_AS');
    }

    return { nodes, links };
}

module.exports = { correlateCampaign, buildGraphData };
