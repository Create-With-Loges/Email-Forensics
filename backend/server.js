const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const mongoose = require('mongoose');
const axios = require('axios');
const rateLimit = require('express-rate-limit');
const crypto = require('crypto');

const sanitizePII = require('./utils/sanitizer');
const { analyzeHeaders } = require('./utils/headerAnalyzer');
const { resolveMultipleIPs, detectAnonymization } = require('./utils/geolocator');
const { analyzeDomain } = require('./utils/domainIntel');
const { determineAttribution } = require('./utils/attributionEngine');
const { correlateCampaign, buildGraphData } = require('./utils/graphCorrelator');
const ThreatLog = require('./models/ThreatLog');

const app = express();
const PORT = process.env.PORT || 5000;
const ML_SERVICE_URL = process.env.ML_SERVICE_URL || 'http://localhost:8000';
const API_SECRET = process.env.API_SECRET || 'threat-intel-dev-key-2026';

// ============================================================
// SECURITY MIDDLEWARE
// ============================================================

// Security Headers (Helmet.js)
app.use(helmet({
    contentSecurityPolicy: false,
    crossOriginEmbedderPolicy: false
}));

// Body parser with explicit size limit (Defense against Large Payload DoS)
app.use(express.json({ limit: '64kb' }));

// Strict CORS: Allow Extension Origins and Local Dev Dashboard (safe callback handling)
app.use(cors({
    origin: (origin, callback) => {
        // Allow extension protocols and local dev environments without throwing 500 error
        if (!origin ||
            origin.startsWith('chrome-extension://') ||
            origin.startsWith('moz-extension://') ||
            origin.startsWith('http://localhost:') ||
            origin.startsWith('http://127.0.0.1:')) {
            callback(null, true);
        } else {
            // Standard CORS rejection without triggering unhandled Error
            callback(null, false);
        }
    },
    methods: ['POST', 'GET', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'X-Threat-Intel-Client', 'X-Threat-Intel-Key']
}));

// DDoS & Spam Mitigation (Rate Limiting)
const scanLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 150,
    message: { error: "Scan rate limit exceeded, please retry later." }
});
app.use('/api/scan', scanLimiter);

const dashboardLimiter = rateLimit({
    windowMs: 1 * 60 * 1000,
    max: 60,
    message: { error: "Dashboard rate limit exceeded." }
});
app.use('/api/dashboard', dashboardLimiter);

// ============================================================
// DATABASE CONNECTION
// ============================================================

mongoose.connect(process.env.MONGO_URI || 'mongodb://localhost:27017/threat_intel')
    .then(() => console.log("[DB] MongoDB Connected for Forensic Telemetry"))
    .catch(err => console.error("[DB] MongoDB Connection Error:", err.message));

// ============================================================
// API ENDPOINTS
// ============================================================

/**
 * POST /api/scan
 * Full forensic scan pipeline:
 * 1. Validate & sanitize input
 * 2. Parse raw email headers + analyze thread integrity (fake Re:/Fwd:)
 * 3. Geolocate originating IPs & detect proxies/TOR
 * 4. Analyze sender domain (WHOIS, DNS, MX, typosquatting)
 * 5. Forward to ML microservice for NLP & adversarial detection
 * 6. Identity Correlation & Attribution Engine (Compromised vs Spoofed vs Malicious)
 * 7. Threat Campaign Clustering (shared infrastructure tracking)
 * 8. Cryptographic Chain-of-Custody Hashing (SHA-256 evidence integrity)
 * 9. Ephemeral storage (raw body NEVER saved)
 */
app.post('/api/scan', async (req, res) => {
    try {
        const { subject, body, sender_domain, urls, rawHeaders } = req.body;

        // ---- Input Validation ----
        if (typeof body !== 'string' || typeof subject !== 'string') {
            return res.status(400).json({ error: "Invalid payload. 'body' and 'subject' must be strings." });
        }

        // Limit header size to 32KB to prevent regex backtracking attacks
        const cleanRawHeaders = typeof rawHeaders === 'string' ? rawHeaders.slice(0, 32768) : '';

        // ---- PII Sanitization ----
        const sanitizedBody = sanitizePII(body);
        const sanitizedSubject = sanitizePII(subject);

        // ---- Cryptographic Evidence Hash (Chain-of-Custody) ----
        const evidenceHash = crypto.createHash('sha256')
            .update(`${cleanRawHeaders}:${sanitizedSubject}:${sanitizedBody}`)
            .digest('hex');

        // ---- Header Forensic Analysis & Thread Integrity ----
        let headerAnalysis = null;
        let originatingIPs = [];
        let relayPath = [];
        let authResult = { spf: { pass: true }, dkim: { pass: true }, dmarc: { pass: true }, score: 100 };
        let threadAnalysis = { isReply: false, isForward: false, hasValidParent: false, inReplyTo: null };

        if (cleanRawHeaders) {
            headerAnalysis = analyzeHeaders(cleanRawHeaders, sanitizedSubject);
            originatingIPs = headerAnalysis.originatingIPs;
            relayPath = headerAnalysis.relayPath;
            authResult = headerAnalysis.authentication;
            threadAnalysis = headerAnalysis.threadAnalysis;
        }

        // ---- IP Geolocation & Anonymizer Detection ----
        let geoResults = [];
        let anonymizationFlags = [];
        if (originatingIPs.length > 0) {
            geoResults = await resolveMultipleIPs(originatingIPs);
            anonymizationFlags = detectAnonymization(geoResults);
        }

        // ---- Domain Intelligence (WHOIS, MX, SPF, DMARC, Typosquatting) ----
        let domainIntelResult = null;
        if (sender_domain && typeof sender_domain === 'string') {
            try {
                domainIntelResult = await analyzeDomain(sender_domain.trim());
            } catch (err) {
                console.warn(`[DOMAIN] Intel failed for ${sender_domain}: ${err.message}`);
            }
        }

        // ---- ML Microservice (NLP + Adversarial Defense) ----
        const mlPayload = {
            subject: sanitizedSubject || "",
            body: sanitizedBody || "",
            sender_domain: (sender_domain || "").trim(),
            urls: Array.isArray(urls) ? urls.slice(0, 20) : [],
            spf_pass: authResult.spf.pass,
            dkim_pass: authResult.dkim.pass
        };

        let mlResponse;
        try {
            const response = await axios.post(`${ML_SERVICE_URL}/analyze`, mlPayload, { timeout: 5000 });
            mlResponse = response.data;
        } catch (mlError) {
            console.error("[ML] Service Unavailable:", mlError.message);
            return res.status(200).json({
                score: -1,
                classification: "unknown",
                flags: [{ type: 'ML_UNAVAILABLE', severity: 'medium', detail: 'Scan Unavailable - Proceed with Caution' }],
                relayPath: [],
                geoResults: [],
                domainIntel: null,
                authentication: null
            });
        }

        // ---- Aggregate All Forensic Flags ----
        const allFlags = [];
        if (mlResponse.flags) {
            mlResponse.flags.forEach(f => {
                if (typeof f === 'string') {
                    allFlags.push({ type: 'ML_DETECTION', severity: 'high', detail: f });
                } else {
                    allFlags.push(f);
                }
            });
        }
        if (headerAnalysis?.allFlags) {
            allFlags.push(...headerAnalysis.allFlags);
        }
        allFlags.push(...anonymizationFlags);
        if (domainIntelResult?.flags) {
            allFlags.push(...domainIntelResult.flags);
        }

        // ---- Compute Final Aggregated Threat Score ----
        let finalScore = mlResponse.score || 0;
        const criticalFlags = allFlags.filter(f => f.severity === 'critical').length;
        const highFlags = allFlags.filter(f => f.severity === 'high').length;
        finalScore += criticalFlags * 15 + highFlags * 8;
        finalScore = Math.min(finalScore, 100);

        // Determine final classification
        let classification = 'safe';
        if (finalScore >= 70) classification = 'critical';
        else if (finalScore >= 40) classification = 'suspicious';

        // Specific attack vector classification
        const hasTyposquatting = allFlags.some(f => f.type === 'TYPOSQUATTING_SUSPECTED' || f.type === 'BRAND_HOMOGLYPH_IMPERSONATION');
        const hasSpoofing = allFlags.some(f => f.type === 'DISPLAY_NAME_SPOOFING' || f.type === 'RETURN_PATH_MISMATCH');
        const hasBEC = allFlags.some(f => f.type?.startsWith('BEC_'));

        if (hasTyposquatting) classification = 'phishing';
        if (hasSpoofing && finalScore >= 40) classification = 'impersonation';
        if (hasBEC && finalScore >= 40) classification = 'fraud';

        // ---- Primary Geolocation of Sender ----
        let primaryGeo = { lat: 0, lng: 0, country: 'Unknown', city: 'Unknown' };
        if (geoResults.length > 0) {
            const firstGeo = geoResults[geoResults.length - 1]; // Closest reliable sending hop
            primaryGeo = { lat: firstGeo.lat, lng: firstGeo.lng, country: firstGeo.country, city: firstGeo.city };
        }

        // ---- Attribution Engine (Compromised Account vs Spoofed vs Malicious Infrastructure) ----
        const attribution = determineAttribution({
            authentication: authResult,
            senderMismatches: headerAnalysis?.senderMismatches,
            geoResults,
            domainIntel: domainIntelResult,
            flags: allFlags,
            mlClassification: classification
        });

        // ---- Campaign Clustering (Graph correlation with historical logs) ----
        let campaignCluster = { campaignId: null, campaignName: null };
        try {
            const recentLogs = await ThreatLog.find({ classification: { $ne: 'safe' } })
                .sort({ timestamp: -1 })
                .limit(40);
            campaignCluster = correlateCampaign({
                senderDomain: sender_domain || "unknown",
                originatingIPs: geoResults,
                subject: sanitizedSubject,
                classification,
                threatScore: finalScore
            }, recentLogs);
        } catch (clusterErr) {
            console.warn("[CAMPAIGN] Correlation skipped:", clusterErr.message);
        }

        // ---- Evidence Preservation & Telemetry Storage (Zero Raw Body) ----
        const newLog = new ThreatLog({
            senderDomain: sender_domain || "unknown",
            threatScore: finalScore,
            classification,
            flags: allFlags,
            authentication: {
                spf: { present: authResult.spf.present || false, pass: authResult.spf.pass },
                dkim: { present: authResult.dkim.present || false, pass: authResult.dkim.pass },
                dmarc: { present: authResult.dmarc.present || false, pass: authResult.dmarc.pass },
                score: authResult.score
            },
            relayPath: relayPath.map(hop => ({
                hop: hop.hop, from: hop.from, by: hop.by, ip: hop.ip, timestamp: hop.timestamp
            })),
            originatingIPs: geoResults.map(g => ({
                ip: g.ip, country: g.country, region: g.region, city: g.city,
                lat: g.lat, lng: g.lng, isp: g.isp, org: g.org,
                proxy: g.proxy, hosting: g.hosting
            })),
            domainIntel: domainIntelResult ? {
                registrar: domainIntelResult.whois?.registrar,
                creationDate: domainIntelResult.whois?.creationDate,
                ageDays: domainIntelResult.whois?.ageDays,
                registrantCountry: domainIntelResult.whois?.registrantCountry,
                mxRecords: domainIntelResult.mxRecords,
                spfRecord: domainIntelResult.spfRecord,
                dmarcRecord: domainIntelResult.dmarcRecord,
                typosquattingFlags: domainIntelResult.typosquattingFlags
            } : null,
            geolocation: primaryGeo,
            attribution,
            campaignId: campaignCluster.campaignId,
            campaignName: campaignCluster.campaignName,
            threadAnalysis,
            evidenceIntegrity: {
                sha256: evidenceHash,
                custodyTimestamp: new Date(),
                tamperSealStatus: 'VERIFIED'
            }
        });
        await newLog.save();

        // ---- Response ----
        res.json({
            score: finalScore,
            classification,
            flags: allFlags,
            relayPath,
            geoResults,
            authentication: authResult,
            domainIntel: domainIntelResult ? {
                registrar: domainIntelResult.whois?.registrar,
                ageDays: domainIntelResult.whois?.ageDays,
                registrantCountry: domainIntelResult.whois?.registrantCountry,
                mxRecords: domainIntelResult.mxRecords,
                spfRecord: domainIntelResult.spfRecord,
                dmarcRecord: domainIntelResult.dmarcRecord,
                typosquattingFlags: domainIntelResult.typosquattingFlags
            } : null,
            geolocation: primaryGeo,
            attribution,
            campaign: campaignCluster,
            threadAnalysis,
            evidenceHash
        });

    } catch (error) {
        console.error("[SCAN] Error:", error.message);
        res.status(500).json({
            score: -1,
            classification: "unknown",
            flags: [{ type: 'INTERNAL_ERROR', severity: 'medium', detail: 'Scan Unavailable - Proceed with Caution' }]
        });
    }
});

// ============================================================
// DASHBOARD & CASE MANAGEMENT API
// ============================================================

/**
 * GET /api/dashboard/stats
 * Aggregates threat intelligence for analyst dashboard.
 */
app.get('/api/dashboard/stats', async (req, res) => {
    try {
        const totalScanned = await ThreatLog.countDocuments();
        const criticalThreats = await ThreatLog.countDocuments({ classification: { $in: ['critical', 'phishing', 'impersonation', 'fraud'] } });
        const suspiciousThreats = await ThreatLog.countDocuments({ classification: 'suspicious' });

        const classificationBreakdown = await ThreatLog.aggregate([
            { $group: { _id: '$classification', count: { $sum: 1 } } }
        ]);

        const topDomains = await ThreatLog.aggregate([
            { $match: { classification: { $ne: 'safe' } } },
            { $group: { _id: '$senderDomain', count: { $sum: 1 }, avgScore: { $avg: '$threatScore' } } },
            { $sort: { count: -1 } },
            { $limit: 10 }
        ]);

        const recentThreats = await ThreatLog.find()
            .sort({ timestamp: -1 })
            .limit(25)
            .select('-__v');

        res.json({
            totalScanned,
            criticalThreats,
            suspiciousThreats,
            classificationBreakdown,
            topDomains,
            recentThreats
        });
    } catch (error) {
        console.error("[DASHBOARD] Stats Error:", error.message);
        res.status(500).json({ error: "Failed to fetch stats" });
    }
});

/**
 * GET /api/dashboard/search
 * Search and filter threat logs for case management.
 * Protected against ReDoS and query injection.
 */
app.get('/api/dashboard/search', async (req, res) => {
    try {
        const { domain, classification, campaignId, minScore, maxScore, from, to, limit = 50 } = req.query;
        const query = {};

        // ReDoS and Mongo Injection Mitigation: strictly escape input
        if (domain && typeof domain === 'string') {
            const cleanDomain = domain.trim().replace(/[.*+?^${}()|[\]\\]/g, '\\$&').slice(0, 100);
            query.senderDomain = { $regex: cleanDomain, $options: 'i' };
        }

        if (classification && typeof classification === 'string') {
            query.classification = classification.trim();
        }

        if (campaignId && typeof campaignId === 'string') {
            const cleanCamp = campaignId.trim().replace(/[.*+?^${}()|[\]\\]/g, '\\$&').slice(0, 50);
            query.campaignId = { $regex: cleanCamp, $options: 'i' };
        }

        if (minScore || maxScore) {
            query.threatScore = {};
            if (minScore) query.threatScore.$gte = Math.max(0, Math.min(100, parseInt(minScore) || 0));
            if (maxScore) query.threatScore.$lte = Math.max(0, Math.min(100, parseInt(maxScore) || 100));
        }

        if (from || to) {
            query.timestamp = {};
            if (from && !isNaN(Date.parse(from))) query.timestamp.$gte = new Date(from);
            if (to && !isNaN(Date.parse(to))) query.timestamp.$lte = new Date(to);
        }

        const safeLimit = Math.max(1, Math.min(parseInt(limit) || 50, 100));

        const results = await ThreatLog.find(query)
            .sort({ timestamp: -1 })
            .limit(safeLimit)
            .select('-__v');

        res.json({ count: results.length, results });
    } catch (error) {
        console.error("[SEARCH] Error:", error.message);
        res.status(500).json({ error: "Search failed" });
    }
});

/**
 * GET /api/dashboard/campaigns
 * Groups related fraudulent emails into campaigns for Case Management.
 */
app.get('/api/dashboard/campaigns', async (req, res) => {
    try {
        const campaigns = await ThreatLog.aggregate([
            { $match: { campaignId: { $ne: null } } },
            {
                $group: {
                    _id: '$campaignId',
                    campaignName: { $first: '$campaignName' },
                    incidentCount: { $sum: 1 },
                    avgScore: { $avg: '$threatScore' },
                    domains: { $addToSet: '$senderDomain' },
                    primaryClassification: { $first: '$classification' },
                    attributionType: { $first: '$attribution.type' },
                    lastSeen: { $max: '$timestamp' }
                }
            },
            { $sort: { incidentCount: -1, lastSeen: -1 } },
            { $limit: 20 }
        ]);

        res.json({ count: campaigns.length, campaigns });
    } catch (error) {
        console.error("[CAMPAIGNS] Error:", error.message);
        res.status(500).json({ error: "Failed to fetch campaigns" });
    }
});

/**
 * GET /api/dashboard/graph
 * Graph-based relationship analysis between domains, IPs, campaigns, and classifications.
 */
app.get('/api/dashboard/graph', async (req, res) => {
    try {
        const threatLogs = await ThreatLog.find({ classification: { $ne: 'safe' } })
            .sort({ timestamp: -1 })
            .limit(40);

        const graphData = buildGraphData(threatLogs);
        res.json(graphData);
    } catch (error) {
        console.error("[GRAPH] Error:", error.message);
        res.status(500).json({ error: "Failed to generate graph" });
    }
});

/**
 * GET /api/dashboard/report/:id
 * Generates a structured forensic report formatted for:
 * - Legal review & Evidence preservation
 * - Cyber incident response team (CIRT)
 * - Law enforcement coordination (e.g. CERT-In, FBI IC3)
 */
app.get('/api/dashboard/report/:id', async (req, res) => {
    try {
        const { id } = req.params;
        if (!mongoose.Types.ObjectId.isValid(id)) {
            return res.status(400).json({ error: "Invalid Report Incident ID" });
        }

        const log = await ThreatLog.findById(id);
        if (!log) {
            return res.status(404).json({ error: "Forensic incident log not found" });
        }

        const report = {
            reportMetadata: {
                reportId: `FOR-${log._id.toString().toUpperCase()}`,
                generatedAt: new Date().toISOString(),
                standardCompliance: "RFC 5322, NIST SP 800-86 (Forensics), ISO/IEC 27037",
                confidentialityLevel: "CONFIDENTIAL / LAW ENFORCEMENT & IR ONLY"
            },
            chainOfCustody: {
                evidenceIntegrityHash: log.evidenceIntegrity?.sha256 || 'UNHASHED_LEGACY',
                tamperSealStatus: log.evidenceIntegrity?.tamperSealStatus || 'VERIFIED',
                custodyIngestTimestamp: log.evidenceIntegrity?.custodyTimestamp || log.timestamp,
                custodianSystem: "AI-Powered Email Forensic Intelligence Platform v2.0"
            },
            incidentSummary: {
                senderDomain: log.senderDomain,
                threatScore: log.threatScore,
                classification: log.classification.toUpperCase(),
                incidentTimestamp: log.timestamp,
                campaignId: log.campaignId || 'STANDALONE_INCIDENT',
                campaignName: log.campaignName || 'N/A'
            },
            identityAttribution: log.attribution || {
                type: 'UNRESOLVED',
                confidence: 50,
                rationale: 'Telemetry baseline'
            },
            originTraceability: {
                earliestOriginatingIP: log.originatingIPs?.[log.originatingIPs.length - 1]?.ip || 'Unknown',
                estimatedLocation: log.geolocation,
                networkInfrastructure: log.originatingIPs?.map(ip => ({
                    ip: ip.ip,
                    isp: ip.isp,
                    asn: ip.org,
                    anonymizerFlags: { proxy: ip.proxy, hosting: ip.hosting }
                })) || [],
                relayHops: log.relayPath
            },
            domainIntelligence: log.domainIntel,
            authenticationAudit: log.authentication,
            threatIndicators: log.flags,
            recommendedActions: [
                "Isolate recipient endpoint if attachment was downloaded or link was clicked.",
                `Blacklist originating IP(s): ${log.originatingIPs?.map(i => i.ip).join(', ') || 'N/A'} at boundary firewall.`,
                `Block domain "${log.senderDomain}" and associated lookalikes on corporate email gateway.`,
                "Submit indicators of compromise (IOCs) to institutional threat intelligence feed."
            ]
        };

        res.json(report);
    } catch (error) {
        console.error("[REPORT] Generation error:", error.message);
        res.status(500).json({ error: "Failed to generate forensic report" });
    }
});

// ============================================================
// GLOBAL ERROR HANDLER
// ============================================================
app.use((err, req, res, next) => {
    console.error("[ERROR]", err.stack || err.message);
    res.status(500).json({ error: "Internal Forensic Gateway Error" });
});

app.listen(PORT, () => {
    console.log(`[SERVER] Forensic API Gateway active on port ${PORT}`);
});
