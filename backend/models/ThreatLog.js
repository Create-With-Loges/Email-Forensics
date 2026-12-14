const mongoose = require('mongoose');

/**
 * ThreatLog Schema - Enhanced for full forensic intelligence.
 * Stores sanitized metadata, relay path, geolocation, domain intel,
 * and authentication results. Raw email body is NEVER stored.
 */
const ThreatLogSchema = new mongoose.Schema({
    timestamp: {
        type: Date,
        default: Date.now,
        index: true
    },
    // Sender identification
    senderDomain: {
        type: String,
        required: true,
        index: true
    },
    senderDisplayName: String,

    // ML classification
    threatScore: {
        type: Number,
        required: true
    },
    classification: {
        type: String,
        enum: ['safe', 'suspicious', 'critical', 'phishing', 'impersonation', 'fraud', 'unknown'],
        required: true,
        index: true
    },
    flags: [{
        type: { type: String },
        severity: { type: String, enum: ['low', 'medium', 'high', 'critical'] },
        detail: String
    }],

    // Email authentication results
    authentication: {
        spf: { present: Boolean, pass: Boolean },
        dkim: { present: Boolean, pass: Boolean },
        dmarc: { present: Boolean, pass: Boolean },
        score: Number
    },

    // SMTP relay path
    relayPath: [{
        hop: Number,
        from: String,
        by: String,
        ip: String,
        timestamp: String
    }],

    // Originating IP geolocation
    originatingIPs: [{
        ip: String,
        country: String,
        region: String,
        city: String,
        lat: Number,
        lng: Number,
        isp: String,
        org: String,
        proxy: Boolean,
        hosting: Boolean
    }],

    // Domain intelligence
    domainIntel: {
        registrar: String,
        creationDate: String,
        ageDays: Number,
        registrantCountry: String,
        mxRecords: [{ exchange: String, priority: Number }],
        spfRecord: String,
        dmarcRecord: String,
        typosquattingFlags: [{
            type: String,
            severity: String,
            detail: String
        }]
    },

    // Campaign grouping & Case Management (SIH Problem Statement)
    campaignId: {
        type: String,
        index: true,
        default: null
    },
    campaignName: {
        type: String,
        default: null
    },

    // Identity Attribution Assessment (Compromised vs Spoofed vs Anonymized vs Malicious)
    attribution: {
        type: { type: String, enum: ['SPOOFED_DOMAIN', 'COMPROMISED_ACCOUNT', 'ANONYMIZED_INFRASTRUCTURE', 'DIRECT_MALICIOUS_INFRASTRUCTURE', 'LEGITIMATE_INFRASTRUCTURE', 'UNRESOLVED_SUSPICIOUS'] },
        confidence: Number,
        title: String,
        rationale: String,
        threatActorClass: String,
        evidence: [String]
    },

    // Email Thread Forensics (Fake Re:/Fwd: Detection)
    threadAnalysis: {
        isReply: Boolean,
        isForward: Boolean,
        hasValidParent: Boolean,
        inReplyTo: String
    },

    // Legal & Evidentiary Chain-of-Custody (SHA-256 evidence hash)
    evidenceIntegrity: {
        sha256: { type: String, index: true },
        custodyTimestamp: { type: Date, default: Date.now },
        tamperSealStatus: { type: String, default: 'VERIFIED' }
    },

    // Primary geolocation (best estimate of origin)
    geolocation: {
        lat: Number,
        lng: Number,
        country: String,
        city: String
    }
});

// TTL index: auto-delete records after 90 days (configurable retention)
ThreatLogSchema.index({ timestamp: 1 }, { expireAfterSeconds: 90 * 24 * 60 * 60 });

module.exports = mongoose.model('ThreatLog', ThreatLogSchema);
