/**
 * PII Sanitizer - Enhanced
 * Strips Personally Identifiable Information from text.
 * Covers US, Indian, and international PII formats.
 */
function sanitizePII(text) {
    if (!text || typeof text !== 'string') return "";
    let sanitized = text;

    // ---- Email Addresses ----
    sanitized = sanitized.replace(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g, '[REDACTED_EMAIL]');

    // ---- Phone Numbers ----
    // US format
    sanitized = sanitized.replace(/(?:\+?1[-.\s]?)?\(?[2-9]\d{2}\)?[-.\s]?\d{3}[-.\s]?\d{4}/g, '[REDACTED_PHONE]');
    // Indian format (+91-XXXXXXXXXX or 0XXXXXXXXXX)
    sanitized = sanitized.replace(/(?:\+?91[-.\s]?)?[6-9]\d{9}/g, '[REDACTED_PHONE]');
    // International generic (10+ digit numbers with optional + prefix)
    sanitized = sanitized.replace(/\+\d{10,15}/g, '[REDACTED_PHONE]');

    // ---- National IDs ----
    // US SSN
    sanitized = sanitized.replace(/\b\d{3}-\d{2}-\d{4}\b/g, '[REDACTED_SSN]');
    // Indian Aadhaar (12 digits, often grouped as 4-4-4)
    sanitized = sanitized.replace(/\b\d{4}[\s-]?\d{4}[\s-]?\d{4}\b/g, '[REDACTED_AADHAAR]');
    // Indian PAN (ABCDE1234F format)
    sanitized = sanitized.replace(/\b[A-Z]{5}\d{4}[A-Z]\b/g, '[REDACTED_PAN]');

    // ---- Financial ----
    // Credit card numbers (13-19 digits, optionally grouped by spaces/dashes)
    sanitized = sanitized.replace(/\b(?:\d[\s-]?){13,19}\b/g, '[REDACTED_CC]');
    // Bank account numbers (9-18 digits)
    sanitized = sanitized.replace(/\b\d{9,18}\b/g, '[REDACTED_ACCOUNT]');

    // ---- IP Addresses (to protect sender infrastructure in stored data) ----
    sanitized = sanitized.replace(/\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/g, '[REDACTED_IP]');

    return sanitized;
}

module.exports = sanitizePII;
