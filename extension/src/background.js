/**
 * Background Service Worker - AI Threat Intelligence Extension
 * Handles:
 * 1. Safe cross-origin scan relaying (bypasses Mixed Content / Page CORS)
 * 2. Real-time badge status alerts on browser toolbar icon
 * 3. Centralized telemetry cache for popups & tabs
 */

const BACKEND_URL = 'http://localhost:5000';

// In-memory cache for current tab threat status
const tabThreatCache = new Map();

chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request.action === 'SCAN_EMAIL') {
    const tabId = sender.tab ? sender.tab.id : null;

    handleScan(request.data)
      .then(result => {
        if (tabId) {
          tabThreatCache.set(tabId, result);
          updateBadge(tabId, result);
        }
        sendResponse({ success: true, result });
      })
      .catch(error => {
        console.error('[SW] Scan failed:', error.message);
        const fallback = {
          score: -1,
          classification: 'unknown',
          flags: [{ type: 'GATEWAY_OFFLINE', severity: 'medium', detail: 'Local AI threat gateway unavailable.' }]
        };
        if (tabId) {
          tabThreatCache.set(tabId, fallback);
        }
        sendResponse({ success: false, error: error.message, result: fallback });
      });

    return true; // Keep message channel open for async response
  }

  if (request.action === 'GET_TAB_THREAT_STATUS') {
    const tabId = request.tabId;
    const cached = tabThreatCache.get(tabId) || null;
    sendResponse(cached);
    return false;
  }
});

/**
 * Execute scan request from Service Worker context.
 * Bypasses page-level CORS and Mixed Content restrictions.
 */
async function handleScan(emailData) {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 10000);

  try {
    const response = await fetch(`${BACKEND_URL}/api/scan`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Threat-Intel-Client': 'extension-service-worker'
      },
      body: JSON.stringify(emailData),
      signal: controller.signal
    });
    clearTimeout(timeoutId);

    if (!response.ok) {
      throw new Error(`Gateway returned HTTP ${response.status}`);
    }

    return await response.json();
  } catch (err) {
    clearTimeout(timeoutId);
    throw err;
  }
}

/**
 * Update browser extension action icon badge with threat status.
 */
function updateBadge(tabId, threatResult) {
  if (!chrome.action || !threatResult) return;

  const classification = threatResult.classification;
  if (classification === 'critical' || classification === 'phishing' || classification === 'fraud') {
    chrome.action.setBadgeText({ tabId, text: 'CRIT' });
    chrome.action.setBadgeBackgroundColor({ tabId, color: '#dc2626' });
  } else if (classification === 'impersonation' || classification === 'suspicious') {
    chrome.action.setBadgeText({ tabId, text: 'WARN' });
    chrome.action.setBadgeBackgroundColor({ tabId, color: '#d97706' });
  } else if (classification === 'safe') {
    chrome.action.setBadgeText({ tabId, text: 'SAFE' });
    chrome.action.setBadgeBackgroundColor({ tabId, color: '#16a34a' });
  } else {
    chrome.action.setBadgeText({ tabId, text: '' });
  }
}

// Clean up tab cache on tab close
chrome.tabs.onRemoved.addListener((tabId) => {
  tabThreatCache.delete(tabId);
});

console.log('[SW] AI Email Threat Intelligence Service Worker Initialized.');
