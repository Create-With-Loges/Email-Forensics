/**
 * Content Script - AI Email Threat Intelligence
 * Injected into Gmail (mail.google.com) and Outlook (outlook.live.com)
 * Safely extracts email elements without violating page security,
 * and delegates scan requests to the background service worker.
 */

let currentThreatStatus = null;
let lastScannedId = null;

/**
 * Safe extraction of email metadata and content from Gmail / Outlook DOM.
 */
function extractEmailData() {
  // --- Gmail Selectors ---
  const gmailSubjectEl = document.querySelector('h2.hP');
  const gmailBodyEl = document.querySelector('.a3s.aiL');
  const gmailSenderEl = document.querySelector('.gD');
  const gmailSenderNameEl = document.querySelector('.gD')?.getAttribute('name') || '';

  // --- Outlook Selectors ---
  const outlookSubjectEl = document.querySelector('[role="heading"][aria-level="2"]') || document.querySelector('.allowTextSelection');
  const outlookBodyEl = document.querySelector('#Item\\.MessageUniqueBody') || document.querySelector('.ReadingPaneContainer');
  const outlookSenderEl = document.querySelector('[data-log-name="SenderDetails"]') || document.querySelector('.PersonaPane-title');

  const subject = (gmailSubjectEl?.innerText || outlookSubjectEl?.innerText || '').trim();
  const body = (gmailBodyEl?.innerText || outlookBodyEl?.innerText || '').trim();
  
  let senderEmail = '';
  let senderName = '';

  if (gmailSenderEl) {
    senderEmail = gmailSenderEl.getAttribute('email') || gmailSenderEl.innerText || '';
    senderName = gmailSenderNameEl || gmailSenderEl.innerText || '';
  } else if (outlookSenderEl) {
    senderEmail = outlookSenderEl.getAttribute('title') || outlookSenderEl.innerText || '';
    senderName = outlookSenderEl.innerText || '';
  }

  // Extract URLs safely
  const container = gmailBodyEl || outlookBodyEl;
  const links = container ? Array.from(container.querySelectorAll('a[href]')).map(a => a.href).filter(h => h.startsWith('http')) : [];

  // Extract domain
  let sender_domain = '';
  const emailMatch = senderEmail.match(/@([\w.-]+)/);
  if (emailMatch) {
    sender_domain = emailMatch[1].toLowerCase();
  }

  return {
    subject,
    body,
    sender_domain,
    senderDisplayName: senderName,
    urls: links.slice(0, 20)
  };
}

/**
 * Send scan payload to Background Service Worker.
 */
function scanEmail() {
  const data = extractEmailData();

  if (!data.subject && !data.body) return;

  const currentId = `${data.sender_domain}:${data.subject.slice(0, 40)}`;
  if (lastScannedId === currentId && currentThreatStatus) {
    injectBanner(currentThreatStatus);
    return;
  }
  lastScannedId = currentId;

  // Delegate network fetch to service worker to comply with CORS and Mixed Content policies
  chrome.runtime.sendMessage({ action: 'SCAN_EMAIL', data }, (response) => {
    if (chrome.runtime.lastError) {
      console.warn('[CS] Background worker communication error:', chrome.runtime.lastError.message);
      return;
    }
    if (response && response.result) {
      currentThreatStatus = response.result;
      injectBanner(currentThreatStatus);
    }
  });
}

/**
 * Render security advisory banner at the top of the email body.
 * Implemented using textContent and style assignments (Strict Zero-XSS).
 */
function injectBanner(status) {
  const existing = document.getElementById('ai-threat-banner');
  if (existing) existing.remove();

  if (!status || status.classification === 'safe') return;

  const banner = document.createElement('div');
  banner.id = 'ai-threat-banner';
  banner.style.cssText = `
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 12px 16px;
    margin: 12px 0;
    border-radius: 8px;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    font-size: 13px;
    z-index: 99999;
    position: relative;
    box-shadow: 0 4px 12px rgba(0,0,0,0.08);
  `;

  const isCritical = ['critical', 'phishing', 'fraud'].includes(status.classification);
  const isSuspicious = ['suspicious', 'impersonation'].includes(status.classification);

  if (isCritical) {
    banner.style.backgroundColor = '#fef2f2';
    banner.style.color = '#991b1b';
    banner.style.border = '1px solid #f87171';
  } else if (isSuspicious) {
    banner.style.backgroundColor = '#fffbeb';
    banner.style.color = '#92400e';
    banner.style.border = '1px solid #fcd34d';
  } else {
    banner.style.backgroundColor = '#f8fafc';
    banner.style.color = '#334155';
    banner.style.border = '1px solid #cbd5e1';
  }

  // Header row
  const headerRow = document.createElement('div');
  headerRow.style.cssText = 'display: flex; align-items: center; justify-content: space-between; font-weight: 700;';

  const titleSpan = document.createElement('div');
  titleSpan.style.cssText = 'display: flex; align-items: center; gap: 8px;';

  // Crisp SVG status icon
  const iconSvg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  iconSvg.setAttribute('viewBox', '0 0 24 24');
  iconSvg.setAttribute('width', '16');
  iconSvg.setAttribute('height', '16');
  iconSvg.setAttribute('fill', 'none');
  iconSvg.setAttribute('stroke', 'currentColor');
  iconSvg.setAttribute('stroke-width', '2');
  iconSvg.setAttribute('stroke-linecap', 'round');
  iconSvg.setAttribute('stroke-linejoin', 'round');

  if (isCritical) {
    iconSvg.innerHTML = '<polygon points="7.86 2 16.14 2 22 7.86 22 16.14 16.14 22 7.86 22 2 16.14 2 7.86 7.86 2"></polygon><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line>';
  } else {
    iconSvg.innerHTML = '<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"></path><line x1="12" y1="9" x2="12" y2="13"></line><line x1="12" y1="17" x2="12.01" y2="17"></line>';
  }

  const labelText = document.createElement('span');
  labelText.textContent = isCritical
    ? `SECURITY ALERT: Risk Score ${status.score}/100 [${status.classification.toUpperCase()}]`
    : `SUSPICIOUS ADVISORY: Risk Score ${status.score}/100 [${status.classification.toUpperCase()}]`;

  titleSpan.appendChild(iconSvg);
  titleSpan.appendChild(labelText);

  const originSpan = document.createElement('span');
  originSpan.style.cssText = 'font-size: 11px; font-weight: 600; opacity: 0.85; font-family: monospace;';
  if (status.geolocation && status.geolocation.country && status.geolocation.country !== 'Unknown') {
    originSpan.textContent = `Origin: ${status.geolocation.city}, ${status.geolocation.country}`;
  } else {
    originSpan.textContent = `Threat Shield Active`;
  }

  headerRow.appendChild(titleSpan);
  headerRow.appendChild(originSpan);
  banner.appendChild(headerRow);

  // Subtitle advice
  const advice = document.createElement('div');
  advice.style.cssText = 'font-size: 12px; line-height: 1.4;';
  advice.textContent = isCritical
    ? 'Critical threat indicators identified. Do not click links, download attachments, or disclose credentials/funds.'
    : 'Potential deception or spoofing patterns detected. Verify sender identity through an alternative channel.';
  banner.appendChild(advice);

  // Indicators preview
  if (status.flags && status.flags.length > 0) {
    const flagsList = document.createElement('div');
    flagsList.style.cssText = 'display: flex; flex-wrap: wrap; gap: 6px; margin-top: 4px;';

    status.flags.slice(0, 3).forEach(f => {
      const tag = document.createElement('span');
      tag.style.cssText = `
        font-size: 11px;
        font-weight: 600;
        padding: 2px 8px;
        border-radius: 4px;
        background: rgba(0,0,0,0.06);
      `;
      tag.textContent = `• ${f.detail || f.type || f}`;
      flagsList.appendChild(tag);
    });

    banner.appendChild(flagsList);
  }

  // Inject into active container
  const gmailContainer = document.querySelector('.a3s.aiL');
  const outlookContainer = document.querySelector('#Item\\.MessageUniqueBody') || document.querySelector('.ReadingPaneContainer');
  const targetContainer = gmailContainer || outlookContainer;

  if (targetContainer && targetContainer.parentElement) {
    targetContainer.parentElement.insertBefore(banner, targetContainer);
  }
}

// Communication bridge with Popup
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request.action === 'GET_THREAT_STATUS') {
    if (!currentThreatStatus) {
      scanEmail();
    }
    sendResponse(currentThreatStatus);
    return true;
  }
  if (request.action === 'FORCE_SCAN') {
    lastScannedId = null;
    const data = extractEmailData();
    chrome.runtime.sendMessage({ action: 'SCAN_EMAIL', data }, (response) => {
      if (response && response.result) {
        currentThreatStatus = response.result;
        injectBanner(currentThreatStatus);
        sendResponse(currentThreatStatus);
      } else {
        sendResponse(null);
      }
    });
    return true;
  }
});

// Debounced DOM Observer for SPA navigation in Gmail and Outlook
let debounceTimer = null;
const observer = new MutationObserver(() => {
  clearTimeout(debounceTimer);
  debounceTimer = setTimeout(() => {
    const hasEmailOpen = document.querySelector('.a3s.aiL') || document.querySelector('#Item\\.MessageUniqueBody');
    if (hasEmailOpen) {
      scanEmail();
    }
  }, 400);
});

observer.observe(document.body, { childList: true, subtree: true });

console.log('[CS] AI Email Threat Intelligence Content Script Active.');
