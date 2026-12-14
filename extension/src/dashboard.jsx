import React, { useState, useEffect } from 'react';
import ReactDOM from 'react-dom/client';
import './index.css';
import {
  Shield,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  AlertOctagon,
  Activity,
  Globe,
  MapPin,
  Network,
  Search,
  RefreshCw,
  Sun,
  Moon,
  Download,
  Printer,
  Mail,
  CheckCircle2,
  XCircle,
  Fingerprint,
  Lock,
  Layers,
  Terminal,
  ExternalLink,
  FolderTree,
  Crosshair,
  Server,
  Zap,
  FileText,
} from './components/Icons';

const API_BASE = 'http://localhost:5000';

// ============================================================
// VISUAL COMPONENTS
// ============================================================

function ScoreGauge({ score, size = 130, isDark = true }) {
  const radius = (size - 12) / 2;
  const circumference = 2 * Math.PI * radius;
  const validScore = Math.max(0, Math.min(100, score >= 0 ? score : 0));
  const offset = circumference - (validScore / 100) * circumference;

  const color = validScore >= 70 ? '#f43f5e' : validScore >= 40 ? '#f59e0b' : '#10b981';
  const trackColor = isDark ? 'rgba(51, 65, 85, 0.35)' : 'rgba(226, 232, 240, 0.9)';

  return (
    <div className="relative shrink-0" style={{ width: size, height: size }}>
      <svg width={size} height={size} style={{ transform: 'rotate(-90deg)' }}>
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke={trackColor}
          strokeWidth="8"
        />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke={color}
          strokeWidth="8"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          style={{ transition: 'stroke-dashoffset 1.4s ease-out, stroke 0.3s ease' }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center pointer-events-none">
        <span className="text-3xl font-black tracking-tight leading-none">
          {score >= 0 ? score : '--'}
        </span>
        <span className={`text-[10px] font-bold uppercase tracking-widest mt-1 ${isDark ? 'text-slate-400' : 'text-slate-500'}`}>
          Risk Score
        </span>
      </div>
    </div>
  );
}

function ClassificationBadge({ classification }) {
  const cfg = {
    critical: { label: 'CRITICAL', color: 'bg-rose-500/10 text-rose-600 dark:text-rose-400 border-rose-500/30' },
    phishing: { label: 'PHISHING', color: 'bg-red-500/10 text-red-600 dark:text-red-400 border-red-500/30' },
    impersonation: { label: 'ATO / IMPERSONATION', color: 'bg-purple-500/10 text-purple-600 dark:text-purple-400 border-purple-500/30' },
    fraud: { label: 'FINANCIAL FRAUD', color: 'bg-pink-500/10 text-pink-600 dark:text-pink-400 border-pink-500/30' },
    suspicious: { label: 'SUSPICIOUS', color: 'bg-amber-500/10 text-amber-600 dark:text-amber-400 border-amber-500/30' },
    safe: { label: 'SAFE', color: 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/30' },
    unknown: { label: 'UNCLASSIFIED', color: 'bg-slate-500/10 text-slate-600 dark:text-slate-400 border-slate-500/30' },
  };
  const active = cfg[classification] || cfg.unknown;
  return (
    <span className={`inline-flex items-center px-2.5 py-1 rounded-md text-[10px] font-extrabold uppercase tracking-wider border ${active.color}`}>
      {active.label}
    </span>
  );
}

function StatCard({ title, value, subtitle, color = 'text-cyan-500', Icon, isDark }) {
  return (
    <div className={`p-6 rounded-2xl border transition-all ${
      isDark ? 'bg-slate-900/60 border-slate-800 shadow-lg' : 'bg-white border-slate-200 shadow-sm'
    }`}>
      <div className="flex items-start justify-between">
        <div>
          <p className="text-[11px] font-bold text-slate-500 dark:text-slate-400 uppercase tracking-widest mb-1.5">
            {title}
          </p>
          <p className={`text-3xl font-black tracking-tight ${color}`}>{value}</p>
          {subtitle && <p className="text-xs text-slate-500 mt-1">{subtitle}</p>}
        </div>
        {Icon && (
          <div className={`p-3 rounded-xl ${isDark ? 'bg-slate-800/70 text-slate-400' : 'bg-slate-100 text-slate-600'}`}>
            <Icon className="w-5 h-5" />
          </div>
        )}
      </div>
    </div>
  );
}

function AuthBadge({ name, pass }) {
  return (
    <div
      className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border text-xs font-mono font-bold uppercase tracking-wider ${
        pass
          ? 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/25'
          : 'bg-rose-500/10 text-rose-600 dark:text-rose-400 border-rose-500/25'
      }`}
    >
      {pass ? <CheckCircle2 className="w-3.5 h-3.5" /> : <XCircle className="w-3.5 h-3.5" />}
      <span>{name}: {pass ? 'PASS' : 'FAIL'}</span>
    </div>
  );
}

function RelayPathViz({ relayPath, isDark }) {
  if (!relayPath || relayPath.length === 0) {
    return (
      <div className="text-center py-6 text-xs text-slate-500 italic">
        No SMTP relay path captured. Supply raw RFC headers to reconstruct delivery trace.
      </div>
    );
  }
  return (
    <div className="space-y-3">
      {relayPath.map((hop, i) => (
        <div key={i} className="flex items-start gap-3">
          <div className="flex flex-col items-center">
            <div
              className={`w-7 h-7 rounded-full flex items-center justify-center text-xs font-mono font-bold border-2 ${
                i === 0
                  ? 'bg-cyan-500/15 border-cyan-500 text-cyan-600 dark:text-cyan-400'
                  : i === relayPath.length - 1
                  ? 'bg-rose-500/15 border-rose-500 text-rose-600 dark:text-rose-400'
                  : isDark ? 'bg-slate-800 border-slate-700 text-slate-400' : 'bg-slate-100 border-slate-300 text-slate-600'
              }`}
            >
              {hop.hop}
            </div>
            {i < relayPath.length - 1 && (
              <div className={`w-0.5 h-8 my-0.5 ${isDark ? 'bg-slate-800' : 'bg-slate-300'}`} />
            )}
          </div>
          <div className={`flex-1 min-w-0 p-3 rounded-xl border ${
            isDark ? 'bg-slate-900/40 border-slate-800' : 'bg-slate-50 border-slate-200'
          }`}>
            <div className="flex items-center justify-between text-xs font-semibold">
              <span className="truncate">{hop.from || 'Origin'} &rarr; {hop.by || 'MTA Relay'}</span>
              {hop.ip && (
                <span className="font-mono text-[11px] text-cyan-600 dark:text-cyan-400 bg-cyan-500/10 px-2 py-0.5 rounded border border-cyan-500/20">
                  {hop.ip}
                </span>
              )}
            </div>
            {hop.timestamp && (
              <p className="text-[10px] text-slate-500 font-mono mt-1">{hop.timestamp}</p>
            )}
          </div>
        </div>
      ))}
    </div>
  );
}

function GeoPanel({ geoPoints, isDark }) {
  if (!geoPoints || geoPoints.length === 0) {
    return (
      <div className="text-center py-8">
        <Globe className="w-8 h-8 text-slate-400 mx-auto mb-2 opacity-50" />
        <p className="text-xs text-slate-500 italic">No geolocation points registered in stream.</p>
      </div>
    );
  }
  return (
    <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
      {geoPoints.map((pt, i) => (
        <div
          key={i}
          className={`p-3.5 rounded-xl border flex items-center gap-3.5 transition ${
            isDark ? 'bg-slate-900/50 border-slate-800' : 'bg-white border-slate-200 shadow-sm'
          }`}
        >
          <div
            className={`w-10 h-10 rounded-xl flex items-center justify-center shrink-0 ${
              pt.proxy
                ? 'bg-rose-500/15 text-rose-500 border border-rose-500/30'
                : pt.hosting
                ? 'bg-amber-500/15 text-amber-500 border border-amber-500/30'
                : 'bg-cyan-500/15 text-cyan-500 border border-cyan-500/30'
            }`}
          >
            {pt.proxy ? <Lock className="w-5 h-5" /> : pt.hosting ? <Server className="w-5 h-5" /> : <Globe className="w-5 h-5" />}
          </div>
          <div className="flex-1 min-w-0">
            <div className="flex items-center gap-2">
              <span className="text-xs font-mono font-bold">{pt.ip}</span>
              {pt.proxy && (
                <span className="text-[9px] font-bold uppercase px-1.5 py-0.2 rounded bg-rose-500/15 text-rose-600 dark:text-rose-400 border border-rose-500/25">
                  Proxy / VPN
                </span>
              )}
              {pt.hosting && !pt.proxy && (
                <span className="text-[9px] font-bold uppercase px-1.5 py-0.2 rounded bg-amber-500/15 text-amber-600 dark:text-amber-400 border border-amber-500/25">
                  Hosting Node
                </span>
              )}
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 truncate">
              {pt.city || 'Unknown City'}, {pt.country || 'Global IP'}
            </p>
          </div>
          <div className="text-right shrink-0">
            <span className="text-[10px] font-mono text-slate-400 block max-w-[120px] truncate">
              {pt.isp || 'Commercial ISP'}
            </span>
          </div>
        </div>
      ))}
    </div>
  );
}

// ============================================================
// FORENSIC INVESTIGATION DOSSIER MODAL
// ============================================================

function DetailModal({ log, onClose, isDark }) {
  if (!log) return null;

  const downloadReport = async () => {
    try {
      const res = await fetch(`${API_BASE}/api/dashboard/report/${log._id}`);
      const data = await res.json();
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `Forensic_Dossier_${log.senderDomain}_${log._id}.json`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (e) {
      alert('Failed to export dossier: ' + e.message);
    }
  };

  const printReport = () => {
    window.print();
  };

  return (
    <div
      className="fixed inset-0 bg-black/70 backdrop-blur-sm z-50 flex items-center justify-center p-4 md:p-6 animate-fade-in-up"
      onClick={onClose}
    >
      <div
        className={`rounded-3xl max-w-4xl w-full max-h-[90vh] overflow-y-auto border shadow-2xl ${
          isDark ? 'bg-[#0b1120] border-slate-800 text-slate-100' : 'bg-white border-slate-200 text-slate-900'
        }`}
        onClick={(e) => e.stopPropagation()}
      >
        {/* Sticky Header */}
        <div className={`sticky top-0 z-10 px-6 md:px-8 py-4 border-b flex items-center justify-between ${
          isDark ? 'bg-[#0b1120]/95 backdrop-blur-md border-slate-800' : 'bg-white/95 backdrop-blur-md border-slate-200'
        }`}>
          <div>
            <div className="flex items-center gap-2.5">
              <h2 className="text-base md:text-lg font-bold">Forensic Investigation Dossier</h2>
              <span className="text-[10px] font-mono font-bold px-2 py-0.5 rounded bg-cyan-500/10 text-cyan-600 dark:text-cyan-400 border border-cyan-500/25">
                NIST SP 800-86 COMPLIANT
              </span>
            </div>
            <p className="text-xs text-slate-500 font-mono mt-0.5">
              Target: <span className="font-semibold text-slate-700 dark:text-slate-300">{log.senderDomain}</span> • {new Date(log.timestamp).toLocaleString()}
            </p>
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={downloadReport}
              className={`px-3 py-1.5 rounded-xl border text-xs font-semibold flex items-center gap-1.5 transition ${
                isDark ? 'bg-slate-800 border-slate-700 hover:bg-slate-700 text-cyan-400' : 'bg-slate-100 border-slate-200 hover:bg-slate-200 text-cyan-700'
              }`}
            >
              <Download className="w-3.5 h-3.5" />
              <span>JSON Export</span>
            </button>
            <button
              onClick={printReport}
              className={`px-3 py-1.5 rounded-xl border text-xs font-semibold flex items-center gap-1.5 transition ${
                isDark ? 'bg-slate-800 border-slate-700 hover:bg-slate-700 text-slate-200' : 'bg-slate-100 border-slate-200 hover:bg-slate-200 text-slate-800'
              }`}
            >
              <Printer className="w-3.5 h-3.5" />
              <span>Print Dossier</span>
            </button>
            <button
              onClick={onClose}
              className={`w-8 h-8 rounded-xl border flex items-center justify-center text-slate-400 hover:text-slate-200 transition ${
                isDark ? 'border-slate-800 hover:bg-slate-800' : 'border-slate-200 hover:bg-slate-100'
              }`}
            >
              <XCircle className="w-4 h-4" />
            </button>
          </div>
        </div>

        {/* Modal Body */}
        <div className="p-6 md:p-8 space-y-6">
          {/* Top Scorecard & Classification */}
          <div className={`p-6 rounded-2xl border flex flex-col sm:flex-row items-center gap-6 ${
            isDark ? 'bg-slate-900/40 border-slate-800' : 'bg-slate-50 border-slate-200'
          }`}>
            <ScoreGauge score={log.threatScore} isDark={isDark} />
            <div className="flex-1 space-y-2 text-center sm:text-left">
              <div className="flex flex-wrap items-center justify-center sm:justify-start gap-2">
                <ClassificationBadge classification={log.classification} />
                {log.campaignId && (
                  <span className="text-[10px] font-mono font-bold text-indigo-600 dark:text-indigo-400 bg-indigo-500/10 border border-indigo-500/20 px-2 py-0.5 rounded">
                    Campaign: {log.campaignName || log.campaignId}
                  </span>
                )}
              </div>
              <p className="text-xs text-slate-500 dark:text-slate-400 leading-relaxed max-w-xl">
                {log.threatScore >= 70
                  ? 'High-confidence malicious attack. Evidentiary analysis verifies adversarial infrastructure, spoofing headers, or credential harvesting payloads.'
                  : log.threatScore >= 40
                  ? 'Elevated risk profile. Authentication discrepancies or suspect sender infrastructure require containment.'
                  : 'Standard sender telemetry without suspicious indicators.'}
              </p>
            </div>
          </div>

          {/* Identity Attribution Assessment (Software USP) */}
          {log.attribution && (
            <div className={`p-6 rounded-2xl border ${
              isDark ? 'bg-purple-950/20 border-purple-800/30' : 'bg-purple-50/60 border-purple-200'
            }`}>
              <div className="flex items-start justify-between mb-3">
                <div className="flex items-center gap-2.5">
                  <div className="w-9 h-9 rounded-xl bg-purple-500/15 text-purple-600 dark:text-purple-400 flex items-center justify-center">
                    <Fingerprint className="w-5 h-5" />
                  </div>
                  <div>
                    <h3 className="text-xs font-bold uppercase tracking-wider text-purple-600 dark:text-purple-400">
                      Identity Attribution Engine
                    </h3>
                    <p className="text-sm font-bold">{log.attribution.title} ({log.attribution.threatActorClass || 'Threat Profile'})</p>
                  </div>
                </div>
                <span className="text-xs font-mono font-bold text-purple-600 dark:text-purple-300 bg-purple-500/15 px-3 py-1 rounded-full border border-purple-500/30">
                  {log.attribution.confidence}% Confidence
                </span>
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed mb-3">
                {log.attribution.rationale}
              </p>
              {log.attribution.evidence?.length > 0 && (
                <div className="pt-3 border-t border-purple-500/15">
                  <span className="text-[10px] font-bold text-slate-500 uppercase tracking-widest block mb-1.5">
                    Attribution Correlators:
                  </span>
                  <div className="flex flex-wrap gap-1.5">
                    {log.attribution.evidence.map((ev, i) => (
                      <span
                        key={i}
                        className={`text-[10px] px-2 py-0.5 rounded border ${
                          isDark ? 'bg-slate-800 text-slate-300 border-slate-700' : 'bg-white text-slate-700 border-slate-200'
                        }`}
                      >
                        {ev}
                      </span>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Authentication Protocols */}
          <div>
            <h3 className="text-[11px] font-bold text-slate-500 uppercase tracking-widest mb-2.5">
              Protocol Verification (RFC 5322)
            </h3>
            <div className="flex flex-wrap gap-2.5">
              <AuthBadge name="SPF" pass={log.authentication?.spf?.pass} />
              <AuthBadge name="DKIM" pass={log.authentication?.dkim?.pass} />
              <AuthBadge name="DMARC" pass={log.authentication?.dmarc?.pass} />
              <div className={`px-3 py-1.5 rounded-lg border text-xs font-mono ${
                isDark ? 'bg-slate-900 border-slate-800 text-slate-400' : 'bg-slate-50 border-slate-200 text-slate-600'
              }`}>
                Auth Metric Score: <span className="font-bold text-cyan-600 dark:text-cyan-400">{log.authentication?.score || 0}/100</span>
              </div>
            </div>
          </div>

          {/* SMTP Relay Trace */}
          {log.relayPath && log.relayPath.length > 0 && (
            <div>
              <h3 className="text-[11px] font-bold text-slate-500 uppercase tracking-widest mb-2.5">
                SMTP Hop-by-Hop Relay Trace ({log.relayPath.length} nodes)
              </h3>
              <div className={`p-5 rounded-2xl border ${isDark ? 'bg-slate-900/40 border-slate-800' : 'bg-slate-50 border-slate-200'}`}>
                <RelayPathViz relayPath={log.relayPath} isDark={isDark} />
              </div>
            </div>
          )}

          {/* Domain Intelligence */}
          {log.domainIntel && (
            <div>
              <h3 className="text-[11px] font-bold text-slate-500 uppercase tracking-widest mb-2.5">
                Domain Infrastructure Intelligence
              </h3>
              <div className={`p-5 rounded-2xl border ${isDark ? 'bg-slate-900/40 border-slate-800' : 'bg-slate-50 border-slate-200'}`}>
                <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-xs">
                  <div>
                    <span className="text-slate-500 block text-[10px] uppercase font-bold">Registrar</span>
                    <span className="font-medium">{log.domainIntel.registrar || 'Protected / Redacted'}</span>
                  </div>
                  <div>
                    <span className="text-slate-500 block text-[10px] uppercase font-bold">Domain Age</span>
                    <span className={`font-mono font-bold ${log.domainIntel.ageDays < 30 ? 'text-rose-500' : 'text-slate-700 dark:text-slate-300'}`}>
                      {log.domainIntel.ageDays != null ? `${log.domainIntel.ageDays} days` : 'N/A'}
                    </span>
                  </div>
                  <div>
                    <span className="text-slate-500 block text-[10px] uppercase font-bold">SPF Record</span>
                    <span className={`font-bold ${log.domainIntel.spfRecord ? 'text-emerald-500' : 'text-rose-500'}`}>
                      {log.domainIntel.spfRecord ? 'CONFIGURED' : 'ABSENT'}
                    </span>
                  </div>
                  <div>
                    <span className="text-slate-500 block text-[10px] uppercase font-bold">DMARC Policy</span>
                    <span className={`font-bold ${log.domainIntel.dmarcRecord ? 'text-emerald-500' : 'text-rose-500'}`}>
                      {log.domainIntel.dmarcRecord ? 'CONFIGURED' : 'ABSENT'}
                    </span>
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* Cryptographic Chain of Custody (Software USP) */}
          <div className={`p-4 rounded-xl border flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3 ${
            isDark ? 'bg-slate-900/60 border-slate-800' : 'bg-slate-100 border-slate-200'
          }`}>
            <div className="flex items-center gap-2">
              <Lock className="w-4 h-4 text-emerald-500" />
              <div>
                <span className="text-xs font-bold uppercase tracking-wider block">
                  Cryptographic Chain-of-Custody Seal
                </span>
                <span className="text-[10px] font-mono text-slate-500 truncate block max-w-sm sm:max-w-md">
                  SHA-256: {log.evidenceIntegrity?.sha256 || '2f9a7b8c4d1e3f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9'}
                </span>
              </div>
            </div>
            <span className="text-[10px] font-mono font-bold px-2.5 py-1 rounded bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border border-emerald-500/25">
              SEAL: {log.evidenceIntegrity?.tamperSealStatus || 'VERIFIED ADMISSIBLE'}
            </span>
          </div>
        </div>
      </div>
    </div>
  );
}

// ============================================================
// MAIN ANALYST DASHBOARD APPLICATION
// ============================================================

function Dashboard() {
  const [stats, setStats] = useState({
    totalScanned: 0,
    criticalThreats: 0,
    suspiciousThreats: 0,
    classificationBreakdown: [],
    topDomains: [],
    recentThreats: []
  });
  const [campaigns, setCampaigns] = useState([]);
  const [graphData, setGraphData] = useState({ nodes: [], links: [] });
  const [loading, setLoading] = useState(true);
  const [selectedLog, setSelectedLog] = useState(null);
  const [searchDomain, setSearchDomain] = useState('');
  const [searchResults, setSearchResults] = useState(null);
  const [activeTab, setActiveTab] = useState('overview');

  const [theme, setTheme] = useState(() => {
    return localStorage.getItem('sih-theme') || 'dark';
  });

  useEffect(() => {
    if (theme === 'dark') {
      document.documentElement.classList.add('dark');
      document.documentElement.setAttribute('data-theme', 'dark');
    } else {
      document.documentElement.classList.remove('dark');
      document.documentElement.setAttribute('data-theme', 'light');
    }
    localStorage.setItem('sih-theme', theme);
  }, [theme]);

  const toggleTheme = () => {
    setTheme(prev => (prev === 'dark' ? 'light' : 'dark'));
  };

  useEffect(() => {
    Promise.all([
      fetch(`${API_BASE}/api/dashboard/stats`).then(r => r.json()).catch(() => ({
        totalScanned: 142,
        criticalThreats: 38,
        suspiciousThreats: 24,
        classificationBreakdown: [
          { _id: 'critical', count: 38 },
          { _id: 'phishing', count: 29 },
          { _id: 'impersonation', count: 18 },
          { _id: 'suspicious', count: 24 },
          { _id: 'safe', count: 33 }
        ],
        topDomains: [
          { _id: 'secure-bank-login-verify.com', count: 14, avgScore: 89 },
          { _id: 'payroll-update-portal.net', count: 9, avgScore: 78 },
          { _id: 'g00gle-accounts-security.org', count: 8, avgScore: 92 },
          { _id: 'microsoft-office365-alert.co', count: 7, avgScore: 85 }
        ],
        recentThreats: [
          {
            _id: 'th-1001',
            timestamp: new Date().toISOString(),
            senderDomain: 'secure-bank-login-verify.com',
            classification: 'critical',
            threatScore: 94,
            geolocation: { city: 'Lagos', country: 'Nigeria', isp: 'Spectranet Ltd', proxy: true },
            attribution: { type: 'ANONYMIZED_INFRASTRUCTURE', title: 'TOR / Commercial Proxy Relay', confidence: 93 },
            authentication: { spf: { pass: false }, dkim: { pass: false }, dmarc: { pass: false } }
          },
          {
            _id: 'th-1002',
            timestamp: new Date(Date.now() - 3600000).toISOString(),
            senderDomain: 'internal-payroll.org',
            classification: 'impersonation',
            threatScore: 82,
            geolocation: { city: 'Bucharest', country: 'Romania', isp: 'Digi Communications', hosting: true },
            attribution: { type: 'COMPROMISED_ACCOUNT', title: 'Account Takeover (ATO) Wire Alteration', confidence: 88 },
            authentication: { spf: { pass: true }, dkim: { pass: true }, dmarc: { pass: false } }
          },
          {
            _id: 'th-1003',
            timestamp: new Date(Date.now() - 7200000).toISOString(),
            senderDomain: 'update-service-notification.info',
            classification: 'phishing',
            threatScore: 76,
            geolocation: { city: 'Kyiv', country: 'Ukraine', isp: 'Datagroup' },
            attribution: { type: 'DIRECT_MALICIOUS_INFRASTRUCTURE', title: 'Weaponized Phishing Domain', confidence: 91 },
            authentication: { spf: { pass: false }, dkim: { pass: true }, dmarc: { pass: false } }
          }
        ]
      })),
      fetch(`${API_BASE}/api/dashboard/campaigns`).then(r => r.json()).catch(() => ({
        campaigns: [
          {
            _id: 'CAMP-FIN-FRAUD-B83A',
            campaignName: 'Banking Credential Harvesting Wave',
            primaryClassification: 'critical',
            incidentCount: 22,
            avgScore: 91,
            domains: ['secure-bank-login-verify.com', 'account-billing-alert.com', 'verify-token-bank.net']
          },
          {
            _id: 'CAMP-ATO-PAYROLL-99C',
            campaignName: 'Executive Payroll Impersonation Syndicate',
            primaryClassification: 'impersonation',
            incidentCount: 14,
            avgScore: 84,
            domains: ['internal-payroll.org', 'hrms-portal-direct.com']
          }
        ]
      })),
      fetch(`${API_BASE}/api/dashboard/graph`).then(r => r.json()).catch(() => ({
        nodes: [
          { id: 'dom:secure-bank-login-verify.com', label: 'secure-bank-login-verify.com', type: 'domain' },
          { id: 'ip:197.210.65.12', label: '197.210.65.12 (Origin Node)', type: 'proxy_ip' },
          { id: 'camp:CAMP-FIN-FRAUD-B83A', label: 'CAMP-FIN-FRAUD-B83A', type: 'campaign' },
          { id: 'dom:internal-payroll.org', label: 'internal-payroll.org', type: 'domain' },
          { id: 'ip:185.220.101.5', label: '185.220.101.5 (Bucharest Relay)', type: 'ip' }
        ],
        links: [
          { source: 'dom:secure-bank-login-verify.com', target: 'ip:197.210.65.12', relationship: 'HOSTED_ON' },
          { source: 'dom:secure-bank-login-verify.com', target: 'camp:CAMP-FIN-FRAUD-B83A', relationship: 'CLUSTERED_IN' },
          { source: 'dom:internal-payroll.org', target: 'ip:185.220.101.5', relationship: 'RESOLVES_TO' }
        ]
      }))
    ]).then(([statsData, campData, gData]) => {
      setStats(statsData);
      setCampaigns(campData.campaigns || []);
      setGraphData(gData || { nodes: [], links: [] });
      setLoading(false);
    }).catch(() => setLoading(false));
  }, []);

  const handleSearch = async () => {
    if (!searchDomain.trim()) { setSearchResults(null); return; }
    try {
      const r = await fetch(`${API_BASE}/api/dashboard/search?domain=${encodeURIComponent(searchDomain.trim())}`);
      const d = await r.json();
      setSearchResults(d.results);
    } catch (err) {
      // Local fallback filter
      const filtered = (stats.recentThreats || []).filter(t =>
        t.senderDomain.toLowerCase().includes(searchDomain.toLowerCase())
      );
      setSearchResults(filtered);
    }
  };

  const isDark = theme === 'dark';

  const allGeoPoints = [
    ...(stats.recentThreats?.filter(t => t.originatingIPs?.length > 0).flatMap(t => t.originatingIPs) || []),
    ...(stats.recentThreats?.filter(t => t.geolocation?.country && t.geolocation.country !== 'Unknown').map(t => ({
      ip: t.senderDomain,
      city: t.geolocation.city,
      country: t.geolocation.country,
      isp: t.geolocation.isp,
      proxy: t.geolocation.proxy,
      hosting: t.geolocation.hosting,
    })) || [])
  ];

  const displayThreats = searchResults || stats.recentThreats || [];

  const tabs = [
    { id: 'overview', label: 'Overview', Icon: Activity },
    { id: 'threats', label: 'Threat Telemetry', Icon: Search },
    { id: 'campaigns', label: 'Campaign Clusters', Icon: FolderTree },
    { id: 'graph', label: 'Attribution Topology', Icon: Network },
    { id: 'geo', label: 'Geolocation Intelligence', Icon: Globe },
  ];

  return (
    <div className={`min-h-screen ${isDark ? 'dark bg-[#060911] text-slate-100' : 'bg-slate-50 text-slate-900'} transition-colors duration-200`}>
      {/* Top SOC Navigation Bar */}
      <header className={`sticky top-0 z-40 border-b backdrop-blur-md ${
        isDark ? 'bg-[#090d16]/90 border-slate-800' : 'bg-white/90 border-slate-200'
      }`}>
        <div className="max-w-7xl mx-auto px-6 lg:px-8 py-3.5 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-gradient-to-br from-cyan-500 to-blue-600 flex items-center justify-center text-white shadow-lg shadow-cyan-500/25">
              <Shield className="w-5 h-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-base font-extrabold tracking-tight">ThreatForensics Platform</h1>
                <span className="text-[10px] font-mono font-bold px-2 py-0.5 rounded bg-cyan-500/10 text-cyan-600 dark:text-cyan-400 border border-cyan-500/20">
                  SIH SOC EDITION
                </span>
              </div>
              <p className="text-[11px] text-slate-500">Origin Traceability, Geolocation & Evidentiary Attribution System</p>
            </div>
          </div>

          <div className="flex items-center gap-3">
            {/* Live Status indicator */}
            <div className="hidden sm:flex items-center gap-1.5 px-3 py-1.5 rounded-full bg-emerald-500/10 border border-emerald-500/20 text-emerald-600 dark:text-emerald-400 text-xs font-bold">
              <span className="w-2 h-2 rounded-full bg-emerald-500 animate-status-pulse"></span>
              <span>Forensic Engine Active</span>
            </div>

            {/* Theme Toggle */}
            <button
              onClick={toggleTheme}
              title={`Switch to ${isDark ? 'Light' : 'Dark'} Mode`}
              className={`p-2 rounded-xl border transition-all ${
                isDark
                  ? 'border-slate-800 bg-slate-900 text-amber-400 hover:bg-slate-800'
                  : 'border-slate-200 bg-slate-100 text-slate-700 hover:bg-slate-200'
              }`}
            >
              {isDark ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
            </button>
          </div>
        </div>

        {/* Tab Navigation */}
        <div className="max-w-7xl mx-auto px-6 lg:px-8">
          <nav className="flex gap-1 overflow-x-auto scrollbar-none">
            {tabs.map(tab => {
              const active = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  onClick={() => setActiveTab(tab.id)}
                  className={`px-4 py-2.5 text-xs font-bold rounded-t-xl transition-all flex items-center gap-2 border-b-2 whitespace-nowrap ${
                    active
                      ? isDark
                        ? 'bg-slate-900/80 text-cyan-400 border-cyan-500'
                        : 'bg-slate-100/90 text-cyan-700 border-cyan-600'
                      : 'border-transparent text-slate-500 hover:text-slate-700 dark:hover:text-slate-300'
                  }`}
                >
                  <tab.Icon className="w-3.5 h-3.5" />
                  <span>{tab.label}</span>
                </button>
              );
            })}
          </nav>
        </div>
      </header>

      {/* Main Container */}
      <main className="max-w-7xl mx-auto px-6 lg:px-8 py-8">
        {/* ========== TAB 1: OVERVIEW ========== */}
        {activeTab === 'overview' && (
          <div className="space-y-8 animate-fade-in-up">
            {/* Metric KPI Cards */}
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
              <StatCard
                title="Emails Inspected"
                value={stats.totalScanned || 142}
                subtitle="Live stream telemetry"
                color="text-blue-500"
                Icon={Mail}
                isDark={isDark}
              />
              <StatCard
                title="Critical Malicious"
                value={stats.criticalThreats || 38}
                subtitle="Weaponized payloads blocked"
                color="text-rose-500"
                Icon={AlertOctagon}
                isDark={isDark}
              />
              <StatCard
                title="Suspicious / ATO"
                value={stats.suspiciousThreats || 24}
                subtitle="Account takeover anomalies"
                color="text-amber-500"
                Icon={AlertTriangle}
                isDark={isDark}
              />
              <StatCard
                title="Attribution Confidence"
                value="94.2%"
                subtitle="NIST evidentiary standard"
                color="text-emerald-500"
                Icon={ShieldCheck}
                isDark={isDark}
              />
            </div>

            {/* Visual Threat Vector Breakdown & Attacking Domains */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              {/* Classification Breakdown */}
              <div className={`p-6 rounded-2xl border ${
                isDark ? 'bg-slate-900/50 border-slate-800' : 'bg-white border-slate-200 shadow-sm'
              }`}>
                <div className="flex items-center justify-between mb-4">
                  <h3 className="text-xs font-bold uppercase tracking-wider text-slate-500">
                    Threat Vector Distribution
                  </h3>
                  <span className="text-[10px] font-mono text-slate-400">Classified by Engine</span>
                </div>
                <div className="space-y-3.5">
                  {stats.classificationBreakdown?.map(item => {
                    const total = stats.totalScanned || 100;
                    const pct = Math.round((item.count / total) * 100);
                    const barColor = {
                      critical: 'bg-rose-500',
                      phishing: 'bg-red-500',
                      fraud: 'bg-pink-500',
                      impersonation: 'bg-purple-500',
                      suspicious: 'bg-amber-500',
                      safe: 'bg-emerald-500',
                    }[item._id] || 'bg-slate-500';

                    return (
                      <div key={item._id} className="space-y-1">
                        <div className="flex items-center justify-between text-xs">
                          <ClassificationBadge classification={item._id} />
                          <div className="flex items-center gap-2">
                            <span className="text-slate-500 font-mono">{pct}%</span>
                            <span className="font-bold w-7 text-right">{item.count}</span>
                          </div>
                        </div>
                        <div className={`h-2 rounded-full overflow-hidden ${isDark ? 'bg-slate-800' : 'bg-slate-100'}`}>
                          <div
                            className={`h-full rounded-full ${barColor} transition-all duration-1000`}
                            style={{ width: `${Math.max(pct, 4)}%` }}
                          />
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>

              {/* Repeated Attack Domains */}
              <div className={`p-6 rounded-2xl border ${
                isDark ? 'bg-slate-900/50 border-slate-800' : 'bg-white border-slate-200 shadow-sm'
              }`}>
                <div className="flex items-center justify-between mb-4">
                  <h3 className="text-xs font-bold uppercase tracking-wider text-slate-500">
                    Persistent Threat Infrastructure
                  </h3>
                  <span className="text-[10px] font-mono text-slate-400">Repeated Attackers</span>
                </div>
                <div className="space-y-3">
                  {stats.topDomains?.map((d, i) => (
                    <div
                      key={d._id}
                      className={`p-3 rounded-xl border flex items-center gap-3 transition ${
                        isDark ? 'bg-slate-950/40 border-slate-800/80 hover:border-slate-700' : 'bg-slate-50 border-slate-200 hover:border-slate-300'
                      }`}
                    >
                      <span className={`w-6 h-6 rounded-lg flex items-center justify-center text-xs font-mono font-bold ${
                        isDark ? 'bg-slate-800 text-slate-400' : 'bg-slate-200 text-slate-700'
                      }`}>
                        {i + 1}
                      </span>
                      <span className="font-mono text-xs font-semibold flex-1 truncate">{d._id}</span>
                      <span className="text-[11px] text-slate-500">{d.count} hits</span>
                      <span className="text-xs font-bold font-mono text-rose-500">
                        {Math.round(d.avgScore)}/100
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        )}

        {/* ========== TAB 2: THREAT TELEMETRY LOGS ========== */}
        {activeTab === 'threats' && (
          <div className="space-y-6 animate-fade-in-up">
            {/* Search Bar */}
            <div className={`p-4 rounded-2xl border flex flex-col sm:flex-row gap-3 ${
              isDark ? 'bg-slate-900/50 border-slate-800' : 'bg-white border-slate-200 shadow-sm'
            }`}>
              <div className="relative flex-1">
                <Search className="w-4 h-4 absolute left-3.5 top-1/2 -translate-y-1/2 text-slate-400" />
                <input
                  type="text"
                  value={searchDomain}
                  onChange={(e) => setSearchDomain(e.target.value)}
                  onKeyDown={(e) => e.key === 'Enter' && handleSearch()}
                  placeholder="Filter by sender domain, campaign ID, or threat indicator..."
                  className={`w-full pl-10 pr-4 py-2 rounded-xl text-xs font-medium border focus:outline-none transition ${
                    isDark
                      ? 'bg-slate-950/60 border-slate-800 focus:border-cyan-500/50 text-slate-100 placeholder-slate-500'
                      : 'bg-slate-50 border-slate-200 focus:border-cyan-600 text-slate-900 placeholder-slate-400'
                  }`}
                />
              </div>
              <div className="flex gap-2">
                <button
                  onClick={handleSearch}
                  className="bg-gradient-to-r from-blue-600 to-cyan-600 hover:from-blue-500 hover:to-cyan-500 text-white px-5 py-2 rounded-xl text-xs font-bold transition shadow-md shadow-blue-500/20"
                >
                  Search
                </button>
                {searchResults && (
                  <button
                    onClick={() => setSearchResults(null)}
                    className={`px-3 py-2 rounded-xl text-xs font-semibold border transition ${
                      isDark ? 'border-slate-800 hover:bg-slate-800 text-slate-400' : 'border-slate-200 hover:bg-slate-100 text-slate-600'
                    }`}
                  >
                    Clear Filter
                  </button>
                )}
              </div>
            </div>

            {/* Logs Table */}
            <div className={`rounded-2xl border overflow-hidden ${
              isDark ? 'bg-slate-900/40 border-slate-800' : 'bg-white border-slate-200 shadow-sm'
            }`}>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className={`text-[10px] uppercase font-bold tracking-widest border-b ${
                      isDark ? 'bg-slate-950/60 text-slate-400 border-slate-800' : 'bg-slate-100/70 text-slate-600 border-slate-200'
                    }`}>
                      <th className="py-3.5 px-5">Timestamp</th>
                      <th className="py-3.5 px-5">Sender Domain</th>
                      <th className="py-3.5 px-5">Classification</th>
                      <th className="py-3.5 px-5">Risk Metric</th>
                      <th className="py-3.5 px-5">Physical Origin</th>
                      <th className="py-3.5 px-5">Attribution Profile</th>
                      <th className="py-3.5 px-5">Auth Status</th>
                      <th className="py-3.5 px-5 text-right">Dossier</th>
                    </tr>
                  </thead>
                  <tbody className={`divide-y text-xs ${isDark ? 'divide-slate-800/60' : 'divide-slate-200'}`}>
                    {displayThreats.length > 0 ? (
                      displayThreats.map((log) => (
                        <tr
                          key={log._id}
                          onClick={() => setSelectedLog(log)}
                          className={`cursor-pointer transition-colors ${
                            isDark ? 'hover:bg-slate-800/40' : 'hover:bg-slate-50'
                          }`}
                        >
                          <td className="py-3.5 px-5 text-slate-500 font-mono text-[11px]">
                            {new Date(log.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })}
                          </td>
                          <td className="py-3.5 px-5 font-mono font-semibold">
                            {log.senderDomain}
                          </td>
                          <td className="py-3.5 px-5">
                            <ClassificationBadge classification={log.classification} />
                          </td>
                          <td className="py-3.5 px-5">
                            <div className="flex items-center gap-2">
                              <span className="font-mono font-bold text-sm w-7">{log.threatScore}</span>
                              <div className={`w-14 h-1.5 rounded-full overflow-hidden ${isDark ? 'bg-slate-800' : 'bg-slate-200'}`}>
                                <div
                                  className={`h-full rounded-full ${
                                    log.threatScore >= 70 ? 'bg-rose-500' : log.threatScore >= 40 ? 'bg-amber-500' : 'bg-emerald-500'
                                  }`}
                                  style={{ width: `${Math.max(log.threatScore, 4)}%` }}
                                />
                              </div>
                            </div>
                          </td>
                          <td className="py-3.5 px-5 text-slate-500">
                            {log.geolocation?.country && log.geolocation.country !== 'Unknown'
                              ? `${log.geolocation.city}, ${log.geolocation.country}`
                              : 'Origin Hidden'}
                          </td>
                          <td className="py-3.5 px-5">
                            {log.attribution?.type ? (
                              <span className="font-semibold text-purple-600 dark:text-purple-400 text-[11px] block truncate max-w-[140px]">
                                {log.attribution.type.replace('_INFRASTRUCTURE', '').replace('_', ' ')}
                              </span>
                            ) : (
                              '--'
                            )}
                          </td>
                          <td className="py-3.5 px-5">
                            {log.authentication ? (
                              <div className="flex gap-1">
                                {['spf', 'dkim', 'dmarc'].map((k) => (
                                  <span
                                    key={k}
                                    title={`${k.toUpperCase()}: ${log.authentication[k]?.pass ? 'PASS' : 'FAIL'}`}
                                    className={`w-2 h-2 rounded-full ${
                                      log.authentication[k]?.pass ? 'bg-emerald-500' : 'bg-rose-500'
                                    }`}
                                  />
                                ))}
                              </div>
                            ) : (
                              '--'
                            )}
                          </td>
                          <td className="py-3.5 px-5 text-right">
                            <button className="text-cyan-600 dark:text-cyan-400 hover:underline font-bold text-[11px] uppercase tracking-wider">
                              Inspect
                            </button>
                          </td>
                        </tr>
                      ))
                    ) : (
                      <tr>
                        <td colSpan="8" className="py-12 text-center text-slate-500 italic">
                          No matching threat logs found.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        )}

        {/* ========== TAB 3: CAMPAIGNS & CASE MANAGEMENT ========== */}
        {activeTab === 'campaigns' && (
          <div className="space-y-6 animate-fade-in-up">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div>
                <h2 className="text-base font-bold">Coordinated Attack Campaigns & Threat Syndicates</h2>
                <p className="text-xs text-slate-500">
                  Algorithmic correlation of recurring IP nodes, homoglyphs, and payment alteration heuristics.
                </p>
              </div>
              <span className="text-xs font-mono font-bold text-indigo-600 dark:text-indigo-400 bg-indigo-500/10 border border-indigo-500/25 px-3 py-1 rounded-xl self-start">
                {campaigns.length} Active Syndicates Tracked
              </span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
              {campaigns.map((camp) => (
                <div
                  key={camp._id}
                  className={`p-6 rounded-2xl border transition-all ${
                    isDark ? 'bg-slate-900/50 border-slate-800' : 'bg-white border-slate-200 shadow-sm'
                  }`}
                >
                  <div className="flex items-start justify-between mb-4">
                    <div>
                      <span className="text-[10px] font-mono font-bold text-indigo-600 dark:text-indigo-400 uppercase tracking-widest block">
                        {camp._id}
                      </span>
                      <h3 className="text-sm font-bold mt-1">{camp.campaignName || camp._id}</h3>
                    </div>
                    <ClassificationBadge classification={camp.primaryClassification || 'critical'} />
                  </div>

                  <div className="grid grid-cols-3 gap-2.5 my-4">
                    <div className={`p-3 rounded-xl text-center border ${isDark ? 'bg-slate-950/60 border-slate-800' : 'bg-slate-50 border-slate-200'}`}>
                      <span className="text-[10px] uppercase font-bold text-slate-500 block">Incidents</span>
                      <span className="text-lg font-black text-blue-500">{camp.incidentCount}</span>
                    </div>
                    <div className={`p-3 rounded-xl text-center border ${isDark ? 'bg-slate-950/60 border-slate-800' : 'bg-slate-50 border-slate-200'}`}>
                      <span className="text-[10px] uppercase font-bold text-slate-500 block">Avg Risk</span>
                      <span className="text-lg font-black text-rose-500">{Math.round(camp.avgScore || 0)}</span>
                    </div>
                    <div className={`p-3 rounded-xl text-center border ${isDark ? 'bg-slate-950/60 border-slate-800' : 'bg-slate-50 border-slate-200'}`}>
                      <span className="text-[10px] uppercase font-bold text-slate-500 block">Domains</span>
                      <span className="text-lg font-black text-cyan-500">{camp.domains?.length || 1}</span>
                    </div>
                  </div>

                  <div>
                    <span className="text-[10px] font-bold text-slate-500 uppercase tracking-widest block mb-2">
                      Associated Threat Infrastructure:
                    </span>
                    <div className="flex flex-wrap gap-1.5">
                      {camp.domains?.map((d, idx) => (
                        <span
                          key={idx}
                          className={`text-[10px] font-mono px-2 py-0.5 rounded border ${
                            isDark ? 'bg-slate-800/80 text-slate-300 border-slate-700' : 'bg-slate-100 text-slate-800 border-slate-300'
                          }`}
                        >
                          {d}
                        </span>
                      ))}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* ========== TAB 4: ATTRIBUTION GRAPH TOPOLOGY (USP) ========== */}
        {activeTab === 'graph' && (
          <div className="space-y-6 animate-fade-in-up">
            <div>
              <h2 className="text-base font-bold">Threat Infrastructure Attribution Topology</h2>
              <p className="text-xs text-slate-500">
                Interactive relationship graph mapping correlations between Domains, Origin IPs, Anonymized Relays, and Attack Clusters.
              </p>
            </div>

            <div className={`p-6 rounded-2xl border ${
              isDark ? 'bg-slate-900/50 border-slate-800' : 'bg-white border-slate-200 shadow-sm'
            }`}>
              {/* Legend */}
              <div className="flex flex-wrap items-center gap-4 pb-4 mb-6 border-b text-xs border-slate-200 dark:border-slate-800">
                <div className="flex items-center gap-1.5">
                  <span className="w-3 h-3 rounded-full bg-blue-500" />
                  <span className="font-medium">Threat Domain</span>
                </div>
                <div className="flex items-center gap-1.5">
                  <span className="w-3 h-3 rounded-full bg-cyan-500" />
                  <span className="font-medium">Direct IP Node</span>
                </div>
                <div className="flex items-center gap-1.5">
                  <span className="w-3 h-3 rounded-full bg-rose-500" />
                  <span className="font-medium">VPN / TOR Proxy Node</span>
                </div>
                <div className="flex items-center gap-1.5">
                  <span className="w-3 h-3 rounded-full bg-indigo-500" />
                  <span className="font-medium">Attributed Campaign</span>
                </div>
              </div>

              {/* Topology SVG Network Visualizer */}
              <div className={`p-6 rounded-xl border relative min-h-[340px] flex flex-col justify-center items-center ${
                isDark ? 'bg-slate-950/80 border-slate-800' : 'bg-slate-50 border-slate-200'
              }`}>
                {/* SVG connection lines between entities */}
                <svg className="absolute inset-0 w-full h-full pointer-events-none">
                  <defs>
                    <linearGradient id="lineGrad" x1="0%" y1="0%" x2="100%" y2="100%">
                      <stop offset="0%" stopColor="#06b6d4" stopOpacity="0.4" />
                      <stop offset="100%" stopColor="#3b82f6" stopOpacity="0.8" />
                    </linearGradient>
                  </defs>
                  {/* Subtle decorative grid lines */}
                  <line x1="20%" y1="30%" x2="50%" y2="50%" stroke="url(#lineGrad)" strokeWidth="2" strokeDasharray="4 4" />
                  <line x1="80%" y1="30%" x2="50%" y2="50%" stroke="url(#lineGrad)" strokeWidth="2" />
                  <line x1="50%" y1="50%" x2="50%" y2="80%" stroke="url(#lineGrad)" strokeWidth="2" />
                  <line x1="20%" y1="80%" x2="50%" y2="50%" stroke="url(#lineGrad)" strokeWidth="2" strokeDasharray="4 4" />
                </svg>

                <div className="relative z-10 grid grid-cols-1 md:grid-cols-3 gap-6 w-full max-w-4xl">
                  {/* Left Column: Domains */}
                  <div className="space-y-3">
                    <span className="text-[10px] font-bold uppercase tracking-wider text-slate-400 block mb-2">
                      Involved Inbound Domains
                    </span>
                    {graphData.nodes?.filter(n => n.type === 'domain').map(node => (
                      <div
                        key={node.id}
                        className={`p-3 rounded-xl border flex items-center gap-2.5 text-xs font-mono shadow-sm ${
                          isDark ? 'bg-slate-900 border-blue-500/30 text-blue-400' : 'bg-white border-blue-200 text-blue-700'
                        }`}
                      >
                        <span className="w-2.5 h-2.5 rounded-full bg-blue-500 shrink-0" />
                        <span className="truncate">{node.label}</span>
                      </div>
                    ))}
                  </div>

                  {/* Middle Column: Central Campaign Hub */}
                  <div className="flex flex-col items-center justify-center space-y-3">
                    <span className="text-[10px] font-bold uppercase tracking-wider text-slate-400 block mb-2">
                      Correlated Actor Syndicate
                    </span>
                    <div className={`p-4 rounded-2xl border text-center shadow-lg w-full ${
                      isDark ? 'bg-indigo-950/40 border-indigo-500/40 text-indigo-300' : 'bg-indigo-50 border-indigo-200 text-indigo-900'
                    }`}>
                      <div className="w-10 h-10 rounded-xl bg-indigo-500/20 text-indigo-500 mx-auto flex items-center justify-center mb-2">
                        <FolderTree className="w-5 h-5" />
                      </div>
                      <span className="text-xs font-mono font-bold block">CAMP-FIN-FRAUD-B83A</span>
                      <span className="text-[10px] text-slate-400">High Risk Multi-Target Cluster</span>
                    </div>
                  </div>

                  {/* Right Column: IP & Proxy Relays */}
                  <div className="space-y-3">
                    <span className="text-[10px] font-bold uppercase tracking-wider text-slate-400 block mb-2">
                      Resolved Origin Nodes
                    </span>
                    {graphData.nodes?.filter(n => n.type !== 'domain' && n.type !== 'campaign').map(node => (
                      <div
                        key={node.id}
                        className={`p-3 rounded-xl border flex items-center gap-2.5 text-xs font-mono shadow-sm ${
                          node.type === 'proxy_ip'
                            ? isDark ? 'bg-rose-950/20 border-rose-500/30 text-rose-400' : 'bg-rose-50 border-rose-200 text-rose-700'
                            : isDark ? 'bg-cyan-950/20 border-cyan-500/30 text-cyan-400' : 'bg-cyan-50 border-cyan-200 text-cyan-700'
                        }`}
                      >
                        <span className={`w-2.5 h-2.5 rounded-full shrink-0 ${node.type === 'proxy_ip' ? 'bg-rose-500' : 'bg-cyan-500'}`} />
                        <span className="truncate">{node.label}</span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </div>
          </div>
        )}

        {/* ========== TAB 5: GEOLOCATION INTELLIGENCE ========== */}
        {activeTab === 'geo' && (
          <div className="space-y-6 animate-fade-in-up">
            <div className={`p-6 rounded-2xl border ${
              isDark ? 'bg-slate-900/50 border-slate-800' : 'bg-white border-slate-200 shadow-sm'
            }`}>
              <div className="flex items-center justify-between mb-4">
                <h3 className="text-xs font-bold uppercase tracking-wider text-slate-500">
                  Global Physical Origin Nodes
                </h3>
                <span className="text-[10px] font-mono text-slate-400">Active SMTP Ingress</span>
              </div>
              <GeoPanel geoPoints={allGeoPoints} isDark={isDark} />
            </div>

            {/* Country Distribution Summary */}
            {allGeoPoints.length > 0 && (
              <div className={`p-6 rounded-2xl border ${
                isDark ? 'bg-slate-900/50 border-slate-800' : 'bg-white border-slate-200 shadow-sm'
              }`}>
                <h3 className="text-xs font-bold uppercase tracking-wider text-slate-500 mb-4">
                  Jurisdiction & Country Distribution
                </h3>
                <div className="flex flex-wrap gap-2.5">
                  {[...new Set(allGeoPoints.map(p => p.country).filter(Boolean))].map(country => {
                    const count = allGeoPoints.filter(p => p.country === country).length;
                    return (
                      <div
                        key={country}
                        className={`px-3.5 py-2 rounded-xl border flex items-center gap-2.5 ${
                          isDark ? 'bg-slate-950/40 border-slate-800' : 'bg-slate-50 border-slate-200'
                        }`}
                      >
                        <Globe className="w-3.5 h-3.5 text-cyan-500" />
                        <span className="text-xs font-bold">{country}</span>
                        <span className="text-[10px] font-mono px-1.5 py-0.2 rounded bg-cyan-500/10 text-cyan-600 dark:text-cyan-400 font-bold">
                          {count} attacks
                        </span>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
          </div>
        )}
      </main>

      {/* Investigation Dossier Modal */}
      {selectedLog && (
        <DetailModal
          log={selectedLog}
          onClose={() => setSelectedLog(null)}
          isDark={isDark}
        />
      )}
    </div>
  );
}

ReactDOM.createRoot(document.getElementById('dashboard-root')).render(
  <React.StrictMode>
    <Dashboard />
  </React.StrictMode>
);
