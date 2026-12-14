import React, { useState, useEffect } from 'react';
import {
  Shield,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  AlertOctagon,
  Activity,
  MapPin,
  Fingerprint,
  RefreshCw,
  Sun,
  Moon,
  ExternalLink,
  CheckCircle2,
  XCircle,
  Mail,
  Zap,
} from './components/Icons';

function ScoreGauge({ score, size = 96, isDark = true }) {
  const radius = (size - 10) / 2;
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
          strokeWidth="7"
        />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke={color}
          strokeWidth="7"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          style={{ transition: 'stroke-dashoffset 1s ease-out, stroke 0.3s ease' }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="text-2xl font-black tracking-tight leading-none">
          {score >= 0 ? score : '--'}
        </span>
        <span className={`text-[9px] font-bold uppercase tracking-wider mt-0.5 ${
          isDark ? 'text-slate-400' : 'text-slate-500'
        }`}>
          Risk
        </span>
      </div>
    </div>
  );
}

function App() {
  const [threatData, setThreatData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [scanning, setScanning] = useState(false);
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

  const fetchStatus = () => {
    if (typeof chrome !== 'undefined' && chrome.tabs) {
      chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
        if (tabs[0]) {
          chrome.tabs.sendMessage(tabs[0].id, { action: "GET_THREAT_STATUS" }, (response) => {
            if (chrome.runtime.lastError) {
              setThreatData(null);
            } else if (response) {
              setThreatData(response);
            }
            setLoading(false);
          });
        } else {
          setLoading(false);
        }
      });
    } else {
      // Dev simulation state
      setThreatData({
        classification: 'critical',
        score: 82,
        flags: [
          { type: 'NLP_PHISHING_LANGUAGE', severity: 'high', detail: 'Urgent credential solicitation language detected' },
          { type: 'TYPOSQUATTING_SUSPECTED', severity: 'critical', detail: 'Target domain "go0gle.com" impersonates protected brand' },
          { type: 'SPF_FAIL', severity: 'high', detail: 'SPF sender verification rejected by receiving MTA' },
          { type: 'BEC_CREDENTIAL_HARVEST', severity: 'critical', detail: 'Synthetic account takeover / payment alteration signature' }
        ],
        geolocation: { country: 'Nigeria', city: 'Lagos', isp: 'MainOne Cable' },
        attribution: {
          type: 'ANONYMIZED_INFRASTRUCTURE',
          title: 'Suspicious Relay Node via Proxy Infrastructure',
          confidence: 89
        },
        authentication: { spf: { pass: false }, dkim: { pass: true }, dmarc: { pass: false } }
      });
      setLoading(false);
    }
  };

  useEffect(() => { fetchStatus(); }, []);

  const triggerScan = () => {
    setScanning(true);
    if (typeof chrome !== 'undefined' && chrome.tabs) {
      chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
        if (tabs[0]) {
          chrome.tabs.sendMessage(tabs[0].id, { action: "FORCE_SCAN" }, (response) => {
            if (response) setThreatData(response);
            setScanning(false);
          });
        }
      });
    } else {
      setTimeout(() => { fetchStatus(); setScanning(false); }, 1200);
    }
  };

  const openDashboard = () => {
    if (typeof chrome !== 'undefined' && chrome.tabs) {
      chrome.tabs.create({ url: chrome.runtime.getURL("dashboard.html") });
    } else {
      window.open("/dashboard.html", "_blank");
    }
  };

  const classConfig = {
    safe: {
      label: 'VERIFIED SAFE',
      Icon: ShieldCheck,
      colorText: 'text-emerald-500 dark:text-emerald-400',
      badgeBg: 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/25',
      headerGradient: 'from-emerald-500 to-teal-600'
    },
    suspicious: {
      label: 'SUSPICIOUS RISK',
      Icon: AlertTriangle,
      colorText: 'text-amber-500 dark:text-amber-400',
      badgeBg: 'bg-amber-500/10 text-amber-600 dark:text-amber-400 border-amber-500/25',
      headerGradient: 'from-amber-500 to-yellow-600'
    },
    critical: {
      label: 'CRITICAL THREAT',
      Icon: AlertOctagon,
      colorText: 'text-rose-500 dark:text-rose-400',
      badgeBg: 'bg-rose-500/10 text-rose-600 dark:text-rose-400 border-rose-500/25',
      headerGradient: 'from-rose-500 to-red-600'
    },
    phishing: {
      label: 'PHISHING DETECTED',
      Icon: AlertOctagon,
      colorText: 'text-red-500 dark:text-red-400',
      badgeBg: 'bg-red-500/10 text-red-600 dark:text-red-400 border-red-500/25',
      headerGradient: 'from-red-600 to-orange-600'
    },
    impersonation: {
      label: 'IMPERSONATION (ATO)',
      Icon: Fingerprint,
      colorText: 'text-purple-500 dark:text-purple-400',
      badgeBg: 'bg-purple-500/10 text-purple-600 dark:text-purple-400 border-purple-500/25',
      headerGradient: 'from-purple-600 to-indigo-600'
    },
    unknown: {
      label: 'INSPECTING INBOX',
      Icon: Shield,
      colorText: 'text-slate-500 dark:text-slate-400',
      badgeBg: 'bg-slate-500/10 text-slate-600 dark:text-slate-400 border-slate-500/25',
      headerGradient: 'from-slate-600 to-slate-700'
    },
  };

  const currentClass = threatData?.classification || 'unknown';
  const config = classConfig[currentClass] || classConfig.unknown;
  const isDark = theme === 'dark';

  return (
    <div className={`w-[380px] min-h-[480px] select-none ${isDark ? 'dark bg-[#070b14] text-slate-100' : 'bg-slate-50 text-slate-900'} transition-colors duration-200`}>
      {/* Top Header */}
      <div className={`relative bg-gradient-to-r ${config.headerGradient} p-[1.5px]`}>
        <div className={`px-4 py-3 flex items-center justify-between ${isDark ? 'bg-[#0b1120]' : 'bg-white'}`}>
          <div className="flex items-center gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-gradient-to-br from-cyan-500 to-blue-600 flex items-center justify-center text-white shadow-md shadow-blue-500/20">
              <Shield className="w-4 h-4" />
            </div>
            <div>
              <div className="flex items-center gap-1.5">
                <h1 className="text-xs font-bold tracking-tight">Threat Shield</h1>
                <span className="text-[9px] font-mono font-semibold px-1.5 py-0.2 rounded bg-cyan-500/10 text-cyan-600 dark:text-cyan-400 border border-cyan-500/20">
                  v2.0
                </span>
              </div>
              <p className="text-[10px] text-slate-500 font-medium">Forensic Intelligence Engine</p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={toggleTheme}
              title={`Switch to ${isDark ? 'Light' : 'Dark'} Mode`}
              className={`p-1.5 rounded-lg border transition-all ${
                isDark
                  ? 'border-slate-800 bg-slate-900/80 text-amber-400 hover:bg-slate-800'
                  : 'border-slate-200 bg-slate-100 text-slate-700 hover:bg-slate-200'
              }`}
            >
              {isDark ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
            </button>
            <div className="flex items-center gap-1 px-2 py-1 rounded-full bg-emerald-500/10 border border-emerald-500/20 text-emerald-600 dark:text-emerald-400">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 animate-status-pulse"></span>
              <span className="text-[9px] font-bold uppercase tracking-wider">Active</span>
            </div>
          </div>
        </div>
      </div>

      {/* Main Body */}
      <div className="p-4 space-y-3.5">
        {loading ? (
          <div className="flex flex-col items-center justify-center py-16 gap-3">
            <RefreshCw className="w-7 h-7 text-cyan-500 animate-spin" />
            <span className="text-xs text-slate-500 font-medium">Analyzing active email stream...</span>
          </div>
        ) : !threatData ? (
          /* Empty state: No email open */
          <div className={`text-center py-10 px-4 rounded-2xl border ${isDark ? 'border-slate-800 bg-slate-900/40' : 'border-slate-200 bg-white'} space-y-4`}>
            <div className="w-12 h-12 rounded-2xl bg-cyan-500/10 text-cyan-500 mx-auto flex items-center justify-center">
              <Mail className="w-6 h-6" />
            </div>
            <div>
              <h2 className="text-sm font-bold">No Active Email Stream</h2>
              <p className="text-xs text-slate-500 mt-1 leading-relaxed">
                Open any message in Gmail or Outlook to trigger instantaneous origin analysis and header heuristics.
              </p>
            </div>
            <button
              onClick={triggerScan}
              className="inline-flex items-center gap-1.5 text-xs text-cyan-600 dark:text-cyan-400 font-semibold hover:underline"
            >
              <RefreshCw className="w-3.5 h-3.5" /> Force Telemetry Poll
            </button>
          </div>
        ) : (
          <>
            {/* Scorecard Summary Card */}
            <div className={`rounded-2xl p-4 border transition-all ${
              isDark ? 'bg-slate-900/60 border-slate-800/80 shadow-lg' : 'bg-white border-slate-200 shadow-sm'
            }`}>
              <div className="flex items-center gap-4">
                <ScoreGauge score={threatData.score} isDark={isDark} />
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-1.5 mb-1.5">
                    <config.Icon className={`w-4 h-4 ${config.colorText}`} />
                    <span className={`text-[10px] font-extrabold uppercase tracking-wider px-2 py-0.5 rounded-full border ${config.badgeBg}`}>
                      {config.label}
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-snug">
                    {threatData.score >= 70
                      ? 'Adversarial markers identified. Do not follow links or execute requests.'
                      : threatData.score >= 40
                      ? 'Elevated risk profile. Authentication anomalies require caution.'
                      : 'Telemetry matches standard sender identity profile.'}
                  </p>

                  {/* Auth Verification Badges */}
                  {threatData.authentication && (
                    <div className="flex items-center gap-1.5 mt-2.5">
                      {['spf', 'dkim', 'dmarc'].map((key) => {
                        const pass = threatData.authentication[key]?.pass;
                        return (
                          <div
                            key={key}
                            className={`flex items-center gap-1 text-[9px] font-mono font-bold uppercase px-2 py-0.5 rounded border ${
                              pass
                                ? 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/25'
                                : 'bg-rose-500/10 text-rose-600 dark:text-rose-400 border-rose-500/25'
                            }`}
                          >
                            {pass ? <CheckCircle2 className="w-2.5 h-2.5" /> : <XCircle className="w-2.5 h-2.5" />}
                            <span>{key}</span>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              </div>
            </div>

            {/* Geolocation & Origin Trace */}
            {threatData.geolocation && threatData.geolocation.country !== 'Unknown' && (
              <div className={`p-3 rounded-xl border flex items-center gap-3 ${
                isDark ? 'bg-slate-900/40 border-slate-800' : 'bg-white border-slate-200'
              }`}>
                <div className="w-8 h-8 rounded-lg bg-cyan-500/10 text-cyan-600 dark:text-cyan-400 flex items-center justify-center shrink-0">
                  <MapPin className="w-4 h-4" />
                </div>
                <div className="flex-1 min-w-0">
                  <span className="text-[9px] font-bold text-slate-500 uppercase tracking-widest block">
                    Origin Node Geolocation
                  </span>
                  <p className="text-xs font-semibold truncate">
                    {threatData.geolocation.city}, {threatData.geolocation.country}
                  </p>
                </div>
                {threatData.geolocation.isp && (
                  <span className="text-[9px] font-mono text-slate-400 truncate max-w-[100px]">
                    {threatData.geolocation.isp}
                  </span>
                )}
              </div>
            )}

            {/* Attribution Profile */}
            {threatData.attribution && (
              <div className={`p-3 rounded-xl border flex items-center gap-3 ${
                isDark ? 'bg-purple-950/20 border-purple-800/30' : 'bg-purple-50 border-purple-200'
              }`}>
                <div className="w-8 h-8 rounded-lg bg-purple-500/10 text-purple-600 dark:text-purple-400 flex items-center justify-center shrink-0">
                  <Fingerprint className="w-4 h-4" />
                </div>
                <div className="flex-1 min-w-0">
                  <div className="flex items-center justify-between">
                    <span className="text-[9px] font-bold text-purple-600 dark:text-purple-400 uppercase tracking-widest">
                      Threat Attribution
                    </span>
                    <span className="text-[9px] font-mono font-bold text-purple-600 dark:text-purple-300">
                      {threatData.attribution.confidence}% Confidence
                    </span>
                  </div>
                  <p className="text-xs font-semibold truncate">
                    {threatData.attribution.title}
                  </p>
                </div>
              </div>
            )}

            {/* Indicator Highlights */}
            {threatData.flags && threatData.flags.length > 0 && (
              <div className="space-y-1.5">
                <div className="flex items-center justify-between px-1">
                  <span className="text-[10px] font-bold text-slate-500 uppercase tracking-wider">
                    Forensic Indicators ({threatData.flags.length})
                  </span>
                  <span className="text-[9px] font-mono text-slate-400">RFC & NLP Rules</span>
                </div>
                <div className="space-y-1">
                  {threatData.flags.slice(0, 4).map((flag, idx) => {
                    const isCrit = flag.severity === 'critical';
                    const isHigh = flag.severity === 'high';
                    return (
                      <div
                        key={idx}
                        className={`px-2.5 py-1.5 rounded-lg border text-xs flex items-start gap-2 ${
                          isDark ? 'bg-slate-900/30 border-slate-800/80' : 'bg-white border-slate-200'
                        }`}
                      >
                        <span
                          className={`w-1.5 h-1.5 rounded-full mt-1.5 shrink-0 ${
                            isCrit ? 'bg-rose-500' : isHigh ? 'bg-amber-500' : 'bg-cyan-500'
                          }`}
                        />
                        <span className="text-[11px] leading-tight text-slate-600 dark:text-slate-300">
                          {flag.detail || flag}
                        </span>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            {/* Action Bar */}
            <div className="flex items-center gap-2 pt-1">
              <button
                onClick={openDashboard}
                className="flex-1 bg-gradient-to-r from-blue-600 to-cyan-600 hover:from-blue-500 hover:to-cyan-500 text-white rounded-xl py-2.5 px-3 text-xs font-bold transition shadow-md shadow-blue-500/20 flex items-center justify-center gap-1.5"
              >
                <span>Analyst Console</span>
                <ExternalLink className="w-3.5 h-3.5" />
              </button>
              <button
                onClick={triggerScan}
                disabled={scanning}
                title="Refresh scan"
                className={`p-2.5 rounded-xl border transition ${
                  isDark
                    ? 'border-slate-800 bg-slate-900/60 hover:bg-slate-800 text-slate-300'
                    : 'border-slate-200 bg-white hover:bg-slate-100 text-slate-700'
                } disabled:opacity-50`}
              >
                <RefreshCw className={`w-3.5 h-3.5 ${scanning ? 'animate-spin' : ''}`} />
              </button>
            </div>
          </>
        )}
      </div>
    </div>
  );
}

export default App;
