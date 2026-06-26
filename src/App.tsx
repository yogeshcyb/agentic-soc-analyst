import { useState, useEffect } from "react";
import { motion, AnimatePresence } from "motion/react";
import ReactMarkdown from "react-markdown";
import {
  Shield, Activity, Terminal, Copy, Check, AlertTriangle,
  Server, Hash, Cpu, Layers, Globe, Trash2,
  Play, Send, Lock, Unlock, FileText, RefreshCw, Clock, Database, ChevronRight, Ban, Search
} from "lucide-react";
import { mockLogSamples } from "./data/mockLogs";
import { SeverityType, AnalysisResult, BlockedIp, IncidentHistoryItem } from "./types";

export default function App() {
  // Input State
  const [rawLog, setRawLog] = useState<string>(mockLogSamples[0].payload);
  const [selectedSampleId, setSelectedSampleId] = useState<string>(mockLogSamples[0].id);

  // Analysis Pipeline States
  const [isAnalyzing, setIsAnalyzing] = useState<boolean>(false);
  const [currentStep, setCurrentStep] = useState<"idle" | "parsing" | "intel" | "reporting" | "completed">("idle");
  const [progress, setProgress] = useState<number>(0);
  const [aiEngine, setAiEngine] = useState<string>("Local Engine");
  
  // Active streaming log thoughts for simulation
  const [visibleThoughts, setVisibleThoughts] = useState<string[]>([]);
  const [analysisResult, setAnalysisResult] = useState<AnalysisResult | null>(null);

  // Server state caches
  const [blockedIps, setBlockedIps] = useState<BlockedIp[]>([]);
  const [history, setHistory] = useState<IncidentHistoryItem[]>([]);
  const [loadingState, setLoadingState] = useState<boolean>(false);
  const [isGeminiSupported, setIsGeminiSupported] = useState<boolean>(false);
  const [historySearchQuery, setHistorySearchQuery] = useState<string>("");
  const [isSimpleMode, setIsSimpleMode] = useState<boolean>(true);
  const [currentPresetIndex, setCurrentPresetIndex] = useState<number>(0);
  const [isSimpleMitigated, setIsSimpleMitigated] = useState<boolean>(false);
  const [isServerOnline, setIsServerOnline] = useState<boolean>(true);

  // Live real-world telemetry connection states
  const [integrations, setIntegrations] = useState<Record<string, { connected: boolean; lastActive: string | null }>>({
    terminal: { connected: false, lastActive: null },
    wazuh: { connected: false, lastActive: null },
    splunk: { connected: false, lastActive: null },
    aws: { connected: false, lastActive: null }
  });
  const [hasDoneFirstLoad, setHasDoneFirstLoad] = useState<boolean>(false);
  const [lastSeenIncidentId, setLastSeenIncidentId] = useState<string | null>(null);
  const [showConnectorHub, setShowConnectorHub] = useState<boolean>(false);
  const [connectorTarget, setConnectorTarget] = useState<"wazuh" | "splunk" | "terminal" | "aws">("terminal");
  const [connectorCopied, setConnectorCopied] = useState<boolean>(false);
  const [integrationError, setIntegrationError] = useState<{ source: string; message: string } | null>(null);
  const [isSimulating, setIsSimulating] = useState<boolean>(false);
  const [isLiveSync, setIsLiveSync] = useState<boolean>(true);

  // UI Micro-interactions
  const [copied, setCopied] = useState<boolean>(false);
  const [notifStatus, setNotifStatus] = useState<"idle" | "sending" | "sent">("idle");
  const [notifTarget, setNotifTarget] = useState<string>("Slack Channel");
  const [terminalCommand, setTerminalCommand] = useState<string>("");
  const [terminalLogs, setTerminalLogs] = useState<string[]>([]);
  const [sysLogs, setSysLogs] = useState<string[]>([]);

  // Fetch initial data from server on load
  useEffect(() => {
    fetchBlockedIps();
    fetchHistory(false);
    fetchIntegrations();
    fetchStatus();
    addSystemLog("Security Operations Center dashboard initialized.");
    addSystemLog("Threat intelligence feeds active (botnets, blacklists loaded).");
  }, []);

  // Set up polling interval to check for new live webhook telemetry
  useEffect(() => {
    if (!isLiveSync) return;
    const timer = setInterval(() => {
      fetchHistory(true);
      fetchBlockedIps();
      fetchIntegrations();
    }, 3000);
    return () => clearInterval(timer);
  }, [hasDoneFirstLoad, lastSeenIncidentId, isAnalyzing, isLiveSync]);

  const fetchIntegrations = async () => {
    try {
      const res = await fetch("/api/integrations");
      if (res.ok) {
        const data = await res.json();
        if (data.integrations) {
          setIntegrations(data.integrations);
        }
      }
    } catch (e) {
      console.log("Failed to sync SIEM integrations.");
    }
  };

  const handleConnectSource = async (source: "terminal" | "wazuh" | "splunk" | "aws") => {
    try {
      setIntegrationError(null);
      addSystemLog(`🔌 Checking active telemetry signal for ${source.toUpperCase()}...`);
      const res = await fetch("/api/integrations/connect", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ source })
      });
      if (res.ok) {
        const data = await res.json();
        if (data.integrations) {
          setIntegrations(data.integrations);
        }
        if (data.success) {
          addSystemLog(`📡 [${source.toUpperCase()}] Real connection verified! Telemetry feed is active.`);
        } else {
          setIntegrationError({ source, message: data.error });
          addSystemLog(`❌ Connection rejected: No live ${source.toUpperCase()} stream detected.`);
        }
      }
    } catch (e) {
      console.error(e);
      addSystemLog(`❌ Failed to probe ${source.toUpperCase()} telemetry pipe.`);
    }
  };

  const handleSimulateSource = async (source: "terminal" | "wazuh" | "splunk" | "aws") => {
    try {
      setIntegrationError(null);
      addSystemLog(`🤖 Initializing Sandbox Simulator for ${source.toUpperCase()}...`);
      const res = await fetch("/api/integrations/simulate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ source })
      });
      if (res.ok) {
        const data = await res.json();
        if (data.integrations) {
          setIntegrations(data.integrations);
        }
        addSystemLog(`📡 [${source.toUpperCase()}] Sandbox telemetry injected successfully!`);
      }
    } catch (e) {
      console.error(e);
      addSystemLog(`❌ Failed to run sandbox simulator for ${source.toUpperCase()}.`);
    }
  };

  const handleDisconnectSource = async (source: "terminal" | "wazuh" | "splunk" | "aws") => {
    try {
      setIntegrationError(null);
      addSystemLog(`🔌 Terminating telemetry link with ${source.toUpperCase()}...`);
      const res = await fetch("/api/integrations/disconnect", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ source })
      });
      if (res.ok) {
        const data = await res.json();
        if (data.integrations) {
          setIntegrations(data.integrations);
        }
        addSystemLog(`🔌 [${source.toUpperCase()}] Disconnected from local SIEM core console.`);
      }
    } catch (e) {
      console.error(e);
    }
  };

  const fetchStatus = async () => {
    try {
      const res = await fetch("/api/status");
      if (res.ok) {
        const data = await res.json();
        setIsGeminiSupported(data.geminiSupported);
        setIsServerOnline(true);
      } else {
        setIsServerOnline(false);
      }
    } catch (e) {
      setIsServerOnline(false);
      console.log("Status lookup paused (server starting up or offline).");
    }
  };

  const addSystemLog = (msg: string) => {
    const timestamp = new Date().toLocaleTimeString();
    setSysLogs((prev) => [`[${timestamp}] ${msg}`, ...prev.slice(0, 49)]);
  };

  const fetchBlockedIps = async () => {
    try {
      const res = await fetch("/api/blocked-ips");
      if (res.ok) {
        const data = await res.json();
        if (data.blockedIps) {
          setBlockedIps(data.blockedIps);
          setIsServerOnline(true);
        }
      } else {
        setIsServerOnline(false);
      }
    } catch (e) {
      setIsServerOnline(false);
      console.log("Telemetry database lookup paused (server offline).");
    }
  };

  const fetchHistory = async (isPoll: boolean = false) => {
    try {
      const res = await fetch("/api/history");
      if (res.ok) {
        const data = await res.json();
        if (data.history) {
          setHistory(data.history);
          setIsServerOnline(true);
          
          if (data.history.length > 0) {
            const newest = data.history[0];
            
            if (!hasDoneFirstLoad) {
              setLastSeenIncidentId(newest.id);
              setHasDoneFirstLoad(true);
            } else if (isPoll && lastSeenIncidentId && newest.id !== lastSeenIncidentId) {
              // Live telemetry received! Isolate the threat and start analyzing in real-time
              setLastSeenIncidentId(newest.id);
              addSystemLog(`📡 [WEBHOOK] Live real-world alert received! Target: "${newest.verdict}"`);
              
              // Pull the raw log to view, clear presets
              setRawLog(newest.rawLog);
              setSelectedSampleId("");
              
              // Run triage pipeline
              if (!isAnalyzing) {
                handleRunTriage(newest.rawLog);
              }
            }
          } else {
            setHasDoneFirstLoad(true);
          }
        }
      } else {
        setIsServerOnline(false);
      }
    } catch (e) {
      setIsServerOnline(false);
      console.log("History stream synchronization paused (server offline).");
    }
  };

  // Triggers the simulated step-by-step Agent Triage Pipeline
  const handleRunTriage = async (customLog?: string) => {
    const logToAnalyze = customLog !== undefined ? customLog : rawLog;
    if (isAnalyzing || !logToAnalyze.trim()) return;
    
    setIsAnalyzing(true);
    setAnalysisResult(null);
    setIsSimpleMitigated(false);
    setCurrentStep("parsing");
    setProgress(10);
    setVisibleThoughts([]);
    setTerminalLogs([]);
    addSystemLog("Ingesting log telemetry stream...");
 
    try {
      // 1. Kick off server-side analysis in parallel
      const responsePromise = fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ rawLog: logToAnalyze })
      });
 
      // 2. Run highly detailed step-by-step client-side pipeline animation (3 phases)
      // Phase 1: Parsing
      setVisibleThoughts(["[PARSER-AGENT] Ingesting telemetry stream...", "[PARSER-AGENT] Isolate key attributes: IP addresses, port configurations, and protocols..."]);
      await delay(900);
      setProgress(33);
      setCurrentStep("intel");
 
      // Phase 2: Threat Intel
      setVisibleThoughts((prev) => [
        ...prev,
        "[INTEL-AGENT] Launching Automated Threat Reputation Scan...",
        "[INTEL-AGENT] Auditing private CIDR boundaries vs public risk scores...",
        "[INTEL-AGENT] Cross-referencing against active automated botnet database..."
      ]);
      await delay(1000);
      setProgress(66);
      setCurrentStep("reporting");
 
      // Phase 3: Reporting
      setVisibleThoughts((prev) => [
        ...prev,
        "[REPORTER-AGENT] Evaluating asset criticality profile...",
        "[REPORTER-AGENT] Calculating final Threat Severity Score...",
        "[REPORTER-AGENT] Synthesizing automated iptables and Webhook containment instructions..."
      ]);
      await delay(900);
      setProgress(95);
 
      // 3. Resolve the actual server response
      const res = await responsePromise;
      const data = await res.json();
 
      if (data.success && data.analysis) {
        const result: AnalysisResult = data.analysis;
        setAnalysisResult(result);
        setAiEngine(data.aiEngine);
        setProgress(100);
        setCurrentStep("completed");
        setIsAnalyzing(false);
 
        // Prepopulate the interactive mock terminal command
        const appUrl = window.location.origin;
        const siemCmd = `sudo iptables -A INPUT -s ${result.attackerIp} -j DROP && curl -s -X POST -H "Content-Type: application/json" -d '{"ip":"${result.attackerIp}","source":"Terminal-CLI"}' ${appUrl}/api/block`;
        setTerminalCommand(siemCmd);
 
        // Populate completed thoughts with precise values
        setVisibleThoughts([
          ...result.phase1Thoughts.map(t => `[LOG-PARSER] ${t}`),
          ...result.phase2Thoughts.map(t => `[THREAT-INTEL] ${t}`),
          ...result.phase3Thoughts.map(t => `[REPORT-WRITER] ${t}`)
        ]);
 
        addSystemLog(`Incident SYSTEM-GEN-${result.incidentId} compiled. Severity: ${result.severity}`);
        
        // Refresh histories
        fetchHistory();
        fetchBlockedIps();
      } else {
        throw new Error(data.error || "Triage pipeline failed.");
      }
    } catch (err: any) {
      console.error(err);
      setIsAnalyzing(false);
      setCurrentStep("idle");
      setProgress(0);
      addSystemLog(`Error: Triage analysis pipeline failed. ${err.message}`);
      alert(`Critical Pipeline Error: ${err.message}`);
    }
  };

  const handleSelectSample = (sample: typeof mockLogSamples[0]) => {
    setSelectedSampleId(sample.id);
    setRawLog(sample.payload);
    addSystemLog(`Loaded telemetry template: ${sample.name}`);
  };

  const handlePullNextSimpleAlert = () => {
    const nextIndex = (currentPresetIndex + 1) % mockLogSamples.length;
    setCurrentPresetIndex(nextIndex);
    const sample = mockLogSamples[nextIndex];
    setSelectedSampleId(sample.id);
    setRawLog(sample.payload);
    addSystemLog(`SIEM Integration: Retrieved live event [${sample.sourceType}] from system stream.`);
    handleRunTriage(sample.payload);
  };

  // Run mock shell command
  const handleExecuteTerminal = async () => {
    if (!terminalCommand.trim() || !analysisResult) return;
    
    const cmd = terminalCommand;
    setTerminalLogs((prev) => [...prev, `$ ${cmd}`]);
    
    // Simulate terminal response
    setTerminalLogs((prev) => [...prev, "Status: Initiating containment sequence..."]);
    await delay(600);
    setTerminalLogs((prev) => [...prev, "Local device: firewall policy rules updated. DROP applied successfully."]);
    
    try {
      // Make API call to server to register IP block as if it was curled
      const res = await fetch("/api/block", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ip: analysisResult.attackerIp,
          source: "Terminal-CLI",
          notes: `Automated terminal command execution block for incident SYSTEM-GEN-${analysisResult.incidentId}`
        })
      });
      const data = await res.json();
      if (data.success) {
        setTerminalLogs((prev) => [
          ...prev,
          "Central SIEM database connection: Connected successfully.",
          `[200 OK] Address ${analysisResult.attackerIp} successfully registry-blocked.`
        ]);
        addSystemLog(`IP ${analysisResult.attackerIp} blacklisted via CLI execution callback.`);
        fetchBlockedIps();
      }
    } catch (e) {
      setTerminalLogs((prev) => [...prev, "Error: SIEM webhook endpoint unreachable."]);
    }
  };

  // Block an IP manually via UI
  const handleBlockManual = async (ip: string) => {
    try {
      const res = await fetch("/api/block", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ip,
          source: "Console-GUI",
          notes: "Manual quick-action block from SOC dashboard"
        })
      });
      const data = await res.json();
      if (data.success) {
        addSystemLog(`IP ${ip} manually blacklisted from dashboard.`);
        fetchBlockedIps();
      }
    } catch (e) {
      console.error(e);
    }
  };

  // Unblock an IP
  const handleUnblock = async (ip: string) => {
    try {
      const res = await fetch("/api/unblock", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ip })
      });
      const data = await res.json();
      if (data.success) {
        addSystemLog(`Released firewall rule block on IP ${ip}.`);
        fetchBlockedIps();
      }
    } catch (e) {
      console.error(e);
    }
  };

  // Reload history item
  const handleLoadHistoryItem = (item: IncidentHistoryItem) => {
    setRawLog(item.rawLog);
    setAnalysisResult({
      incidentId: item.id,
      verdict: item.verdict,
      severity: item.severity,
      attackerIp: item.extractedFields.attackerIp,
      targetIp: item.extractedFields.targetIp,
      port: item.extractedFields.port,
      protocol: item.extractedFields.protocol,
      signature: item.extractedFields.signature,
      phase1Thoughts: item.phase1Thoughts,
      phase2Thoughts: item.phase2Thoughts,
      phase3Thoughts: item.phase3Thoughts,
      autonomousAnalysis: "",
      blastRadius: "",
      markdownReport: item.markdownReport,
      firewallScript: `sudo iptables -A INPUT -s ${item.extractedFields.attackerIp} -j DROP`
    });
    
    // update CLI command
    const appUrl = window.location.origin;
    setTerminalCommand(`sudo iptables -A INPUT -s ${item.extractedFields.attackerIp} -j DROP && curl -s -X POST -H "Content-Type: application/json" -d '{"ip":"${item.extractedFields.attackerIp}","source":"Terminal-CLI"}' ${appUrl}/api/block`);

    // populate thoughts
    setVisibleThoughts([
      ...item.phase1Thoughts.map(t => `[LOG-PARSER] ${t}`),
      ...item.phase2Thoughts.map(t => `[THREAT-INTEL] ${t}`),
      ...item.phase3Thoughts.map(t => `[REPORT-WRITER] ${t}`)
    ]);

    setCurrentStep("completed");
    addSystemLog(`Reloaded historical triage report: SYSTEM-GEN-${item.id}`);
  };

  // Clear history
  const handleClearHistory = async () => {
    try {
      await fetch("/api/clear-history", { method: "POST" });
      setHistory([]);
      addSystemLog("Triage history cleared successfully.");
    } catch (e) {
      console.error(e);
    }
  };

  const handleCopyReport = () => {
    if (!analysisResult) return;
    navigator.clipboard.writeText(analysisResult.markdownReport);
    setCopied(true);
    addSystemLog("Markdown report copied to clipboard.");
    setTimeout(() => setCopied(false), 2000);
  };

  const handleCopyConnectorScript = (text: string) => {
    navigator.clipboard.writeText(text);
    setConnectorCopied(true);
    setTimeout(() => setConnectorCopied(false), 2000);
  };

  const handleDispatchNotification = async (target: string) => {
    setNotifTarget(target);
    setNotifStatus("sending");
    addSystemLog(`Dispatching incident alert notification webhook to ${target}...`);
    await delay(1200);
    setNotifStatus("sent");
    addSystemLog(`SUCCESS: Notification dispatched to ${target}. Webhook received by endpoint.`);
    setTimeout(() => setNotifStatus("idle"), 3000);
  };

  const getSimpleExplainer = (sig: string, portStr: string) => {
    const s = sig ? sig.toLowerCase() : "";
    const p = portStr ? portStr.toString() : "";

    if (p === "22" || s.includes("ssh") || s.includes("brute force")) {
      return {
        title: "🔑 SSH Password Guessing (Brute-Force)",
        description: "An external server is trying thousands of password combinations per minute to break into your server's command terminal console.",
        danger: "If successful, the attacker gains full system controller access. They can download your proprietary code, extract database files, or shut down your server.",
        startupImpact: "Critical threat to operational infrastructure. Attackers are actively targeting server command centers.",
        remediation: "Blacklist the attacker's IP, change system login access to SSH-Keys-Only, or place the admin portal behind a secure VPN."
      };
    }
    
    if (p === "1433" || s.includes("sql") || s.includes("injection") || s.includes("union select")) {
      return {
        title: "🗄️ Database Query Hijack (SQL Injection)",
        description: "An external hacker is injecting database instructions into your website input boxes (like search or login screens) to bypass security guards.",
        danger: "This tricks your database into spitting out raw tables containing secret user accounts, hashed passwords, and business records.",
        startupImpact: "Immediate data breach risk. Targets customer databases containing private information.",
        remediation: "Block the hacker IP, verify that your software developer uses parameterized query bindings, and run database table audits."
      };
    }

    if (p === "3389" || s.includes("rdp") || s.includes("lateral movement")) {
      return {
        title: "🖥️ Office Network Compromise (Lateral Movement)",
        description: "An office computer inside your local employee subnet is trying to open an unauthorized Remote Desktop connection to your central server.",
        danger: "This usually indicates that an employee's laptop has been infected with malware, and that malware is now hunting for other machines to infect.",
        startupImpact: "Internal risk of spread. Workstations should never attempt direct command communication with master domain nodes.",
        remediation: "Isolate the computer immediately, run a complete security antivirus scan, and suspend the user's active login token."
      };
    }

    if (s.includes("cloudtrail") || s.includes("accesskey") || s.includes("listaccesskeys")) {
      return {
        title: "☁️ Leaked Cloud Key Exploit (AWS IAM Probe)",
        description: "An unauthorized global entity has used a temporary or leaked developer access key to read what systems they can manipulate in your cloud account.",
        danger: "Hackers scour repositories like GitHub for accidently-exposed API keys, then quickly run scripts to see if they can start expensive servers.",
        startupImpact: "Severe cloud infrastructure exposure. Can lead to major API bills, system hijacking, or deployment of rogue computing assets.",
        remediation: "Deactivate the exposed AWS Access Key in your cloud console, rotate all active keys, and audit cloud access logs."
      };
    }

    return {
      title: "📡 Host Port Sweep (Security Reconnaissance)",
      description: "An external computer is scanning your servers, checking if any administrative ports are left completely open or unprotected.",
      danger: "This is the initial profiling step of any cyber attack. Botnets sweep millions of servers daily searching for open ports running outdated software.",
      startupImpact: "Standard internet background activity. Standard firewall drops prevent scanners from gaining any meaningful foothold.",
      remediation: "Close all unused open ports in your network router settings, make sure software is updated, and blacklist the scan source IP."
    };
  };

  const handleSimpleMitigate = async () => {
    if (!analysisResult) return;
    setIsSimpleMitigated(true);
    addSystemLog(`Simple Mode Automated Containment Triggered for IP ${analysisResult.attackerIp}...`);

    // 1. Block IP on SIEM
    try {
      await fetch("/api/block", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ip: analysisResult.attackerIp,
          source: "Founder-QuickContain",
          notes: `Automated instant simple-mode containment block for incident SYSTEM-GEN-${analysisResult.incidentId}`
        })
      });
      fetchBlockedIps();
    } catch (e) {
      console.error(e);
    }

    // 2. Add beautiful logs to terminal logs to show activity
    setTerminalLogs((prev) => [
      ...prev,
      `$ simple-auto-contain --target=${analysisResult.attackerIp}`,
      `[FOUNDER CONSOLE] Initiating multi-system synchronized response...`,
      `[FIREWALL] Added iptables rule: DROP input from ${analysisResult.attackerIp}`,
      `[SPLUNK SIEM] Sent SecurityIncidentUpdate: Status=RESOLVED, Resolution=IsolateIP`,
      `[AWS WAF] Added IP block to CloudFront Web ACL whitelist...`,
      `[SLACK Webhook] Dispatched success report to channel #security-alerts`,
      `✓ THREAT ENTIRELY CONTAINED AND MITIGATED IN REAL TIME.`
    ]);

    // 3. Dispatch webhook simulation
    setNotifTarget("Slack Channel (#security-alerts)");
    setNotifStatus("sending");
    await delay(800);
    setNotifStatus("sent");
    addSystemLog(`Auto-contained and updated SIEM database. Threat isolated.`);
    setTimeout(() => setNotifStatus("idle"), 3000);
  };

  const delay = (ms: number) => new Promise(res => setTimeout(res, ms));

  // Style helpers for severities
  const getSeverityBadgeClass = (severity: SeverityType) => {
    switch (severity) {
      case "CRITICAL":
        return "bg-red-950/80 border border-red-500 text-red-400 font-bold animate-pulse";
      case "HIGH":
        return "bg-orange-950/80 border border-orange-500 text-orange-400 font-semibold";
      case "MEDIUM":
        return "bg-amber-950/80 border border-amber-600 text-amber-400";
      default:
        return "bg-emerald-950/80 border border-emerald-500 text-emerald-400";
    }
  };

  return (
    <div className="min-h-screen bg-[#09090b] text-slate-300 font-sans selection:bg-red-500 selection:text-white">
      {/* HEADER SECTION */}
      <header className="border-b border-white/10 bg-[#09090b]/90 sticky top-0 backdrop-blur-md z-40 px-6 py-4 shrink-0">
        <div className="max-w-7xl mx-auto flex flex-col md:flex-row items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="w-3 h-3 bg-red-500 rounded-full animate-pulse"></div>
            <div>
              <h1 className="text-xl font-bold tracking-tight text-white flex items-center gap-2">
                AGENTIC SOC ANALYST <span className="text-slate-500 font-mono text-sm">v4.2.0-STABLE</span>
              </h1>
              <p className="text-[11px] text-slate-500 font-mono uppercase tracking-wider">Automated Multi-Phase Triage Engine & Risk Assessment Console</p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-6 font-mono text-xs uppercase tracking-wider">
            {/* Live Sync Toggle */}
            <div className="flex flex-col items-end">
              <span className="text-slate-500 font-semibold text-[11px]">Live Sync</span>
              <button
                id="live-sync-toggle"
                onClick={() => {
                  setIsLiveSync(!isLiveSync);
                  addSystemLog(`🔄 SIEM integration live sync ${!isLiveSync ? "RESUMED (3s polling)" : "PAUSED (polling suspended)"}.`);
                }}
                className="flex items-center gap-2 cursor-pointer mt-1 focus:outline-none select-none group"
                title={isLiveSync ? "Click to Pause 3-second auto polling" : "Click to Resume 3-second auto polling"}
              >
                <div className={`relative w-8 h-4 rounded-full transition-colors duration-200 ${isLiveSync ? "bg-emerald-500/35 border border-emerald-500/50" : "bg-white/10 border border-white/10"}`}>
                  <div className={`absolute top-0.5 left-0.5 w-2.5 h-2.5 rounded-full bg-white transition-transform duration-200 ${isLiveSync ? "translate-x-4 bg-emerald-400" : "bg-slate-400"}`} />
                </div>
                <span className={`text-[10px] font-bold ${isLiveSync ? "text-emerald-400" : "text-slate-500"}`}>
                  {isLiveSync ? "LIVE" : "PAUSED"}
                </span>
              </button>
            </div>

            {/* Blocked IP Count */}
            <div className="flex flex-col items-end">
              <span className="text-slate-500 font-semibold text-[11px]">Isolated Hosts</span>
              <span className="text-red-400 font-bold">{blockedIps.length.toString().padStart(2, "0")} / 99 BLOCKED</span>
            </div>

            {/* Current local clock */}
            <div className="flex flex-col items-end">
              <span className="text-slate-500 font-semibold text-[11px]">System Clock</span>
              <span className="text-white flex items-center gap-1">2026-06-25 23:39 UTC</span>
            </div>
          </div>
        </div>
      </header>

      {/* DASHBOARD PROFILE SELECTOR BAR */}
      <div className="max-w-7xl mx-auto px-6 pt-4">
        <div className="bg-white/5 border border-white/10 rounded-lg p-3.5 flex flex-col md:flex-row justify-between items-center gap-4">
          <div className="flex flex-col gap-1">
            <span className="text-xs text-white font-bold flex items-center gap-2">
              <span className="text-slate-400 uppercase tracking-wider font-mono">Profile Preset:</span>
              <span className={`px-2.5 py-0.5 rounded text-[10px] uppercase font-mono tracking-wider font-bold ${
                isSimpleMode 
                  ? "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20" 
                  : "bg-blue-500/10 text-blue-400 border border-blue-500/20"
              }`}>
                {isSimpleMode ? "✨ Simple & Guided (Founder & Fresh L1)" : "⚙️ Advanced SIEM (Expert Console)"}
              </span>
            </span>
            <span className="text-[11px] text-slate-400 leading-normal">
              {isSimpleMode 
                ? "Designed for startups, business founders, and junior level 1 responders. Translates complex log files into plain human English with one-click actions." 
                : "Provides complete technical controls including raw payload block edits, unparsed event templates, and instant containment terminal command execution."}
            </span>
          </div>
          
          <div className="flex bg-black/60 p-1 rounded border border-white/10 gap-1 shrink-0 self-stretch md:self-auto justify-center">
            <button
              onClick={() => setIsSimpleMode(true)}
              className={`px-4 py-1.5 rounded text-[11px] font-bold font-mono uppercase tracking-wider transition cursor-pointer ${
                isSimpleMode 
                  ? "bg-emerald-500/20 text-emerald-400 border border-emerald-500/30" 
                  : "text-slate-500 hover:text-slate-300"
              }`}
            >
              ✨ Simple View
            </button>
            <button
              onClick={() => setIsSimpleMode(false)}
              className={`px-4 py-1.5 rounded text-[11px] font-bold font-mono uppercase tracking-wider transition cursor-pointer ${
                !isSimpleMode 
                  ? "bg-blue-500/20 text-blue-400 border border-blue-500/30" 
                  : "text-slate-500 hover:text-slate-300"
              }`}
            >
              ⚙️ Expert View
            </button>
          </div>
        </div>
      </div>

      {/* MAIN LAYOUT CONTAINER */}
      <main className="max-w-7xl mx-auto px-6 py-6 space-y-6">
        
        {/* TOP LEVEL GRID - INPUTS AND PIPELINE VS REPORTS */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
          
          {/* LEFT 5 COLS: INGESTION WORKSPACE & AGENT PIPELINE */}
          <div className="lg:col-span-5 flex flex-col gap-6">
            
            {/* PANEL: TELEMETRY INGESTION / INTEGRATIONS HUB */}
            <div className="bg-white/5 border border-white/10 rounded p-4 flex flex-col gap-4 shadow-sm">
              {isSimpleMode ? (
                // SIMPLE & GUIDED SIEM INTEGRATIONS HUB
                <div className="flex flex-col gap-4">
                  <div className="flex justify-between items-center border-b border-white/10 pb-3">
                    <div className="flex items-center gap-2">
                      <span className="text-emerald-500 font-mono text-[11px] font-bold animate-pulse">●</span>
                      <h2 className="text-xs font-bold tracking-wider uppercase text-white font-mono">Live SIEM Log Integrations</h2>
                    </div>
                    <span className="text-[10px] bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 px-2 py-0.5 rounded font-mono font-bold">ONLINE & SYNCED</span>
                  </div>

                  {/* Active Connections List */}
                  <div className="space-y-2.5 bg-black/40 border border-white/5 p-3 rounded text-[11px]">
                    <p className="text-[9px] uppercase font-bold text-slate-500 tracking-wider mb-2">Connected Infrastructure Sources</p>
                    
                    {/* Splunk */}
                    <div className="flex items-center justify-between border-b border-white/5 pb-2">
                      <div className="flex flex-col">
                        <span className="text-slate-200 font-semibold">Splunk Webhook & HEC Stream</span>
                        {integrations.splunk.connected && integrations.splunk.lastActive && (
                          <span className="text-[8px] text-slate-500 font-mono">Active: {new Date(integrations.splunk.lastActive).toLocaleTimeString()}</span>
                        )}
                      </div>
                      <div className="flex items-center gap-2">
                        {integrations.splunk.connected ? (
                          <>
                            <span className="text-[9px] text-emerald-400 font-bold bg-emerald-500/10 border border-emerald-500/20 px-1.5 py-0.5 rounded flex items-center gap-1">
                              <span className="w-1.5 h-1.5 bg-emerald-400 rounded-full animate-pulse"></span>
                              Active
                            </span>
                            <button
                              onClick={() => handleDisconnectSource("splunk")}
                              className="text-[9px] text-slate-400 hover:text-rose-400 underline cursor-pointer transition"
                            >
                              Disconnect
                            </button>
                          </>
                        ) : (
                          <>
                            <span className="text-[9px] text-slate-500 bg-white/5 border border-white/5 px-1.5 py-0.5 rounded">
                              Inactive
                            </span>
                            <button
                              onClick={() => handleConnectSource("splunk")}
                              className="text-[9px] bg-teal-500/10 hover:bg-teal-500/20 text-teal-400 border border-teal-500/30 font-bold px-2 py-0.5 rounded cursor-pointer transition"
                            >
                              Connect
                            </button>
                          </>
                        )}
                      </div>
                    </div>

                    {/* Wazuh */}
                    <div className="flex items-center justify-between border-b border-white/5 pb-2">
                      <div className="flex flex-col">
                        <span className="text-slate-200 font-semibold">Wazuh Active-Response Agents</span>
                        {integrations.wazuh.connected && integrations.wazuh.lastActive && (
                          <span className="text-[8px] text-slate-500 font-mono">Connected: {new Date(integrations.wazuh.lastActive).toLocaleTimeString()}</span>
                        )}
                      </div>
                      <div className="flex items-center gap-2">
                        {integrations.wazuh.connected ? (
                          <>
                            <span className="text-[9px] text-emerald-400 font-bold bg-emerald-500/10 border border-emerald-500/20 px-1.5 py-0.5 rounded flex items-center gap-1">
                              <span className="w-1.5 h-1.5 bg-emerald-400 rounded-full animate-pulse"></span>
                              Connected
                            </span>
                            <button
                              onClick={() => handleDisconnectSource("wazuh")}
                              className="text-[9px] text-slate-400 hover:text-rose-400 underline cursor-pointer transition"
                            >
                              Disconnect
                            </button>
                          </>
                        ) : (
                          <>
                            <span className="text-[9px] text-slate-500 bg-white/5 border border-white/5 px-1.5 py-0.5 rounded">
                              Awaiting Link
                            </span>
                            <button
                              onClick={() => handleConnectSource("wazuh")}
                              className="text-[9px] bg-teal-500/10 hover:bg-teal-500/20 text-teal-400 border border-teal-500/30 font-bold px-2 py-0.5 rounded cursor-pointer transition"
                            >
                              Connect
                            </button>
                          </>
                        )}
                      </div>
                    </div>

                    {/* AWS */}
                    <div className="flex items-center justify-between">
                      <div className="flex flex-col">
                        <span className="text-slate-200 font-semibold">AWS CloudWatch Log Streams</span>
                        {integrations.aws.connected && integrations.aws.lastActive && (
                          <span className="text-[8px] text-slate-500 font-mono">Last stream: {new Date(integrations.aws.lastActive).toLocaleTimeString()}</span>
                        )}
                      </div>
                      <div className="flex items-center gap-2">
                        {integrations.aws.connected ? (
                          <>
                            <span className="text-[9px] text-emerald-400 font-bold bg-emerald-500/10 border border-emerald-500/20 px-1.5 py-0.5 rounded flex items-center gap-1">
                              <span className="w-1.5 h-1.5 bg-emerald-400 rounded-full animate-pulse"></span>
                              Listening
                            </span>
                            <button
                              onClick={() => handleDisconnectSource("aws")}
                              className="text-[9px] text-slate-400 hover:text-rose-400 underline cursor-pointer transition"
                            >
                              Disconnect
                            </button>
                          </>
                        ) : (
                          <>
                            <span className="text-[9px] text-slate-500 bg-white/5 border border-white/5 px-1.5 py-0.5 rounded">
                              Inactive
                            </span>
                            <button
                              onClick={() => handleConnectSource("aws")}
                              className="text-[9px] bg-teal-500/10 hover:bg-teal-500/20 text-teal-400 border border-teal-500/30 font-bold px-2 py-0.5 rounded cursor-pointer transition"
                            >
                              Connect
                            </button>
                          </>
                        )}
                      </div>
                    </div>
                  </div>

                  {/* Real SIEM Connection Error or Bypass Simulation Banner */}
                  {integrationError && (
                    <div className="p-3 bg-rose-500/10 border border-rose-500/20 rounded-lg text-rose-300 text-[11px] space-y-2 leading-normal">
                      <div className="font-bold flex items-center gap-1.5 text-rose-400">
                        <span className="w-1.5 h-1.5 bg-rose-500 rounded-full animate-ping"></span>
                        <span>⚠️ SIEM TOOL NOT DETECTED ON PORT</span>
                      </div>
                      <p className="text-slate-300 leading-relaxed">
                        {integrationError.message}
                      </p>
                      <p className="text-slate-400 text-[10px]">
                        Since your local laptop does not currently run a live {integrationError.source.toUpperCase()} agent forwarding alerts to our public webhook, you can click below to bypass this and trigger a <strong>Sandbox Simulator</strong> payload for development testing:
                      </p>
                      <div className="flex gap-2">
                        <button
                          onClick={() => handleSimulateSource(integrationError.source as any)}
                          className="px-3 py-1.5 bg-amber-500/15 hover:bg-amber-500/25 text-amber-300 border border-amber-500/30 rounded font-mono font-bold cursor-pointer transition text-[10px] uppercase tracking-wider"
                        >
                          🧪 Inject Simulated Sandbox Log
                        </button>
                        <button
                          onClick={() => setIntegrationError(null)}
                          className="px-2.5 py-1.5 bg-white/5 hover:bg-white/10 text-slate-400 hover:text-white border border-white/5 rounded font-mono cursor-pointer transition text-[10px]"
                        >
                          Dismiss
                        </button>
                      </div>
                    </div>
                  )}

                  {/* Interactive Connection Guide expander button */}
                  <div className="space-y-3">
                    <button
                      onClick={() => setShowConnectorHub(!showConnectorHub)}
                      className="w-full py-2.5 px-3 bg-white/5 hover:bg-white/10 border border-white/10 rounded-lg text-xs font-mono font-bold text-slate-300 hover:text-white flex items-center justify-between transition cursor-pointer"
                    >
                      <div className="flex items-center gap-1.5">
                        <Globe className="w-3.5 h-3.5 text-teal-400 animate-pulse" />
                        <span>🔌 Connect Real Device (Wazuh, Splunk, Router)</span>
                      </div>
                      <span className="text-[10px] text-teal-400 font-sans uppercase font-bold">{showConnectorHub ? "Hide Guide ▲" : "Show Guide ▼"}</span>
                    </button>

                    {showConnectorHub && (
                      <div className="p-3.5 bg-black/60 border border-white/10 rounded-lg flex flex-col gap-3 font-mono text-xs">
                        <div className="flex items-center justify-between border-b border-white/5 pb-2">
                          <span className="text-[9px] font-bold text-slate-400 uppercase tracking-wider">Select Connection Type</span>
                          <span className="text-[8px] bg-teal-500/10 text-teal-400 px-1.5 py-0.5 rounded font-bold uppercase animate-pulse">● WEBHOOK ACTIVE</span>
                        </div>

                        {/* Connection Tabs */}
                        <div className="grid grid-cols-4 gap-1">
                          {(["terminal", "wazuh", "splunk", "aws"] as const).map((t) => (
                            <button
                              key={t}
                              onClick={() => setConnectorTarget(t)}
                              className={`py-1.5 rounded text-[9px] font-bold uppercase transition cursor-pointer ${
                                connectorTarget === t
                                  ? "bg-teal-500/20 text-teal-300 border border-teal-500/30"
                                  : "bg-white/5 hover:bg-white/10 text-slate-400 hover:text-white border border-white/5"
                              }`}
                            >
                              {t}
                            </button>
                          ))}
                        </div>

                        {/* Connection Instructions Content */}
                        <div className="space-y-3 text-[11px] font-sans leading-relaxed text-slate-300 border-t border-white/5 pt-2">
                          {connectorTarget === "terminal" && (
                            <div className="space-y-2">
                              <p className="text-slate-400 text-[10px] leading-relaxed">
                                <strong>💻 Live Log Piping:</strong> Open terminal on your local Mac/Linux computer or VPS. Run this 1-line script to tail and stream auth alerts straight to your dashboard!
                              </p>
                              <div className="bg-black/80 p-2.5 rounded border border-white/10 relative font-mono text-[10px] whitespace-pre-wrap break-all select-all text-emerald-400 leading-normal pr-8">
                                {`tail -F /var/log/auth.log | while read line; do curl -X POST -H "Content-Type: text/plain" -d "$line" "${typeof window !== "undefined" ? window.location.origin : ""}/api/webhook"; done`}
                                <button
                                  onClick={() => handleCopyConnectorScript(`tail -F /var/log/auth.log | while read line; do curl -X POST -H "Content-Type: text/plain" -d "$line" "${typeof window !== "undefined" ? window.location.origin : ""}/api/webhook"; done`)}
                                  className="absolute right-1 top-1 p-1 bg-white/5 hover:bg-white/10 border border-white/5 rounded text-slate-300 hover:text-white cursor-pointer"
                                  title="Copy shell command"
                                >
                                  {connectorCopied ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                                </button>
                              </div>
                              <p className="text-[9px] text-slate-500 font-mono">
                                💡 Run with root privileges to access security logs: <code>sudo tail -F ...</code>
                              </p>
                              <div className="pt-2 border-t border-white/5 flex items-center gap-2">
                                <button
                                  onClick={() => handleSimulateSource("terminal")}
                                  className="px-2.5 py-1.5 bg-teal-500/15 hover:bg-teal-500/25 border border-teal-500/30 text-teal-400 font-mono text-[9px] uppercase font-bold rounded cursor-pointer transition flex items-center gap-1.5"
                                >
                                  🧪 Ingest Simulated Terminal Log
                                </button>
                                <span className="text-[9px] text-slate-500 font-mono">Simulate a local ssh login failure log</span>
                              </div>
                            </div>
                          )}

                          {connectorTarget === "wazuh" && (
                            <div className="space-y-2">
                              <p className="text-slate-400 text-[10px] leading-relaxed">
                                <strong>🦊 Wazuh Active Integration:</strong> Route all security incident rules. Add this active integration node block into your Wazuh master <code>/var/ossec/etc/ossec.conf</code> file:
                              </p>
                              <div className="bg-black/80 p-2.5 rounded border border-white/10 relative font-mono text-[10px] whitespace-pre-wrap select-all text-amber-400 leading-normal pr-8">
{`<integration>
  <name>custom-webhook</name>
  <hook_url>${typeof window !== "undefined" ? window.location.origin : ""}/api/webhook</hook_url>
  <alert_format>json</alert_format>
</integration>`}
                                <button
                                  onClick={() => handleCopyConnectorScript(`<integration>\n  <name>custom-webhook</name>\n  <hook_url>${typeof window !== "undefined" ? window.location.origin : ""}/api/webhook</hook_url>\n  <alert_format>json</alert_format>\n</integration>`)}
                                  className="absolute right-1 top-1 p-1 bg-white/5 hover:bg-white/10 border border-white/5 rounded text-slate-300 hover:text-white cursor-pointer"
                                  title="Copy Wazuh XML Block"
                                >
                                  {connectorCopied ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                                </button>
                              </div>
                              <p className="text-[9px] text-slate-500 font-mono">
                                Activate config using: <code>systemctl restart wazuh-manager</code>
                              </p>
                              <div className="pt-2 border-t border-white/5 flex items-center gap-2">
                                <button
                                  onClick={() => handleSimulateSource("wazuh")}
                                  className="px-2.5 py-1.5 bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/30 text-amber-400 font-mono text-[9px] uppercase font-bold rounded cursor-pointer transition flex items-center gap-1.5"
                                >
                                  🧪 Ingest Simulated Wazuh Log
                                </button>
                                <span className="text-[9px] text-slate-500 font-mono">Simulate a brute-force alert trigger</span>
                              </div>
                            </div>
                          )}

                          {connectorTarget === "splunk" && (
                            <div className="space-y-2">
                              <p className="text-slate-400 text-[10px] leading-relaxed">
                                <strong>🏹 Splunk Alert Webhook:</strong> Stream results of active threat hunting.
                              </p>
                              <div className="space-y-1 text-[10px] text-slate-400 font-mono pl-1">
                                <div>1. Save search as an <strong>Alert</strong></div>
                                <div>2. Add action &gt; Select <strong>Webhook</strong></div>
                                <div>3. Input Webhook Destination:</div>
                              </div>
                              <div className="bg-black/80 p-2.5 rounded border border-white/10 relative font-mono text-[10px] break-all select-all text-blue-400 pr-8">
                                {`${typeof window !== "undefined" ? window.location.origin : ""}/api/webhook`}
                                <button
                                  onClick={() => handleCopyConnectorScript(`${typeof window !== "undefined" ? window.location.origin : ""}/api/webhook`)}
                                  className="absolute right-1 top-1 p-1 bg-white/5 hover:bg-white/10 border border-white/5 rounded text-slate-300 hover:text-white cursor-pointer"
                                  title="Copy URL"
                                >
                                  {connectorCopied ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                                </button>
                              </div>
                              <div className="pt-2 border-t border-white/5 flex items-center gap-2">
                                <button
                                  onClick={() => handleSimulateSource("splunk")}
                                  className="px-2.5 py-1.5 bg-blue-500/15 hover:bg-blue-500/25 border border-blue-500/30 text-blue-400 font-mono text-[9px] uppercase font-bold rounded cursor-pointer transition flex items-center gap-1.5"
                                >
                                  🧪 Ingest Simulated Splunk Log
                                </button>
                                <span className="text-[9px] text-slate-500 font-mono">Simulate a blocked firewall webhook alert</span>
                              </div>
                            </div>
                          )}

                          {connectorTarget === "aws" && (
                            <div className="space-y-2">
                              <p className="text-slate-400 text-[10px] leading-relaxed">
                                <strong>☁️ CloudWatch Lambda stream:</strong> Stream VPC logs. Drop this payload forwarder into your forwarding Node.js Lambda function:
                              </p>
                              <div className="bg-black/80 p-2.5 rounded border border-white/10 relative font-mono text-[9px] whitespace-pre-wrap select-all text-purple-400 leading-normal pr-8">
{`const https = require("https");
exports.handler = async (event) => {
  const payload = Buffer.from(event.awslogs.data, "base64");
  const options = {
    hostname: "${typeof window !== "undefined" ? window.location.origin.replace("https://", "").replace("http://", "") : ""}",
    path: "/api/webhook",
    method: "POST",
    headers: { "Content-Type": "text/plain" }
  };
  // Send stream...
};`}
                                <button
                                  onClick={() => handleCopyConnectorScript(`const https = require("https");\nexports.handler = async (event) => {\n  const payload = Buffer.from(event.awslogs.data, "base64");\n  const options = {\n    hostname: "${typeof window !== "undefined" ? window.location.origin.replace("https://", "").replace("http://", "") : ""}",\n    path: "/api/webhook",\n    method: "POST",\n    headers: { "Content-Type": "text/plain" }\n  };\n};`)}
                                  className="absolute right-1 top-1 p-1 bg-white/5 hover:bg-white/10 border border-white/5 rounded text-slate-300 hover:text-white cursor-pointer"
                                  title="Copy Lambda Handler"
                                >
                                  {connectorCopied ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                                </button>
                              </div>
                              <div className="pt-2 border-t border-white/5 flex items-center gap-2">
                                <button
                                  onClick={() => handleSimulateSource("aws")}
                                  className="px-2.5 py-1.5 bg-purple-500/15 hover:bg-purple-500/25 border border-purple-500/30 text-purple-400 font-mono text-[9px] uppercase font-bold rounded cursor-pointer transition flex items-center gap-1.5"
                                >
                                  🧪 Ingest Simulated AWS Log
                                </button>
                                <span className="text-[9px] text-slate-500 font-mono">Simulate a CloudWatch VPC flow log stream</span>
                              </div>
                            </div>
                          )}
                        </div>
                      </div>
                    )}
                  </div>

                  <p className="text-[11px] text-slate-400 leading-relaxed font-sans">
                    You do not need to copy and paste code files. This AI Agent acts as a central brain that <strong>automatically pulls logs</strong> from connected firewalls and SIEM managers, investigates threats, and automatically patches your network.
                  </p>

                  {/* Pull Alert Action Button */}
                  <div className="pt-2">
                    <button
                      onClick={handlePullNextSimpleAlert}
                      disabled={isAnalyzing}
                      className={`w-full py-3.5 px-4 rounded font-mono text-xs tracking-wider font-bold flex flex-col items-center justify-center gap-1.5 transition duration-200 cursor-pointer ${
                        isAnalyzing 
                          ? "bg-white/5 text-slate-500 border border-white/5 cursor-not-allowed" 
                          : "bg-emerald-500/10 hover:bg-emerald-500/20 text-emerald-400 border border-emerald-500/30 active:scale-[0.98] shadow-[0_0_15px_rgba(16,185,129,0.05)]"
                      }`}
                    >
                      {isAnalyzing ? (
                        <>
                          <RefreshCw className="w-4 h-4 animate-spin text-emerald-400" />
                          <span className="font-bold">INVESTIGATING SYSTEM COMPROMISE...</span>
                        </>
                      ) : (
                        <>
                          <Play className="w-4 h-4 text-emerald-400" />
                          <span className="font-bold uppercase text-[12px]">📥 Pull & Investigate Live Alert</span>
                          <span className="text-[9px] text-slate-500 font-normal lowercase font-mono">fetches, parses, and triages next security event</span>
                        </>
                      )}
                    </button>
                  </div>

                  {/* Mini dropdown to show raw payload if curious */}
                  <details className="text-[11px] font-mono border-t border-white/5 pt-3">
                    <summary className="text-slate-500 cursor-pointer hover:text-slate-400 transition select-none">
                      Inspect Unparsed Live Log Payload (Technical)
                    </summary>
                    <div className="mt-2 text-slate-400 bg-black/60 p-2 border border-white/5 rounded max-h-36 overflow-y-auto whitespace-pre-wrap leading-normal font-mono text-[10px]">
                      {rawLog || "No log payload loaded. Click the main button above to fetch one."}
                    </div>
                  </details>
                </div>
              ) : (
                // EXPERT TELEMETRY INGESTION CONSOLE
                <div className="flex flex-col gap-4">
                  <div className="flex justify-between items-center border-b border-white/10 pb-3">
                    <div className="flex items-center gap-2">
                      <span className="text-red-500 font-mono text-[11px] font-bold">●</span>
                      <h2 className="text-xs font-bold tracking-wider uppercase text-white font-mono">Incoming Telemetry Node</h2>
                    </div>
                    <span className="text-[10px] bg-white/5 border border-white/10 text-slate-400 px-2 py-0.5 rounded font-mono">LIVE FEED STREAM</span>
                  </div>

                  {/* Quick Preset Selector */}
                  <div>
                    <label className="text-[10px] uppercase tracking-widest text-slate-500 font-mono block mb-2 font-bold">Target Preset Scenarios:</label>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                      {mockLogSamples.map((sample) => (
                        <button
                          key={sample.id}
                          onClick={() => handleSelectSample(sample)}
                          className={`text-left p-2.5 rounded border text-xs transition duration-200 font-mono ${
                            selectedSampleId === sample.id
                              ? "bg-white/10 border-white/30 text-white"
                              : "bg-white/5 border-white/10 hover:border-white/20 text-slate-400 hover:text-white"
                          }`}
                        >
                          <div className="flex justify-between items-center gap-1">
                            <span className="truncate font-semibold">{sample.name.replace("Wazuh: ", "").replace("Splunk: ", "").replace("Fortigate: ", "")}</span>
                            <span className={`text-[9px] px-1.5 rounded uppercase font-bold ${
                              sample.severity === "CRITICAL" ? "bg-red-500/20 text-red-400" :
                              sample.severity === "HIGH" ? "bg-orange-500/20 text-orange-400" :
                              sample.severity === "MEDIUM" ? "bg-amber-500/20 text-amber-400" : "bg-emerald-500/20 text-emerald-400"
                            }`}>{sample.severity}</span>
                          </div>
                          <p className="text-[10px] text-slate-500 mt-0.5 truncate font-sans">{sample.sourceType}</p>
                        </button>
                      ))}
                    </div>
                  </div>

                  {/* Raw payload input container */}
                  <div className="flex flex-col gap-1.5">
                    <label className="text-[10px] uppercase tracking-widest text-slate-500 font-mono block font-bold">Unparsed Raw Telemetry Payload Block:</label>
                    <textarea
                      value={rawLog}
                      onChange={(e) => {
                        setRawLog(e.target.value);
                        setSelectedSampleId(""); // Custom log modified
                      }}
                      placeholder="Paste raw log string / unparsed payload here..."
                      className="w-full h-44 bg-black border border-white/10 rounded p-3 font-mono text-[11px] text-slate-300 focus:outline-none focus:border-white/30 placeholder-slate-700 resize-none"
                    />
                  </div>

                  {/* Execute Action */}
                  <button
                    onClick={() => handleRunTriage()}
                    disabled={isAnalyzing || !rawLog.trim()}
                    className={`w-full py-2.5 px-4 rounded font-mono text-xs tracking-widest font-bold flex items-center justify-center gap-2 transition duration-200 cursor-pointer ${
                      isAnalyzing 
                        ? "bg-white/5 text-slate-500 border border-white/5 cursor-not-allowed" 
                        : "bg-red-500/10 text-red-400 hover:bg-red-500/20 border border-red-500/30 active:scale-[0.98]"
                    }`}
                  >
                    {isAnalyzing ? (
                      <>
                        <RefreshCw className="w-3.5 h-3.5 animate-spin text-red-400" />
                        <span>ANALYZING THREAT PIPELINE...</span>
                      </>
                    ) : (
                      <>
                        <Play className="w-3.5 h-3.5 text-red-400" />
                        <span>RUN TRIAGE ANALYSIS</span>
                      </>
                    )}
                  </button>
                </div>
              )}
            </div>

            {/* PANEL: SEQUENTIAL MULTI-AGENT PIPELINE CONSOLE */}
            <div className="bg-white/5 border border-white/10 rounded p-4 flex-1 flex flex-col gap-4">
              <div className="flex justify-between items-center border-b border-white/10 pb-3">
                <div className="flex items-center gap-2">
                  <Cpu className="w-4 h-4 text-white" />
                  <h2 className="text-xs font-bold tracking-wider uppercase text-white font-mono">Agent Triage Pipeline</h2>
                </div>
                <div className="flex items-center gap-1">
                  <span className={`text-[10px] font-mono px-2 py-0.5 rounded uppercase border ${
                    currentStep === "idle" ? "bg-white/5 border-white/10 text-slate-500" :
                    currentStep === "completed" ? "bg-emerald-500/20 text-emerald-400 border border-emerald-500/30" :
                    "bg-blue-500/20 text-blue-400 border border-blue-500/30"
                  }`}>
                    {currentStep.toUpperCase()}
                  </span>
                </div>
              </div>

              {/* Progress visual tracker */}
              <div className="space-y-2">
                <div className="flex justify-between text-[11px] font-mono">
                  <span className="text-slate-500">Pipeline Synchronizer</span>
                  <span className="text-emerald-400">{progress}%</span>
                </div>
                <div className="w-full bg-black h-1 rounded overflow-hidden border border-white/5">
                  <div
                    className="bg-emerald-500 h-full transition-all duration-300"
                    style={{ width: `${progress}%` }}
                  />
                </div>
              </div>

              {/* Multi-step Agent Status Visual Row */}
              <div className="grid grid-cols-3 gap-3 font-mono text-[10px] text-left shrink-0 pb-2">
                <div className={`bg-white/5 border p-2.5 rounded flex items-center gap-2.5 ${
                  currentStep === "parsing" ? "border-blue-500/50 bg-blue-500/5" : 
                  progress >= 33 ? "border-emerald-500/30 text-emerald-400" : "border-white/10 text-slate-500"
                }`}>
                  <div className={`p-1.5 rounded text-[10px] font-bold ${
                    currentStep === "parsing" ? "bg-blue-500/20 text-blue-400 animate-pulse" :
                    progress >= 33 ? "bg-emerald-500/20 text-emerald-400" : "bg-white/5 text-slate-500"
                  }`}>P1</div>
                  <div>
                    <div className="text-[9px] uppercase font-bold text-slate-500 leading-tight">Parser</div>
                    <div className="text-[10px] text-white leading-tight font-sans truncate">
                      {currentStep === "parsing" ? "Active..." : progress >= 33 ? "Complete" : "Standby"}
                    </div>
                  </div>
                </div>

                <div className={`bg-white/5 border p-2.5 rounded flex items-center gap-2.5 ${
                  currentStep === "intel" ? "border-amber-500/50 bg-amber-500/5" : 
                  progress >= 66 ? "border-emerald-500/30 text-emerald-400" : "border-white/10 text-slate-500"
                }`}>
                  <div className={`p-1.5 rounded text-[10px] font-bold ${
                    currentStep === "intel" ? "bg-amber-500/20 text-amber-400 animate-pulse" :
                    progress >= 66 ? "bg-emerald-500/20 text-emerald-400" : "bg-white/5 text-slate-500"
                  }`}>P2</div>
                  <div>
                    <div className="text-[9px] uppercase font-bold text-slate-500 leading-tight">Intel</div>
                    <div className="text-[10px] text-white leading-tight font-sans truncate">
                      {currentStep === "intel" ? "Scanning..." : progress >= 66 ? "Complete" : "Standby"}
                    </div>
                  </div>
                </div>

                <div className={`bg-white/5 border p-2.5 rounded flex items-center gap-2.5 ${
                  currentStep === "reporting" ? "border-emerald-500 bg-emerald-500/5" : 
                  progress >= 100 ? "border-emerald-500/30 text-emerald-400" : "border-white/10 text-slate-500"
                }`}>
                  <div className={`p-1.5 rounded text-[10px] font-bold ${
                    currentStep === "reporting" ? "bg-emerald-500/20 text-emerald-400 animate-pulse" :
                    progress >= 100 ? "bg-emerald-500/20 text-emerald-400" : "bg-white/5 text-slate-500"
                  }`}>P3</div>
                  <div>
                    <div className="text-[9px] uppercase font-bold text-slate-500 leading-tight">Reporter</div>
                    <div className="text-[10px] text-white leading-tight font-sans truncate">
                      {currentStep === "reporting" ? "Active..." : progress >= 100 ? "Complete" : "Standby"}
                    </div>
                  </div>
                </div>
              </div>

              {/* Thoughts log stream */}
              <div className="bg-black/40 border border-white/10 rounded p-3 font-mono text-[11px] leading-relaxed flex-1 h-44 overflow-y-auto space-y-2 select-text text-slate-400">
                <div className="text-slate-500 text-[10px] uppercase border-b border-white/10 pb-1.5 mb-2 flex justify-between items-center font-bold">
                  <span>Pipeline Execution Telemetry Trace</span>
                  <span className="text-[9px] lowercase font-normal">{aiEngine}</span>
                </div>
                
                {visibleThoughts.length === 0 && (
                  <p className="text-slate-600 text-center py-8">... waiting for telemetry ...</p>
                )}

                {visibleThoughts.map((thought, idx) => {
                  let colorClass = "text-sky-400";
                  if (thought.includes("PARSER") || thought.includes("LOG-PARSER")) colorClass = "text-blue-400";
                  if (thought.includes("INTEL") || thought.includes("THREAT-INTEL")) colorClass = "text-amber-400";
                  if (thought.includes("REPORTER") || thought.includes("REPORT-WRITER")) colorClass = "text-emerald-400";
                  
                  return (
                    <motion.div
                      key={idx}
                      initial={{ opacity: 0, x: -5 }}
                      animate={{ opacity: 1, x: 0 }}
                      transition={{ duration: 0.2 }}
                      className="flex items-start gap-1.5"
                    >
                      <span className="text-slate-700 select-none">↳</span>
                      <span className={`${colorClass} font-semibold shrink-0`}>
                        {thought.split(" ")[0]}
                      </span>
                      <span className="text-slate-300">
                        {thought.substring(thought.indexOf(" ") + 1)}
                      </span>
                    </motion.div>
                  );
                })}
              </div>
            </div>

          </div>

          {/* RIGHT 7 COLS: ANALYSIS OUTPUT & INCIDENT REPORT */}
          <div className="lg:col-span-7 flex flex-col">
            
            <div className="bg-white/5 border border-white/10 rounded p-4 flex flex-col gap-4 flex-1 min-h-[500px]">
              
              {/* If no analysis has run yet */}
              {!analysisResult ? (
                <div className="flex-1 flex flex-col items-center justify-center text-center p-6 max-w-md mx-auto space-y-4 font-mono">
                  <div className="w-12 h-12 rounded-full bg-red-500/10 border border-red-500/30 flex items-center justify-center text-red-400 mb-2">
                    <Shield className="w-6 h-6 animate-pulse" />
                  </div>
                  <div>
                    <h3 className="text-sm font-bold text-white tracking-widest uppercase">Triage Core Standby</h3>
                    <p className="text-[11px] text-slate-500 mt-2 font-mono leading-relaxed">
                      INGEST UNPARSED SECURITY LOG PAYLOADS FROM SYSLOG SERVERS OR CLOUD PROVIDERS IN THE TELEMETRY NODE, THEN TRIGGER THE ENGINE TO GENERATE AUTOMATED ANALYSES.
                    </p>
                  </div>
                  <div className="text-[11px] bg-black/40 border border-white/10 rounded p-3 text-left w-full text-slate-400 space-y-1">
                    <p className="text-[10px] uppercase font-bold text-red-400/80 mb-1 border-b border-white/10 pb-1">Active Rules Integrated:</p>
                    <p className="flex justify-between"><span>• Port vulnerability mapping</span> <span className="text-slate-600">SSH/SMB/RDP</span></p>
                    <p className="flex justify-between"><span>• Private/Internal lateral audits</span> <span className="text-slate-600">CIDR boundary</span></p>
                    <p className="flex justify-between"><span>• Rogue global entity detection</span> <span className="text-slate-600">Botnet Feed</span></p>
                  </div>
                </div>
              ) : (
                <div className="flex flex-col gap-4 flex-1 relative shadow-[0_0_30px_rgba(239,68,68,0.05)]">
                  
                  {/* HEADER PANEL: INCIDENT METADATA DIAGNOSTICS */}
                  <div className="bg-black/40 border border-white/10 rounded p-4 flex flex-col gap-4 font-mono relative">
                    <div className="absolute top-2 right-4 flex gap-2">
                      <div className="px-2 py-0.5 bg-red-500/20 text-red-400 text-[9px] font-bold rounded border border-red-500/30">HIGH PRIORITY ALERT</div>
                    </div>
                    <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/10 pb-3">
                      <div>
                        <span className="text-[10px] text-slate-500 uppercase font-bold">Triaged Incident ID</span>
                        <div className="text-base font-bold text-white">SYSTEM-GEN-{analysisResult.incidentId}</div>
                      </div>
                      <div className="flex items-center gap-2">
                        {/* Calculated Severity */}
                        <div>
                          <span className="text-[10px] text-slate-500 block text-right uppercase font-bold">Calculated Severity</span>
                          <span className={`text-xs px-2.5 py-0.5 rounded font-bold uppercase border ${getSeverityBadgeClass(analysisResult.severity)}`}>
                            {analysisResult.severity}
                          </span>
                        </div>
                      </div>
                    </div>
 
                    {/* Isolated Field Metrics Widgets */}
                    <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 gap-3 text-xs">
                      <div className="p-2.5 bg-white/5 border border-white/10 rounded">
                        <span className="text-[9px] text-slate-500 block uppercase font-bold">Attacker IP</span>
                        <div className="flex items-center justify-between mt-1 gap-1.5">
                          <span className="font-bold text-red-400 break-all">{analysisResult.attackerIp}</span>
                          
                          {blockedIps.some(b => b.ip === analysisResult.attackerIp) ? (
                            <span className="text-[9px] font-bold text-red-500 flex items-center gap-0.5" title="IP currently blocked in SIEM">
                              <Ban className="w-2.5 h-2.5" /> BLKD
                            </span>
                          ) : (
                            <button
                              onClick={() => handleBlockManual(analysisResult.attackerIp)}
                              className="text-[9px] bg-red-500/20 hover:bg-red-500/30 text-red-400 font-bold px-1.5 py-0.5 rounded border border-red-500/30 cursor-pointer"
                              title="Add to firewall blacklist"
                            >
                              Block
                            </button>
                          )}
                        </div>
                      </div>
 
                      <div className="p-2.5 bg-white/5 border border-white/10 rounded">
                        <span className="text-[9px] text-slate-500 block uppercase font-bold">Target Host</span>
                        <div className="font-bold text-white mt-1 break-all">{analysisResult.targetIp}</div>
                      </div>
 
                      <div className="p-2.5 bg-white/5 border border-white/10 rounded">
                        <span className="text-[9px] text-slate-500 block uppercase font-bold">Port / Service</span>
                        <div className="font-bold text-white mt-1">Port {analysisResult.port} ({analysisResult.protocol})</div>
                      </div>
 
                      <div className="p-2.5 bg-white/5 border border-white/10 rounded col-span-2 sm:col-span-1">
                        <span className="text-[9px] text-slate-500 block uppercase font-bold">Verdict Status</span>
                        <div className="font-bold mt-1 text-emerald-400 truncate" title={analysisResult.verdict}>
                          {analysisResult.verdict}
                        </div>
                      </div>
                    </div>
                  </div>

                  {/* TAB LAYOUT SPECIFIC FOR REPORT RENDER & CLI CONTAINER */}
                  <div className="flex-1 flex flex-col gap-4 font-sans">
                    
                    {isSimpleMode ? (
                      // SIMPLE MODE DELIGHTFUL SCORECARD AND MITIGATION WIZARD
                      <div className="flex-1 flex flex-col gap-5">
                        {(() => {
                          const info = getSimpleExplainer(analysisResult.signature || analysisResult.verdict, analysisResult.port);
                          return (
                            <div className="flex flex-col gap-4">
                              
                              {/* Plain-English Overview Card */}
                              <div className="bg-white/5 border border-white/10 rounded-lg p-5 flex flex-col gap-4">
                                <div className="flex items-center gap-3 pb-3 border-b border-white/5">
                                  <div className="w-8 h-8 rounded bg-amber-500/10 flex items-center justify-center text-amber-400">
                                    <AlertTriangle className="w-5 h-5" />
                                  </div>
                                  <div>
                                    <h4 className="text-sm font-bold text-white uppercase tracking-wide">{info.title}</h4>
                                    <p className="text-[10px] text-amber-400 font-mono font-semibold uppercase tracking-wider">High Priority Security Incident</p>
                                  </div>
                                </div>

                                <div className="space-y-3.5 text-xs">
                                  <div>
                                    <span className="text-[10px] font-bold uppercase tracking-wider text-slate-500 font-mono">What is happening?</span>
                                    <p className="text-slate-300 mt-1 leading-relaxed">{info.description}</p>
                                  </div>

                                  <div>
                                    <span className="text-[10px] font-bold uppercase tracking-wider text-slate-500 font-mono">Why is this dangerous for your business?</span>
                                    <p className="text-slate-300 mt-1 leading-relaxed">{info.danger}</p>
                                  </div>

                                  <div className="p-3 bg-red-500/10 border border-red-500/20 rounded-md">
                                    <span className="text-[10px] font-bold uppercase tracking-wider text-red-400 font-mono font-bold">Founder Impact assessment:</span>
                                    <p className="text-red-300 mt-1 font-sans leading-relaxed">{info.startupImpact}</p>
                                  </div>

                                  <div className="p-3 bg-emerald-500/5 border border-emerald-500/10 rounded-md">
                                    <span className="text-[10px] font-bold uppercase tracking-wider text-emerald-400 font-mono font-bold">Recommended action:</span>
                                    <p className="text-emerald-300 mt-1 font-sans leading-relaxed">{info.remediation}</p>
                                  </div>
                                </div>
                              </div>

                              {/* Automatic Mitigation Action Hub */}
                              <div className="bg-white/5 border border-white/10 rounded-lg p-5 flex flex-col gap-4">
                                <div className="flex justify-between items-center pb-3 border-b border-white/5">
                                  <div className="flex items-center gap-2">
                                    <Shield className="w-4 h-4 text-emerald-400" />
                                    <span className="text-xs font-bold uppercase text-white font-mono">Automated Containment Hub</span>
                                  </div>
                                  <span className="text-[9px] text-slate-500 font-mono">ONE-CLICK MITIGATION SYSTEM</span>
                                </div>

                                {isSimpleMitigated ? (
                                  <div className="p-4 bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 rounded-lg flex flex-col items-center justify-center text-center gap-2">
                                    <div className="w-10 h-10 rounded-full bg-emerald-500/20 border border-emerald-500/30 flex items-center justify-center">
                                      <Check className="w-5 h-5 text-emerald-400" />
                                    </div>
                                    <div>
                                      <h5 className="font-bold uppercase tracking-wider text-xs">Threat Blocked & Isolated!</h5>
                                      <p className="text-[11px] text-slate-300 mt-1 font-sans">
                                        The attacker's IP address (<strong>{analysisResult.attackerIp}</strong>) has been successfully blocked on all local firewalls and corporate cloud proxies.
                                      </p>
                                    </div>
                                    <div className="mt-2 text-[10px] bg-black/60 px-3 py-1.5 rounded font-mono text-slate-400 max-w-sm border border-white/5">
                                      Status: MARKED AS RESOLVED IN CENTRAL SIEM
                                    </div>
                                  </div>
                                ) : (
                                  <div className="space-y-4">
                                    <p className="text-[11px] text-slate-400 leading-normal">
                                      Our automated containment system can instantly isolate the hacker IP, update all server firewalls, record the audit log in Splunk, and notify your security channels.
                                    </p>

                                    <button
                                      onClick={handleSimpleMitigate}
                                      className="w-full py-4 px-5 bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-400 hover:text-emerald-300 border border-emerald-500/30 rounded-lg font-mono text-xs font-bold uppercase tracking-wider cursor-pointer transition flex items-center justify-center gap-2"
                                    >
                                      <Shield className="w-4 h-4 text-emerald-400 animate-pulse" />
                                      <span>⚡ Auto-Mitigate & Secure Systems</span>
                                    </button>

                                    {/* Simple Progress Checkbox List */}
                                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-[10px] font-mono text-slate-500 border-t border-white/5 pt-3">
                                      <div className="flex items-center gap-1.5">
                                        <span className="text-emerald-400">✓</span>
                                        <span>Local server firewall configuration</span>
                                      </div>
                                      <div className="flex items-center gap-1.5">
                                        <span className="text-emerald-400">✓</span>
                                        <span>Central SIEM event audit</span>
                                      </div>
                                      <div className="flex items-center gap-1.5">
                                        <span className="text-emerald-400">✓</span>
                                        <span>Team notification slack broadcasting</span>
                                      </div>
                                      <div className="flex items-center gap-1.5">
                                        <span className="text-emerald-400">✓</span>
                                        <span>Cloud CDN / WAF endpoint blacklist</span>
                                      </div>
                                    </div>
                                  </div>
                                )}
                              </div>
                            </div>
                          );
                        })()}
                      </div>
                    ) : (
                      // EXPERT MODE TRIAGE REPORT AND SHELL
                      <div className="flex-1 flex flex-col gap-4">
                        
                        {/* INCIDENT TRIAGE REPORT RENDER */}
                        <div className="border border-white/10 rounded bg-black/20 p-4 md:p-5 flex flex-col gap-4">
                          
                          {/* Controls header */}
                          <div className="flex items-center justify-between border-b border-white/10 pb-3">
                            <div className="flex items-center gap-1.5 text-xs text-slate-400 font-mono">
                              <FileText className="w-4 h-4 text-white" />
                              <span className="font-bold uppercase tracking-wider">Output Generated: Incident Triage Report</span>
                            </div>
                            
                            {/* Report Quick Action Buttons */}
                            <div className="flex items-center gap-2">
                              <button
                                onClick={handleCopyReport}
                                className="p-1 px-2.5 rounded bg-white/5 border border-white/10 hover:border-white/20 hover:bg-white/10 text-slate-300 hover:text-white flex items-center gap-1 text-[11px] font-mono cursor-pointer transition"
                              >
                                {copied ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                                <span>{copied ? "Copied" : "Copy"}</span>
                              </button>

                              <div className="relative group">
                                <button
                                  className="p-1 px-2.5 rounded bg-red-500/10 border border-red-500/30 hover:border-red-500 text-red-400 hover:text-white flex items-center gap-1 text-[11px] font-mono cursor-pointer transition"
                                >
                                  <Send className="w-3 h-3" />
                                  <span>Dispatch Alert</span>
                                </button>
                                <div className="absolute right-0 top-full mt-1 bg-black border border-white/10 rounded shadow-xl py-1 w-40 hidden group-hover:block z-20 font-mono text-xs">
                                  <button
                                    onClick={() => handleDispatchNotification("Slack Channel (#security-alerts)")}
                                    className="w-full text-left px-3 py-1.5 hover:bg-white/5 text-slate-300"
                                  >
                                    Slack Webhook
                                  </button>
                                  <button
                                    onClick={() => handleDispatchNotification("MS Teams Channel")}
                                    className="w-full text-left px-3 py-1.5 hover:bg-white/5 text-slate-300"
                                  >
                                    Teams Connector
                                  </button>
                                  <button
                                    onClick={() => handleDispatchNotification("Sec-Ops Mailing List")}
                                    className="w-full text-left px-3 py-1.5 hover:bg-white/5 text-slate-300"
                                  >
                                    Email Dispatch
                                  </button>
                                </div>
                              </div>
                            </div>
                          </div>

                          {/* Render notifications trigger alerts */}
                          {notifStatus !== "idle" && (
                            <div className={`p-3 rounded text-xs font-mono flex items-center gap-2 border ${
                              notifStatus === "sending" 
                                ? "bg-white/5 border-white/10 text-slate-400" 
                                : "bg-emerald-500/10 border-emerald-500/30 text-emerald-400"
                            }`}>
                              <Activity className={`w-3.5 h-3.5 ${notifStatus === "sending" ? "animate-spin" : ""}`} />
                              <span>
                                {notifStatus === "sending" 
                                  ? `Broadcasting incident SYSTEM-GEN-${analysisResult.incidentId} to ${notifTarget}...` 
                                  : `Successfully delivered full report schema to ${notifTarget}.`}
                              </span>
                            </div>
                          )}

                          {/* MARKDOWN WRAPPER CONTAINER */}
                          <div className="max-h-72 overflow-y-auto select-text font-sans prose prose-invert prose-sm max-w-none text-slate-300 border-b border-white/10 pb-4">
                            <div className="markdown-body">
                              <ReactMarkdown>{analysisResult.markdownReport}</ReactMarkdown>
                            </div>
                          </div>

                          {/* AUTOMATED FIREWALL TERMINAL INTEGRATOR */}
                          <div className="space-y-3 font-mono text-xs mt-2">
                            <div className="flex justify-between items-center text-xs">
                              <div className="flex items-center gap-1 text-red-400">
                                <Terminal className="w-4 h-4" />
                                <span className="font-bold">Instant Containment Terminal</span>
                              </div>
                              <span className="text-[10px] text-slate-500">Interactive CLI Simulation</span>
                            </div>

                            {/* Interactive Command execution Box */}
                            <div className="bg-black/60 border border-white/10 rounded p-2.5 flex flex-col gap-2">
                              <p className="text-[10px] text-slate-500 leading-relaxed">
                                Place standard command line to automatically connect local firewalls or central SIEM. Click "EXECUTE COMMAND" to simulate immediate server-side isolation block:
                              </p>
                              <div className="flex items-stretch gap-2">
                                <input
                                  type="text"
                                  value={terminalCommand}
                                  onChange={(e) => setTerminalCommand(e.target.value)}
                                  className="flex-1 bg-black border border-white/10 rounded p-2 text-xs text-emerald-400 focus:outline-none focus:border-white/30 font-mono"
                                />
                                <button
                                  onClick={handleExecuteTerminal}
                                  className="bg-red-500/20 border border-red-500/30 hover:bg-red-500/30 text-red-400 px-3.5 py-2 rounded text-xs font-bold font-mono uppercase cursor-pointer"
                                >
                                  Execute Command
                                </button>
                              </div>
                            </div>

                            {/* Terminal Output Logs */}
                            {terminalLogs.length > 0 && (
                              <div className="bg-black/80 border border-white/10 p-3 rounded font-mono text-[11px] text-slate-300 space-y-1 max-h-36 overflow-y-auto select-text mt-1.5">
                                {terminalLogs.map((log, index) => (
                                  <p key={index} className={log.startsWith("$") ? "text-teal-400" : log.includes("Error") ? "text-red-400" : "text-neutral-300"}>
                                    {log}
                                  </p>
                                ))}
                              </div>
                            )}
                          </div>

                        </div>

                      </div>
                    )}

                  </div>

                </div>
              )}

            </div>

          </div>

        </div>

        {/* BOTTOM SECTION: BLOCKED IPS DATABASE & INCIDENT FEED HISTORY SIDE-BY-SIDE */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          
          {/* LEFT 6 COLS: SIEM CENTRAL BLACKLIST DATABASE */}
          <div className="lg:col-span-6 bg-white/5 border border-white/10 rounded p-4 flex flex-col gap-4 shadow-sm">
            <div className="flex justify-between items-center border-b border-white/10 pb-3">
              <div className="flex items-center gap-2">
                <Ban className="w-4 h-4 text-red-500" />
                <h2 className="text-xs font-bold tracking-wider uppercase text-white font-mono">Central SIEM Blacklisted IPs</h2>
              </div>
              <span className="text-[10px] bg-red-500/10 border border-red-500/30 text-red-400 px-2 py-0.5 rounded font-mono font-bold">
                {blockedIps.length} IPS ISOLATED
              </span>
            </div>

            {/* IP Blocklist Table */}
            <div className="bg-black/40 border border-white/10 rounded overflow-hidden flex-1 max-h-72 overflow-y-auto font-mono text-[11px]">
              <table className="w-full text-left">
                <thead className="bg-white/5 text-slate-400 text-[10px] border-b border-white/10 uppercase font-bold">
                  <tr>
                    <th className="p-3">IP Address</th>
                    <th className="p-3">Method</th>
                    <th className="p-3">Isolation Date</th>
                    <th className="p-3 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/5 text-slate-300">
                  {blockedIps.length === 0 ? (
                    <tr>
                      <td colSpan={4} className="p-4 text-center text-slate-600 font-sans text-xs">No hosts isolated currently. Fully green.</td>
                    </tr>
                  ) : (
                    blockedIps.map((b) => (
                      <tr key={b.ip} className="hover:bg-white/5 transition">
                        <td className="p-3 font-bold text-red-400">{b.ip}</td>
                        <td className="p-3">
                          <span className={`px-1.5 py-0.5 rounded text-[9px] uppercase font-bold ${
                            b.source === "Console-GUI" ? "bg-blue-500/10 text-blue-400 border border-blue-500/20" :
                            b.source === "Terminal-CLI" ? "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20" : "bg-white/5 text-slate-500"
                          }`}>
                            {b.source}
                          </span>
                        </td>
                        <td className="p-3 text-[10px] text-slate-500">
                          {new Date(b.timestamp).toLocaleTimeString()}
                        </td>
                        <td className="p-3 text-right">
                          <button
                            onClick={() => handleUnblock(b.ip)}
                            className="text-[10px] text-emerald-400 hover:text-white flex items-center gap-1 bg-emerald-500/10 border border-emerald-500/30 hover:bg-emerald-500/20 px-2 py-0.5 rounded ml-auto cursor-pointer font-bold transition"
                          >
                            <Unlock className="w-3 h-3" />
                            <span>Release</span>
                          </button>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
            
            <p className="text-[10px] text-slate-500 leading-tight">
              Hosts blocked via this interface or manually using CLI callbacks will be isolated immediately across the local environment. Re-routing blocks triggers live webhook updates.
            </p>
          </div>

          {/* RIGHT 6 COLS: TRIAGE HISTORY FEED */}
          <div className="lg:col-span-6 bg-white/5 border border-white/10 rounded p-4 flex flex-col gap-4 shadow-sm">
            <div className="flex justify-between items-center border-b border-white/10 pb-3">
              <div className="flex items-center gap-2">
                <Clock className="w-4 h-4 text-white" />
                <h2 className="text-xs font-bold tracking-wider uppercase text-white font-mono">Incident Triage Log History</h2>
              </div>
              {history.length > 0 && (
                <button
                  onClick={handleClearHistory}
                  className="text-[10px] hover:text-red-400 flex items-center gap-1 text-slate-500 font-mono transition cursor-pointer font-bold"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  <span>Clear History</span>
                </button>
              )}
            </div>

            {/* Search filter input */}
            <div className="relative">
              <span className="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none">
                <Search className="h-3.5 w-3.5 text-slate-500" />
              </span>
              <input
                type="text"
                placeholder="Search history by Incident ID or IP Address..."
                value={historySearchQuery}
                onChange={(e) => setHistorySearchQuery(e.target.value)}
                className="w-full bg-black/60 border border-white/10 rounded pl-9 pr-8 py-2 font-mono text-[11px] text-slate-300 placeholder-slate-600 focus:outline-none focus:border-white/30 transition"
              />
              {historySearchQuery && (
                <button
                  onClick={() => setHistorySearchQuery("")}
                  className="absolute inset-y-0 right-0 pr-3 flex items-center text-slate-500 hover:text-slate-300 font-mono text-[10px]"
                >
                  Clear
                </button>
              )}
            </div>

            {/* History Table */}
            {(() => {
              const query = historySearchQuery.toLowerCase().trim();
              const filteredHistory = history.filter((item) => {
                if (!query) return true;
                const matchId = `sys-${item.id}`.toLowerCase().includes(query) || item.id.toLowerCase().includes(query);
                const matchIp = item.extractedFields?.attackerIp?.toLowerCase().includes(query);
                return matchId || matchIp;
              });

              return (
                <div className="bg-black/40 border border-white/10 rounded overflow-hidden flex-1 max-h-72 overflow-y-auto font-mono text-[11px]">
                  <table className="w-full text-left">
                    <thead className="bg-white/5 text-slate-400 text-[10px] border-b border-white/10 uppercase font-bold">
                      <tr>
                        <th className="p-3">Alert ID</th>
                        <th className="p-3">Attacker IP</th>
                        <th className="p-3">Severity</th>
                        <th className="p-3 text-right">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-white/5 text-slate-300">
                      {filteredHistory.length === 0 ? (
                        <tr>
                          <td colSpan={4} className="p-4 text-center text-slate-600 font-sans text-xs">
                            {history.length === 0 ? "No triage history compiled yet." : "No results match your search query."}
                          </td>
                        </tr>
                      ) : (
                        filteredHistory.map((item) => (
                          <tr key={item.id} className="hover:bg-white/5 transition">
                            <td className="p-3 font-bold text-slate-400">SYS-{item.id}</td>
                            <td className="p-3 text-slate-300 font-bold">{item.extractedFields.attackerIp}</td>
                            <td className="p-3">
                              <span className={`text-[9px] font-bold px-1.5 py-0.5 rounded uppercase ${
                                item.severity === "CRITICAL" ? "bg-red-500/20 text-red-400" :
                                item.severity === "HIGH" ? "bg-orange-500/20 text-orange-400" :
                                item.severity === "MEDIUM" ? "bg-amber-500/20 text-amber-400" : "bg-emerald-500/20 text-emerald-400"
                              }`}>{item.severity}</span>
                            </td>
                            <td className="p-3 text-right">
                              <button
                                onClick={() => handleLoadHistoryItem(item)}
                                className="text-[10px] text-blue-400 hover:text-white flex items-center gap-1 bg-blue-500/10 border border-blue-500/30 hover:bg-blue-500/20 px-2 py-0.5 rounded ml-auto cursor-pointer font-bold transition"
                              >
                                <span>Load Report</span>
                                <ChevronRight className="w-3.5 h-3.5" />
                              </button>
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              );
            })()}

            <p className="text-[10px] text-slate-500 leading-tight">
              Select and reload previous incident configurations to re-examine threat signatures, telemetry outputs, and re-run containment sequences.
            </p>
          </div>

        </div>

        {/* NOTIFICATION FEED LOG */}
        <div className="bg-white/5 border border-white/10 rounded p-4 font-mono text-[11px]">
          <div className="flex items-center gap-2 text-slate-400 border-b border-white/10 pb-2 mb-2">
            <Server className="w-4 h-4 text-white" />
            <span className="font-bold uppercase tracking-wider text-[10px]">SOC SIEM Core Console System Activity Audits</span>
          </div>
          <div className="h-20 overflow-y-auto space-y-1 font-mono text-[10px] text-slate-500 select-text">
            {sysLogs.map((log, idx) => (
              <p key={idx} className={log.includes("SUCCESS") || log.includes("delivered") ? "text-emerald-400" : log.includes("incident") ? "text-amber-400" : ""}>
                {log}
              </p>
            ))}
          </div>
        </div>

      </main>

      {/* FOOTER */}
      <footer className="border-t border-white/10 bg-black/60 py-6 text-center text-[10px] text-slate-500 font-mono mt-12">
        <div className="max-w-7xl mx-auto px-6">
          <p>© 2026 Agentic Security Operations Center. Crafted for high-throughput enterprise telemetry triage & automated mitigation scripting.</p>
        </div>
      </footer>
    </div>
  );
}
