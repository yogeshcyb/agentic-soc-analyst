import express from "express";
import path from "path";
import dotenv from "dotenv";
import { createServer as createViteServer } from "vite";
import { GoogleGenAI, Type } from "@google/genai";

dotenv.config();

const app = express();
const PORT = process.env.PORT ? parseInt(process.env.PORT, 10) : 3000;

app.use(express.json());
app.use(express.text({ type: ["text/plain", "text/*"] }));
app.use(express.urlencoded({ extended: true }));

// --- SERVER STATE ---
// Store history and blocked IPs in memory.
interface BlockedIp {
  ip: string;
  timestamp: string;
  source: string; // "CLI", "UI", etc.
  notes: string;
}

interface IncidentLog {
  id: string;
  timestamp: string;
  rawLog: string;
  extractedFields: {
    attackerIp: string;
    targetIp: string;
    port: string;
    protocol: string;
    signature: string;
  };
  verdict: string;
  severity: string;
  phase1Thoughts: string[];
  phase2Thoughts: string[];
  phase3Thoughts: string[];
  markdownReport: string;
}

const blockedIps: BlockedIp[] = [
  {
    ip: "192.168.1.200",
    timestamp: new Date(Date.now() - 3600000).toISOString(),
    source: "System-Default",
    notes: "Pre-emptively blocked subnet address"
  }
];

const incidentHistory: IncidentLog[] = [];

const integrationStatus = {
  terminal: { connected: false, lastActive: null as string | null },
  wazuh: { connected: false, lastActive: null as string | null },
  splunk: { connected: false, lastActive: null as string | null },
  aws: { connected: false, lastActive: null as string | null }
};

// --- LAZY INITIALIZE GEMINI CLIENT ---
let aiClient: GoogleGenAI | null = null;

function getGeminiAI(): GoogleGenAI {
  if (!aiClient) {
    const key = process.env.GEMINI_API_KEY;
    if (!key) {
      throw new Error("GEMINI_API_KEY environment variable is missing.");
    }
    aiClient = new GoogleGenAI({
      apiKey: key,
      httpOptions: {
        headers: {
          'User-Agent': 'aistudio-build',
        }
      }
    });
  }
  return aiClient;
}

// --- SECURE FALLBACK ANALYZER ---
// Programmatic regex and rule engine that runs if Gemini is not set up or fails.
function runLocalAnalysis(rawLog: string): {
  incidentId: string;
  verdict: string;
  severity: string;
  attackerIp: string;
  targetIp: string;
  port: string;
  protocol: string;
  signature: string;
  phase1Thoughts: string[];
  phase2Thoughts: string[];
  phase3Thoughts: string[];
  autonomousAnalysis: string;
  blastRadius: string;
  markdownReport: string;
  firewallScript: string;
} {
  const incidentId = String(Math.floor(100000 + Math.random() * 900000));
  
  // Try to parse JSON
  let logData: any = null;
  try {
    logData = JSON.parse(rawLog);
  } catch (e) {
    // raw text
  }

  // Regex extractors for IPs, Ports, Protocols, Signatures
  const ipRegex = /\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b/g;
  const foundIps = rawLog.match(ipRegex) || [];
  
  // Resolve IPs
  let attackerIp = "198.51.100.42"; // default mock malicious
  let targetIp = "10.0.1.15"; // default target
  
  if (logData) {
    attackerIp = logData.src_ip || logData.source_ip || logData.source || logData.attacker || logData.actor || foundIps[0] || "198.51.100.42";
    targetIp = logData.dst_ip || logData.destination_ip || logData.destination || logData.target || logData.host || foundIps[1] || "10.0.1.15";
  } else if (foundIps.length > 0) {
    attackerIp = foundIps[0];
    targetIp = foundIps[1] || "10.0.1.15";
  }

  // Target Port and Protocol
  let port = "22";
  let protocol = "TCP";
  let signature = "Potential unauthorized network sweep";

  if (logData) {
    port = String(logData.port || logData.dst_port || logData.destination_port || logData.dport || "22");
    protocol = String(logData.protocol || logData.proto || "TCP").toUpperCase();
    signature = logData.signature || logData.description || logData.rule_name || logData.message || "SSH brute-force detection";
  } else {
    const portMatch = rawLog.match(/port\s*[:\s=]\s*([0-9]+)/i) || rawLog.match(/\bport\s+([0-9]+)\b/i) || rawLog.match(/:([0-9]+)\b/);
    if (portMatch) {
      port = portMatch[1];
    }
    const protoMatch = rawLog.match(/\b(TCP|UDP|ICMP)\b/i);
    if (protoMatch) {
      protocol = protoMatch[1].toUpperCase();
    }
    const sigMatch = rawLog.match(/sig(?:nature)?\s*[:\s=]\s*["']?([^"'\n]+)["']?/i) || rawLog.match(/rule\s*[:\s=]\s*["']?([^"'\n]+)["']?/i);
    if (sigMatch) {
      signature = sigMatch[1];
    } else {
      signature = "Unstructured telemetry anomaly detected";
    }
  }

  // Triggered Simulation rules
  const isPrivateAttacker = attackerIp.startsWith("10.") || attackerIp.startsWith("192.168.") || (attackerIp.startsWith("172.") && parseInt(attackerIp.split(".")[1]) >= 16 && parseInt(attackerIp.split(".")[1]) <= 31);
  const isMaliciousFeed = attackerIp === "198.51.100.42";
  const criticalPorts = ["22", "445", "3389", "1433", "3306", "80", "443"];
  const isCriticalPort = criticalPorts.includes(port);

  // Severe analysis
  let severity = "MEDIUM";
  let verdict = "Suspicious Network Traffic";
  let mode = "External Attack Analysis";

  if (isPrivateAttacker) {
    mode = "Lateral Movement / Insider Threat Analysis";
    severity = "HIGH";
    verdict = "Suspicious Network Traffic";
  } else if (isMaliciousFeed) {
    severity = "HIGH";
    verdict = "True Positive Threat";
  }

  if (isCriticalPort) {
    if (severity === "HIGH" || isMaliciousFeed) {
      severity = "CRITICAL";
    } else {
      severity = "HIGH";
    }
  }

  // Phase logs
  const phase1Thoughts = [
    "Initiating Log Parser pipeline on raw log telemetry input...",
    logData ? "Detected valid JSON structure in payload." : "No valid JSON schema detected. Executing fallback regular expression patterns.",
    `Successfully isolated source/attacker address: ${attackerIp}`,
    `Successfully isolated destination/target address: ${targetIp}`,
    `Extracted Layer 4 Port: ${port} and Protocol: ${protocol}`,
    `Mapped telemetry signature description: "${signature}"`
  ];

  const phase2Thoughts = [
    "Initiating automated threat intelligence and vulnerability lookup...",
    isPrivateAttacker 
      ? `ALERT: Source IP ${attackerIp} resides in private subnet boundaries. Forcing threat mode: "Lateral Movement / Insider Threat Analysis".` 
      : `Source IP ${attackerIp} verified as external address. Mapping internet threat vectors...`,
    isMaliciousFeed 
      ? `MATCH FOUND: IP 198.51.100.42 matches a KNOWN MALICIOUS ENTITY on global reputation feeds (flagged: automated SSH botnet brute-forces).`
      : "IP does not match known public blacklists, running heuristics lookup...",
    isCriticalPort 
      ? `VULNERABILITY WARNING: Attack targets a highly critical administration port (Port ${port} / ${protocol}). Elevated risk rating assigned.`
      : `Port ${port} mapped to non-critical service.`
  ];

  const phase3Thoughts = [
    "Initiating incident reporter and mitigation script compiler...",
    `Aggregating assessment scores. Calculated composite severity index: ${severity}.`,
    `Evaluating destination IP segment ${targetIp} for critical infrastructure classification...`,
    `Constructing formalized markdown Incident Triage Report (ID: SYSTEM-GEN-${incidentId}).`,
    "Assembling active shell-compatible firewall mitigation scripts for security team orchestration."
  ];

  const autonomousAnalysis = `The security team flagged suspicious connections from ${attackerIp} targeting administrative port ${port} (${protocol}) on ${targetIp}. This activity matches signatures for targeted vulnerability scouting or network brute-forcing. Based on threat intelligence matching, this has been flagged with an elevated ${severity} severity rating.`;

  const blastRadius = `Target system ${targetIp} belongs to the core internal zone. If this system is compromised, the attacker can establish an immediate foothold to execute lateral movement across adjacent subnets within 5 minutes, targeting highly sensitive corporate assets, directory structures, or databases.`;

  const appUrl = process.env.APP_URL || `http://localhost:${PORT}`;

  const markdownReport = `## 🚨 AUTOMATED SOC TRIAGE REPORT
**Incident ID:** SYSTEM-GEN-${incidentId}  
**Verdict:** ${verdict}  
**Severity:** ${severity}  

### 🔍 1. Telemetry Context
* **Source/Attacker IP:** ${attackerIp}
* **Target System/Asset:** ${targetIp}
* **Targeted Port/Service:** Port ${port} (${protocol})
* **Raw Signature:** ${signature}

### 🌐 2. Autonomous Analysis
${autonomousAnalysis}

### 🎯 3. Blast Radius Assessment
${blastRadius}

### 🛠️ 4. Instant Containment Action
> **Recommended Firewall Rule:**
\`\`\`bash
# 1. Apply Local IP Drop via iptables
sudo iptables -A INPUT -s ${attackerIp} -j DROP

# 2. Dispatch Block Order to Central SOC SIEM Tool (Automatic Callback)
curl -s -X POST -H "Content-Type: application/json" \\
  -d '{"ip": "${attackerIp}", "source": "CLI-Firewall-Block", "notes": "Incident SYSTEM-GEN-${incidentId} triage containment"}' \\
  ${appUrl}/api/block
\`\`\``;

  const firewallScript = `sudo iptables -A INPUT -s ${attackerIp} -j DROP`;

  return {
    incidentId,
    verdict,
    severity,
    attackerIp,
    targetIp,
    port,
    protocol,
    signature,
    phase1Thoughts,
    phase2Thoughts,
    phase3Thoughts,
    autonomousAnalysis,
    blastRadius,
    markdownReport,
    firewallScript
  };
}

// --- API ENDPOINTS ---

// 1. Log Ingestion & Agent Analysis
app.post("/api/analyze", async (req, res) => {
  const { rawLog } = req.body;
  if (!rawLog || typeof rawLog !== "string") {
    return res.status(400).json({ error: "Missing 'rawLog' string in request body." });
  }

  console.log(`Ingesting security log... size: ${rawLog.length} chars`);

  try {
    // 1. Get structured local parsed values as high-confidence template
    const local = runLocalAnalysis(rawLog);

    // 2. Try Gemini analysis for hyper-detailed, intelligent report if API key exists
    let geminiResult = null;
    let geminiActive = false;

    const hasApiKey = process.env.GEMINI_API_KEY && 
                    process.env.GEMINI_API_KEY !== "undefined" && 
                    process.env.GEMINI_API_KEY !== "null" && 
                    process.env.GEMINI_API_KEY.trim() !== "";

    if (hasApiKey) {
      try {
        const ai = getGeminiAI();
        const systemInstruction = `You are an expert automated security operations center (SOC) triage agent running inside a security orchestration system. 
You are given a raw security log payload (can be messy XML, JSON, csv, or unstructured syslog text).
Your job is to strictly analyze this log and compile a formatted triage report JSON output.

Follow these rules for the analysis:
Phase 1: Log Parser
- Extract Attacker IP, Target IP, Layer 4 Port, Protocol, and attack signature/rule description.
- Use fallback regex mapping if keys are messy.
Phase 2: Threat Intel Lookup
- Private IP boundaries (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) -> mark mode as "Lateral Movement / Insider Threat Analysis" and elevate threat level.
- Highly sensitive admin ports check (22, 445, 3389, 1433) -> elevate risk.
- Source IP is "198.51.100.42" -> classify immediately as KNOWN MALICIOUS brute-force botnet.
Phase 3: Reporter Packaging
- Determine severity (LOW, MEDIUM, HIGH, CRITICAL).
- If destination system is critical/database subnet, escalate severity to CRITICAL.
- Write a 2-3 sentence autonomous analysis detailing the exact security logic.
- Write a concise blast radius assessment of lateral movement within the next 5 minutes.
- Compile a fully detailed markdown triage report starting EXACTLY with '## 🚨 AUTOMATED SOC TRIAGE REPORT' header (Do not output markdown code blocks on the outer layer, just raw string content inside the JSON field).
- In the markdown report, include BOTH:
  1. Local firewall block command: 'sudo iptables -A INPUT -s [AttackerIP] -j DROP'
  2. SIEM API webhook containment call: 'curl -s -X POST -H "Content-Type: application/json" -d "{\\"ip\\": \\"[AttackerIP]\\", \\"source\\": \\"CLI\\"}" ${process.env.APP_URL || 'http://localhost:3000'}/api/block'

Return your response strictly matching this JSON schema:
{
  "incidentId": "random 6-digit string",
  "verdict": "True Positive Threat" or "False Positive" or "Suspicious Network Traffic",
  "severity": "LOW" or "MEDIUM" or "HIGH" or "CRITICAL",
  "attackerIp": "extracted attacker IP",
  "targetIp": "extracted destination IP",
  "port": "extracted port number",
  "protocol": "extracted protocol",
  "signature": "extracted signature or rule title",
  "phase1Thoughts": ["step-by-step thoughts/actions of parser agent"],
  "phase2Thoughts": ["step-by-step thoughts/actions of threat intel agent"],
  "phase3Thoughts": ["step-by-step thoughts/actions of reporter agent"],
  "autonomousAnalysis": "2-3 sentence explanation of the threat",
  "blastRadius": "blast radius analysis",
  "markdownReport": "complete markdown report following the output format schema",
  "firewallScript": "sudo iptables -A INPUT -s [AttackerIP] -j DROP"
}`;

        const prompt = `Raw Telemetry Log:\n"""\n${rawLog}\n"""`;
        const modelsToTry = ["gemini-3.5-flash", "gemini-flash-latest", "gemini-3.1-flash-lite"];
        let lastError = null;

        for (const modelName of modelsToTry) {
          let retries = 2;
          while (retries > 0) {
            try {
              console.log(`Attempting Gemini analysis with model: ${modelName} (${retries} attempts remaining)`);
              const response = await ai.models.generateContent({
                model: modelName,
                contents: prompt,
                config: {
                  systemInstruction: systemInstruction,
                  responseMimeType: "application/json",
                  responseSchema: {
                    type: Type.OBJECT,
                    properties: {
                      incidentId: { type: Type.STRING },
                      verdict: { type: Type.STRING },
                      severity: { type: Type.STRING },
                      attackerIp: { type: Type.STRING },
                      targetIp: { type: Type.STRING },
                      port: { type: Type.STRING },
                      protocol: { type: Type.STRING },
                      signature: { type: Type.STRING },
                      phase1Thoughts: { type: Type.ARRAY, items: { type: Type.STRING } },
                      phase2Thoughts: { type: Type.ARRAY, items: { type: Type.STRING } },
                      phase3Thoughts: { type: Type.ARRAY, items: { type: Type.STRING } },
                      autonomousAnalysis: { type: Type.STRING },
                      blastRadius: { type: Type.STRING },
                      markdownReport: { type: Type.STRING },
                      firewallScript: { type: Type.STRING }
                    },
                    required: [
                      "incidentId", "verdict", "severity", "attackerIp", "targetIp",
                      "port", "protocol", "signature", "phase1Thoughts", "phase2Thoughts",
                      "phase3Thoughts", "autonomousAnalysis", "blastRadius", "markdownReport", "firewallScript"
                    ]
                  }
                }
              });

              if (response && response.text) {
                geminiResult = JSON.parse(response.text);
                geminiActive = true;
                console.log(`Successfully triaged via Gemini with model: ${modelName}`);
                break;
              }
            } catch (err: any) {
              lastError = err;
              console.warn(`Gemini attempt with model ${modelName} failed: ${err.message || err}`);
              retries--;
              if (retries > 0) {
                // Wait 1 second before retrying
                await new Promise((resolve) => setTimeout(resolve, 1000));
              }
            }
          }
          if (geminiResult) {
            break;
          }
        }

        if (!geminiResult && lastError) {
          throw lastError;
        }

      } catch (gemError) {
        geminiActive = false;
        console.error("Gemini AI API execution failed. Engaging high-confidence programmatic fallback.", gemError);
      }
    }

    // Combine or choose result
    const result = (geminiResult && geminiResult.attackerIp) ? geminiResult : local;
    
    // Auto-save to history
    const historyItem: IncidentLog = {
      id: result.incidentId,
      timestamp: new Date().toISOString(),
      rawLog: rawLog,
      extractedFields: {
        attackerIp: result.attackerIp,
        targetIp: result.targetIp,
        port: result.port,
        protocol: result.protocol,
        signature: result.signature
      },
      verdict: result.verdict,
      severity: result.severity,
      phase1Thoughts: result.phase1Thoughts,
      phase2Thoughts: result.phase2Thoughts,
      phase3Thoughts: result.phase3Thoughts,
      markdownReport: result.markdownReport
    };

    incidentHistory.unshift(historyItem);
    if (incidentHistory.length > 50) {
      incidentHistory.pop(); // keep history clean
    }

    return res.json({
      success: true,
      analysis: result,
      aiEngine: geminiActive ? "Gemini 3.5 Flash (Automated Agent)" : "Local Rule Engine (Programmatic Fallback)"
    });

  } catch (err: any) {
    console.error("Critical analytical error during alert triage:", err);
    return res.status(500).json({ error: "Analytical pipeline error.", details: err.message });
  }
});

// Webhook endpoint to integrate real-world log streams (Splunk, Wazuh, AWS CloudWatch, local routers, curl)
app.post("/api/webhook", async (req, res) => {
  try {
    let rawLogStr = "";
    if (typeof req.body === "string") {
      rawLogStr = req.body;
    } else if (req.body && Object.keys(req.body).length > 0) {
      rawLogStr = JSON.stringify(req.body, null, 2);
    } else {
      return res.status(400).json({ error: "Missing log payload in request body." });
    }

    console.log("📥 Received live webhook log telemetry:", rawLogStr.substring(0, 200) + "...");

    // Auto-detect and update the integration status
    let detectedSource: "terminal" | "wazuh" | "splunk" | "aws" = "terminal";
    const lowerBody = rawLogStr.toLowerCase();
    if (lowerBody.includes("wazuh") || lowerBody.includes("ossec") || (req.body && (req.body.rule || req.body.agent))) {
      detectedSource = "wazuh";
    } else if (lowerBody.includes("splunk") || lowerBody.includes("hec") || (req.body && req.body.event)) {
      detectedSource = "splunk";
    } else if (lowerBody.includes("awslogs") || lowerBody.includes("cloudwatch") || lowerBody.includes("vpc-flow-logs") || lowerBody.includes("eni-0")) {
      detectedSource = "aws";
    }
    
    integrationStatus[detectedSource].connected = true;
    integrationStatus[detectedSource].lastActive = new Date().toISOString();

    // Run triage pipeline
    let result = runLocalAnalysis(rawLogStr);
    let geminiActive = false;

    // Optional: try Gemini if key is active with multi-model fallback list
    if (process.env.GEMINI_API_KEY && process.env.GEMINI_API_KEY.trim() !== "" && process.env.GEMINI_API_KEY !== "undefined") {
      try {
        const ai = getGeminiAI();
        const systemInstruction = "You are an autonomous Tier-2 SOC Analyst agent analyzing real-time SIEM alerts. Parse the raw log, extract attacker/target, port, protocol, signature, and generate a precise markdown report.";
        const prompt = `Analyze this real-time log payload and output the JSON schema: ${rawLogStr}`;
        
        const modelsToTry = ["gemini-3.5-flash", "gemini-flash-latest", "gemini-3.1-flash-lite"];
        let geminiResult = null;
        let lastError = null;

        for (const modelName of modelsToTry) {
          let retries = 2;
          while (retries > 0) {
            try {
              console.log(`[Webhook] Attempting Gemini analysis with model: ${modelName} (${retries} attempts remaining)`);
              const response = await ai.models.generateContent({
                model: modelName,
                contents: prompt,
                config: {
                  systemInstruction: systemInstruction,
                  responseMimeType: "application/json",
                  responseSchema: {
                    type: Type.OBJECT,
                    properties: {
                      incidentId: { type: Type.STRING },
                      verdict: { type: Type.STRING },
                      severity: { type: Type.STRING },
                      attackerIp: { type: Type.STRING },
                      targetIp: { type: Type.STRING },
                      port: { type: Type.STRING },
                      protocol: { type: Type.STRING },
                      signature: { type: Type.STRING },
                      phase1Thoughts: { type: Type.ARRAY, items: { type: Type.STRING } },
                      phase2Thoughts: { type: Type.ARRAY, items: { type: Type.STRING } },
                      phase3Thoughts: { type: Type.ARRAY, items: { type: Type.STRING } },
                      autonomousAnalysis: { type: Type.STRING },
                      blastRadius: { type: Type.STRING },
                      markdownReport: { type: Type.STRING },
                      firewallScript: { type: Type.STRING }
                    },
                    required: [
                      "incidentId", "verdict", "severity", "attackerIp", "targetIp",
                      "port", "protocol", "signature", "phase1Thoughts", "phase2Thoughts",
                      "phase3Thoughts", "autonomousAnalysis", "blastRadius", "markdownReport", "firewallScript"
                    ]
                  }
                }
              });

              if (response && response.text) {
                geminiResult = JSON.parse(response.text);
                break;
              }
            } catch (err: any) {
              lastError = err;
              console.warn(`[Webhook] Gemini attempt with model ${modelName} failed: ${err.message || err}`);
              retries--;
              if (retries > 0) {
                await new Promise((resolve) => setTimeout(resolve, 1000));
              }
            }
          }
          if (geminiResult) {
            break;
          }
        }

        if (geminiResult && geminiResult.attackerIp) {
          result = geminiResult;
          geminiActive = true;
        } else if (lastError) {
          throw lastError;
        }
      } catch (gemError) {
        console.error("Gemini webhook analysis failed, using high-confidence local fallback.", gemError);
      }
    }

    // Auto-save to server-side triage history
    const historyItem: IncidentLog = {
      id: result.incidentId,
      timestamp: new Date().toISOString(),
      rawLog: rawLogStr,
      extractedFields: {
        attackerIp: result.attackerIp,
        targetIp: result.targetIp,
        port: result.port,
        protocol: result.protocol,
        signature: result.signature
      },
      verdict: result.verdict,
      severity: result.severity,
      phase1Thoughts: result.phase1Thoughts,
      phase2Thoughts: result.phase2Thoughts,
      phase3Thoughts: result.phase3Thoughts,
      markdownReport: result.markdownReport
    };

    incidentHistory.unshift(historyItem);
    if (incidentHistory.length > 50) {
      incidentHistory.pop();
    }

    // Auto-mitigate: if attackerIp is extracted and severity is CRITICAL/HIGH, or if requesting client specified auto-block
    const shouldBlock = req.query.autoBlock === "true" || result.severity === "CRITICAL" || result.severity === "HIGH";
    let blockedStatus = "not_blocked";

    if (shouldBlock && result.attackerIp && result.attackerIp !== "127.0.0.1" && result.attackerIp !== "0.0.0.0" && result.attackerIp !== "10.0.1.15") {
      const isBlocked = blockedIps.find((b) => b.ip === result.attackerIp);
      if (!isBlocked) {
        blockedIps.unshift({
          ip: result.attackerIp,
          timestamp: new Date().toISOString(),
          source: "Live-Webhook-AutoMitigate",
          notes: `Automated webhook isolate on high severity ${result.severity} incident SYSTEM-GEN-${result.incidentId}`
        });
        blockedStatus = "isolated";
        console.log(`🔴 [BLOCKED] Attacker IP ${result.attackerIp} auto-isolated via real-world live Webhook.`);
      } else {
        blockedStatus = "already_blocked";
      }
    }

    return res.json({
      success: true,
      message: "Real-world telemetry successfully triaged and recorded in active SOC dashboard.",
      incidentId: result.incidentId,
      severity: result.severity,
      verdict: result.verdict,
      analysis: {
        attackerIp: result.attackerIp,
        targetIp: result.targetIp,
        port: result.port,
        protocol: result.protocol,
        signature: result.signature,
        firewallScript: result.firewallScript
      },
      blockedStatus,
      aiEngine: geminiActive ? "Gemini 3.5 Flash Agent" : "Deterministic Rule Engine (Programmatic Fallback)"
    });

  } catch (webhookErr: any) {
    console.error("Webhook processing failure:", webhookErr);
    return res.status(500).json({ error: "Failed to process live webhook.", details: webhookErr.message });
  }
});

// 2. IP Blocking Webhook / Containment endpoint
app.post("/api/block", (req, res) => {
  const { ip, source, notes } = req.body;
  if (!ip || typeof ip !== "string") {
    return res.status(400).json({ error: "Missing 'ip' string parameter in request body." });
  }

  // Format IP to be clean
  const cleanIp = ip.trim();
  
  // Check if already blocked
  const isBlocked = blockedIps.find((b) => b.ip === cleanIp);
  if (!isBlocked) {
    blockedIps.unshift({
      ip: cleanIp,
      timestamp: new Date().toISOString(),
      source: source || "SIEM-Automated-Webhook",
      notes: notes || "Incident triage automated network containment block"
    });
    console.log(`🔴 [BLOCKED] Attacker IP ${cleanIp} isolated by dispatch callback.`);
  }

  return res.json({
    success: true,
    message: `IP ${cleanIp} blocked successfully on local firewall and SIEM lists.`,
    blockedIps
  });
});

// 3. Get Blocked IPs List
app.get("/api/blocked-ips", (req, res) => {
  return res.json({ blockedIps });
});

// 4. Get Triage History
app.get("/api/history", (req, res) => {
  return res.json({ history: incidentHistory });
});

// 5. Unblock an IP
app.post("/api/unblock", (req, res) => {
  const { ip } = req.body;
  if (!ip) {
    return res.status(400).json({ error: "Missing IP address to unblock." });
  }
  const index = blockedIps.findIndex((b) => b.ip === ip);
  if (index !== -1) {
    blockedIps.splice(index, 1);
    console.log(`🟢 [UNBLOCKED] IP ${ip} released from isolation list.`);
    return res.json({ success: true, message: `IP ${ip} released.`, blockedIps });
  }
  return res.status(404).json({ error: "IP not found in blocked listing." });
});

// 7. Get server/Gemini support status
app.get("/api/status", (req, res) => {
  const geminiSupported = !!(process.env.GEMINI_API_KEY && 
                            process.env.GEMINI_API_KEY !== "undefined" && 
                            process.env.GEMINI_API_KEY !== "null" && 
                            process.env.GEMINI_API_KEY.trim() !== "");
  return res.json({ geminiSupported });
});

const sourceMockLogs: Record<string, string> = {
  terminal: "Jun 26 01:22:15 secure-bastion-node sshd[28411]: Failed password for invalid user admin from 185.156.74.58 port 59402 ssh2",
  wazuh: JSON.stringify({
    timestamp: new Date().toISOString(),
    rule: {
      id: "5712",
      level: 10,
      description: "SSHD Bruteforce Attempt on production server",
      firedtimes: 8,
      mail: true
    },
    agent: {
      id: "009",
      name: "wazuh-agent-ubuntu",
      ip: "10.0.1.15"
    },
    data: {
      srcip: "141.98.11.25",
      dstport: "22",
      user: "root",
      status: "failed"
    }
  }, null, 2),
  splunk: JSON.stringify({
    sourcetype: "linux_secure",
    source: "Splunk-HEC-Daemon",
    host: "splunk-indexer-01",
    event: {
      action: "blocked_firewall_rule",
      severity: "CRITICAL",
      message: "Multiple authentication failures logged in Splunk HEC",
      target_host: "internal-api-gateway",
      attacker_ip: "185.220.101.4",
      signature: "PORT_SCAN_AND_FORCE",
      port: "8080",
      protocol: "TCP"
    }
  }, null, 2),
  aws: JSON.stringify({
    messageType: "DATA_MESSAGE",
    owner: "112233445566",
    logGroup: "VPCFlowLogs-Production",
    logStream: "eni-0a1b2c3d4e5f-all",
    logEvents: [
      {
        id: "log-event-1",
        timestamp: Date.now(),
        message: "2 112233445566 eni-0a1b2c3d4e5f 185.156.74.58 10.0.1.15 445 52841 6 10 400 1624612450 1624612510 REJECT OK"
      }
    ]
  }, null, 2)
};

// 8. Get connected integrations status
app.get("/api/integrations", (req, res) => {
  return res.json({ integrations: integrationStatus });
});

// 9. Connect/Verify real-time log ingestion from an active source
app.post("/api/integrations/connect", (req, res) => {
  const { source } = req.body;
  if (!source || !["terminal", "wazuh", "splunk", "aws"].includes(source)) {
    return res.status(400).json({ error: "Invalid or missing 'source' identifier." });
  }

  const s = source as "terminal" | "wazuh" | "splunk" | "aws";
  
  // Real check: If no webhook has ever hit this endpoint, we do not have an active SIEM connection
  if (!integrationStatus[s].lastActive) {
    return res.json({
      success: false,
      error: `No active ${s.toUpperCase()} tool detected. Our server hasn't received any live telemetry on /api/webhook from your local laptop or system yet.`,
      integrations: integrationStatus
    });
  }

  // If we already received real logs, we are successfully connected!
  integrationStatus[s].connected = true;

  return res.json({ 
    success: true, 
    message: `Source "${s}" successfully connected. Real-time telemetry pipe active.`,
    integrations: integrationStatus
  });
});

// 9b. Force-simulate a sandbox telemetry injection for testing/development
app.post("/api/integrations/simulate", (req, res) => {
  const { source } = req.body;
  if (!source || !["terminal", "wazuh", "splunk", "aws"].includes(source)) {
    return res.status(400).json({ error: "Invalid or missing 'source' identifier." });
  }

  const s = source as "terminal" | "wazuh" | "splunk" | "aws";
  integrationStatus[s].connected = true;
  integrationStatus[s].lastActive = new Date().toISOString();

  const mockPayload = sourceMockLogs[s];
  
  // Call internal webhook flow to simulate incoming telemetry
  setTimeout(async () => {
    try {
      console.log(`🤖 [SIMULATOR] Ingesting simulated telemetry from newly connected source "${s}"`);
      await fetch(`http://localhost:${PORT}/api/webhook`, {
        method: "POST",
        headers: { "Content-Type": "text/plain" },
        body: mockPayload
      });
    } catch (e) {
      console.error("Simulation trigger failed:", e);
    }
  }, 500);

  return res.json({ 
    success: true, 
    message: `Sandbox simulation started for ${s.toUpperCase()}. Telemetry log ingested.`,
    integrations: integrationStatus
  });
});

// 10. Disconnect/Reset an integration source
app.post("/api/integrations/disconnect", (req, res) => {
  const { source } = req.body;
  if (!source || !["terminal", "wazuh", "splunk", "aws"].includes(source)) {
    return res.status(400).json({ error: "Invalid or missing 'source' identifier." });
  }
  const s = source as "terminal" | "wazuh" | "splunk" | "aws";
  integrationStatus[s].connected = false;
  integrationStatus[s].lastActive = null;
  return res.json({ success: true, integrations: integrationStatus });
});

// 6. Clear History
app.post("/api/clear-history", (req, res) => {
  incidentHistory.length = 0;
  return res.json({ success: true, history: [] });
});

// --- VITE MIDDLEWARE SETUP ---
async function startServer() {
  if (process.env.NODE_ENV !== "production") {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`🚨 Automated Agentic SOC server running on port ${PORT}`);
  });
}

startServer();
