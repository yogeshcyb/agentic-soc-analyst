export type SeverityType = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export interface ExtractedFields {
  attackerIp: string;
  targetIp: string;
  port: string;
  protocol: string;
  signature: string;
}

export interface AnalysisResult {
  incidentId: string;
  verdict: string;
  severity: SeverityType;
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
}

export interface BlockedIp {
  ip: string;
  timestamp: string;
  source: string;
  notes: string;
}

export interface IncidentHistoryItem {
  id: string;
  timestamp: string;
  rawLog: string;
  extractedFields: ExtractedFields;
  verdict: string;
  severity: SeverityType;
  phase1Thoughts: string[];
  phase2Thoughts: string[];
  phase3Thoughts: string[];
  markdownReport: string;
}
