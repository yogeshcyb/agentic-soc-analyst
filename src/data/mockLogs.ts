export interface MockLogSample {
  id: string;
  name: string;
  sourceType: string; // "Wazuh Alert", "Splunk Webhook", "Fortigate Syslog", "AWS CloudTrail"
  severity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  expectedVerdict: string;
  payload: string;
  description: string;
}

export const mockLogSamples: MockLogSample[] = [
  {
    id: "ssh-bruteforce-botnet",
    name: "Wazuh: Known Botnet SSH Brute-Force",
    sourceType: "Wazuh Alert (JSON Webhook)",
    severity: "HIGH",
    expectedVerdict: "True Positive Threat",
    description: "Inbound SSH brute force authentication failures targeting an active VM from known botnet host IP 198.51.100.42 on Port 22.",
    payload: `{
  "timestamp": "2026-06-25T22:15:30.412Z",
  "rule": {
    "level": 10,
    "description": "SSHD brute force attempt - multiple login failures",
    "id": "5712",
    "firedtimes": 24
  },
  "src_ip": "198.51.100.42",
  "dst_ip": "10.0.1.15",
  "port": 22,
  "protocol": "TCP",
  "attacker": "botnet-ssh-scanner",
  "target": "prod-app-server-01",
  "message": "Failed password for root from 198.51.100.42 port 48911 ssh2"
}`
  },
  {
    id: "mssql-database-injection",
    name: "Splunk: Database SQL Injection Attempt",
    sourceType: "Splunk Event (JSON Stream)",
    severity: "CRITICAL",
    expectedVerdict: "True Positive Threat",
    description: "External attacker attempting SQL injection targeting core database subnet host 10.0.4.99 on SQL Port 1433, causing immediate elevation to CRITICAL.",
    payload: `{
  "event_id": "splunk-9988-abc",
  "sourcetype": "mssql:audit",
  "source_ip": "198.51.100.42",
  "destination_ip": "10.0.4.99",
  "port": 1433,
  "protocol": "TCP",
  "rule_name": "MSSQL - Suspicious Query Execution (UNION SELECT)",
  "vulnerability": "SQLi Pattern Detected",
  "query_string": "SELECT * FROM users WHERE username = 'admin' UNION SELECT null, null, password, null FROM db_owner.credentials;--",
  "environment": "PCI-DSS-Database-Zone"
}`
  },
  {
    id: "insider-threat-rdp",
    name: "Fortigate: Local Insider Lateral Movement",
    sourceType: "Fortigate (Raw Syslog)",
    severity: "HIGH",
    expectedVerdict: "Suspicious Network Traffic",
    description: "An internal office workstation (192.168.1.105) attempting an unauthorized remote desktop connection (RDP Port 3389) to Domain Controller 10.0.1.5.",
    payload: `date=2026-06-25 time=23:01:14 devname="FG-HQ-Core" devid="FGT60D1122" logid="0000000013" type="traffic" subtype="forward" level="warning" action="deny" srcip="192.168.1.105" dstip="10.0.1.5" srcport=51104 dstport=3389 proto=6 service="RDP" duration=0 sentbyte=0 rcvdbyte=0 msg="Local security policy breach: Unauthorized RDP sweep inside Administrative zone."`
  },
  {
    id: "aws-cloudtrail-recon",
    name: "AWS CloudTrail: IAM Unauthorized Recon",
    sourceType: "AWS CloudTrail Event",
    severity: "MEDIUM",
    expectedVerdict: "Suspicious Network Traffic",
    description: "AWS access key mapping and list queries from an unverified external address targeting corporate cloud configurations.",
    payload: `{
  "eventVersion": "1.08",
  "userIdentity": {
    "type": "IAMUser",
    "userName": "temporary_developer_key",
    "accessKeyId": "AKIAIOSFODNN7EXAMPLE"
  },
  "eventTime": "2026-06-25T23:31:00Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "ListAccessKeys",
  "source_ip": "203.0.113.84",
  "destination_ip": "10.0.8.21",
  "userAgent": "aws-cli/2.0.30 Python/3.8.2",
  "errorCode": "AccessDenied",
  "errorMessage": "User: arn:aws:iam::123456789012:user/temp is not authorized to perform: iam:ListAccessKeys on resource"
}`
  },
  {
    id: "firewall-port-sweep",
    name: "Unstructured: External Network Sweep",
    sourceType: "Syslog (Messy Text)",
    severity: "LOW",
    expectedVerdict: "Suspicious Network Traffic",
    description: "Messy, unparsed text string indicating generic port scanning from an unknown external IP to web server non-admin port 8080.",
    payload: `Jun 25 23:12:45 edge-router-01 FW_BLOCKED Inbound packet: SRC=84.120.15.222 DST=10.0.2.40 PROTO=TCP PORT=8080 MSG="TCP packet flag scan detected (Xmas-tree probe) - packet dropped."`
  }
];
