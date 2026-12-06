"""
VANGUARD: Secrets Sentinel & High-Entropy Credential Scanner
Identifies hardcoded credentials, API keys, private keys, and high-entropy tokens
across repositories and configuration files. Mapped to OWASP CICD-SEC-6.
"""

import re
import math
from dataclasses import dataclass
from typing import List, Dict, Any, Optional

@dataclass
class SecretFinding:
    severity: str
    secret_type: str
    match_masked: str
    file_path: str
    line_number: int
    entropy: float
    blast_radius: str
    remediation: str
    cwe: str
    owasp_cicd: str

class SecretsSentinel:
    SECRET_PATTERNS = [
        {
            "type": "AWS Access Key ID",
            "regex": r'\b(AKIA[0-9A-Z]{16})\b',
            "severity": "CRITICAL",
            "blast_radius": "Full AWS cloud infrastructure compromise, S3 data exfiltration, unauthorized compute spin-up.",
            "cwe": "CWE-798: Use of Hard-coded Credentials"
        },
        {
            "type": "GitHub Personal Access Token (Legacy/Fine-grained)",
            "regex": r'\b(ghp_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9_]{60,90})\b',
            "severity": "CRITICAL",
            "blast_radius": "Enterprise repository source tampering, branch protection bypass, package registry poison.",
            "cwe": "CWE-798: Use of Hard-coded Credentials"
        },
        {
            "type": "Stripe API Secret Key (Live/Test)",
            "regex": r'\b(sk_(?:live|test)_[0-9a-zA-Z]{24,40})\b',
            "severity": "CRITICAL",
            "blast_radius": "Direct fintech financial exposure, unauthorized refunds/payouts, customer cardholder PII leak.",
            "cwe": "CWE-312: Cleartext Storage of Sensitive Information"
        },
        {
            "type": "Google Cloud API Key",
            "regex": r'\b(AIza[0-9A-Za-z\\-_]{35})\b',
            "severity": "HIGH",
            "blast_radius": "GCP quota hijacking, unauthorized Maps/Cloud Function bill run-up, Firestore access.",
            "cwe": "CWE-798: Use of Hard-coded Credentials"
        },
        {
            "type": "Slack Incoming Webhook",
            "regex": r'(https:\/\/hooks\.slack\.com\/services\/T[a-zA-Z0-9_]+\/B[a-zA-Z0-9_]+\/[a-zA-Z0-9_]+)',
            "severity": "HIGH",
            "blast_radius": "Internal enterprise channel spoofing, targeted phishing of internal SOC/DevOps engineers.",
            "cwe": "CWE-200: Exposure of Sensitive Information"
        },
        {
            "type": "RSA / OpenSSH Private Key Block",
            "regex": r'(-----BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY-----)',
            "severity": "CRITICAL",
            "blast_radius": "Host level SSH persistence, unauthorized decryption of enterprise TLS/mutual-TLS traffic.",
            "cwe": "CWE-312: Cleartext Storage of Sensitive Information"
        }
    ]

    def __init__(self):
        self.findings: List[SecretFinding] = []

    @staticmethod
    def calculate_shannon_entropy(data: str) -> float:
        """Calculates Shannon entropy in bits per character."""
        if not data:
            return 0.0
        entropy = 0.0
        length = len(data)
        freq = {}
        for char in data:
            freq[char] = freq.get(char, 0) + 1
        for count in freq.values():
            p = count / length
            entropy -= p * math.log2(p)
        return round(entropy, 3)

    @staticmethod
    def mask_secret(secret: str) -> str:
        """Masks secret to reveal only first 4 and last 3 characters."""
        if len(secret) <= 8:
            return "*" * len(secret)
        return secret[:4] + "*" * (len(secret) - 7) + secret[-3:]

    def scan_content(self, content: str, file_path: str = "src/config.py") -> List[SecretFinding]:
        findings: List[SecretFinding] = []
        lines = content.splitlines()

        for line_idx, line in enumerate(lines, start=1):
            # 1. Regex pattern check
            for pattern in self.SECRET_PATTERNS:
                matches = re.finditer(pattern["regex"], line)
                for match in matches:
                    secret_val = match.group(0)
                    entropy = self.calculate_shannon_entropy(secret_val)
                    masked = self.mask_secret(secret_val)
                    findings.append(SecretFinding(
                        severity=pattern["severity"],
                        secret_type=pattern["type"],
                        match_masked=masked,
                        file_path=file_path,
                        line_number=line_idx,
                        entropy=entropy,
                        blast_radius=pattern["blast_radius"],
                        remediation="Immediately revoke key, rotate credential, and inject secrets via Vault / AWS Secrets Manager / GitHub Secrets.",
                        cwe=pattern["cwe"],
                        owasp_cicd="CICD-SEC-6: Insufficient Credential Hygiene"
                    ))

            # 2. Generic High-Entropy Assignment detection (e.g. API_SECRET = "...")
            entropy_assignment = re.search(r'(?:api[_-]?key|secret|password|token)\s*=\s*["\']([a-zA-Z0-9_\-\.]{24,})["\']', line, re.IGNORECASE)
            if entropy_assignment:
                token_candidate = entropy_assignment.group(1)
                entropy = self.calculate_shannon_entropy(token_candidate)
                # If entropy > 4.2 and not already matched by specific pattern
                if entropy >= 4.2 and not any(f.line_number == line_idx for f in findings):
                    findings.append(SecretFinding(
                        severity="HIGH",
                        secret_type="High-Entropy Generic Secret Assignment",
                        match_masked=self.mask_secret(token_candidate),
                        file_path=file_path,
                        line_number=line_idx,
                        entropy=entropy,
                        blast_radius="Exposure of unidentified high-privilege application API or database authentication token.",
                        remediation="Store secrets in environment variables or external secret manager; remove hardcoded string.",
                        cwe="CWE-798: Use of Hard-coded Credentials",
                        owasp_cicd="CICD-SEC-6: Insufficient Credential Hygiene"
                    ))

        self.findings.extend(findings)
        return findings
