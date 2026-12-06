"""
VANGUARD: Supply Chain Security Scorecard & SLSA Compliance Engine
Synthesizes findings across WorkflowAuditor, SecretsSentinel, and DependencyShield.
Computes numeric posture score (0-100), letter grade (A-F), and SLSA Level (1-3).
"""

from dataclasses import dataclass
from typing import List, Dict, Any

@dataclass
class SecurityScorecard:
    score: int
    grade: str
    slsa_level: str
    total_findings: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    owasp_coverage: Dict[str, int]
    remediation_roadmap: List[str]

class ScorecardEngine:
    def __init__(self):
        pass

    def compute(
        self,
        workflow_findings: List[Any],
        secret_findings: List[Any],
        dependency_findings: List[Any]
    ) -> SecurityScorecard:
        all_findings = []
        all_findings.extend(workflow_findings)
        all_findings.extend(secret_findings)
        all_findings.extend(dependency_findings)

        crit_count = sum(1 for f in all_findings if getattr(f, "severity", "") == "CRITICAL")
        high_count = sum(1 for f in all_findings if getattr(f, "severity", "") == "HIGH")
        med_count = sum(1 for f in all_findings if getattr(f, "severity", "") == "MEDIUM")
        low_count = sum(1 for f in all_findings if getattr(f, "severity", "") == "LOW")

        # Deductions: CRITICAL = -25, HIGH = -12, MEDIUM = -5, LOW = -2
        deduction = (crit_count * 25) + (high_count * 12) + (med_count * 5) + (low_count * 2)
        score = max(0, 100 - deduction)

        # Grade calculation
        if score >= 90:
            grade = "A"
        elif score >= 80:
            grade = "B"
        elif score >= 70:
            grade = "C"
        elif score >= 55:
            grade = "D"
        else:
            grade = "F"

        # SLSA Framework Mapping (Supply-chain Levels for Software Artifacts)
        if crit_count == 0 and high_count == 0 and score >= 85:
            slsa_level = "SLSA Level 3 (Hermetic, Isolated, Cryptographically Verified)"
        elif crit_count == 0 and score >= 70:
            slsa_level = "SLSA Level 2 (Version Controlled, Hosted Build Service)"
        elif score >= 40:
            slsa_level = "SLSA Level 1 (Basic Build Automation, Untrusted Integrity)"
        else:
            slsa_level = "SLSA Level 0 (Non-Compliant, Critical Supply Chain Compromise Risk)"

        # OWASP CI/CD Risk Aggregation
        owasp_map = {
            "CICD-SEC-1: Insufficient Flow Control": 0,
            "CICD-SEC-2: Inadequate Identity & Access": 0,
            "CICD-SEC-3: Dependency Chain Abuse": 0,
            "CICD-SEC-4: Poisoned Pipeline Execution": 0,
            "CICD-SEC-6: Insufficient Credential Hygiene": 0,
        }

        for f in all_findings:
            owasp_id = getattr(f, "owasp_cicd", "")
            for key in owasp_map:
                if key.split(":")[0] in owasp_id:
                    owasp_map[key] += 1

        # Actionable Remediation Roadmap
        roadmap = []
        if any(getattr(f, "category", "") == "PPE" for f in workflow_findings):
            roadmap.append("[P0 - IMMEDIATE] Remove untrusted pull_request_target checkout to neutralize Poisoned Pipeline Execution (PPE).")
        if crit_count > 0 and any("AWS" in getattr(f, "secret_type", "") or "Stripe" in getattr(f, "secret_type", "") for f in secret_findings):
            roadmap.append("[P0 - IMMEDIATE] Revoke and rotate exposed live API credentials; migrate to IAM roles and GitHub Secrets.")
        if any(getattr(f, "category", "") == "DEPENDENCY_CONFUSION_RISK" for f in dependency_findings):
            roadmap.append("[P1 - HIGH] Claim internal unscoped package names on public PyPI/npm or enforce corporate scoped registries.")
        if any(getattr(f, "category", "") == "TOKEN_PERMISSIONS" for f in workflow_findings):
            roadmap.append("[P1 - HIGH] Add root 'permissions: read-all' block to GitHub Actions workflows.")
        if any(getattr(f, "category", "") == "UNPINNED_DEPENDENCY" for f in dependency_findings):
            roadmap.append("[P2 - MEDIUM] Pin dependencies with cryptographic SHA-256 hashes (--require-hashes).")

        if not roadmap:
            roadmap.append("Pipeline posture is hardened. Continuous SLSA Level 3 verification recommended.")

        return SecurityScorecard(
            score=score,
            grade=grade,
            slsa_level=slsa_level,
            total_findings=len(all_findings),
            critical_count=crit_count,
            high_count=high_count,
            medium_count=med_count,
            low_count=low_count,
            owasp_coverage=owasp_map,
            remediation_roadmap=roadmap
        )
