"""
VANGUARD: Dependency Shield & Supply Chain Integrity Auditor
Audits dependencies, namespaces, and manifests for dependency confusion, typosquatting,
and unpinned floating version security risks. Mapped to OWASP CICD-SEC-3.
"""

import re
import json
from dataclasses import dataclass
from typing import List, Dict, Any, Optional

@dataclass
class DependencyFinding:
    severity: str
    category: str
    package: str
    manifest_type: str
    current_spec: str
    description: str
    remediation: str
    cwe: str
    owasp_cicd: str

class DependencyShield:
    KNOWN_POPULAR_PACKAGES = [
        "requests", "flask", "django", "urllib3", "numpy", "pandas",
        "cryptography", "pytest", "scipy", "pyyaml", "boto3", "paramiko",
        "express", "lodash", "react", "axios", "chalk", "commander"
    ]

    SUSPICIOUS_INTERNAL_PREFIXES = [
        "corp-", "internal-", "bank-", "fintech-", "acme-",
        "private-", "secure-", "auth-core-", "pay-core-"
    ]

    def __init__(self):
        self.findings: List[DependencyFinding] = []

    def scan_requirements_txt(self, content: str, file_path: str = "requirements.txt") -> List[DependencyFinding]:
        findings: List[DependencyFinding] = []
        has_hash_pinning = "--require-hashes" in content or "--hash=" in content

        for line_no, raw_line in enumerate(content.splitlines(), start=1):
            line = raw_line.strip()
            if not line or line.startswith("#") or line.startswith("-r") or line.startswith("-i"):
                continue

            # 1. Check for missing cryptographic hash verification
            if "--hash=" not in line and not line.startswith("-"):
                # Missing hash pinning is noted once per manifest
                pass

            # Parse package and specifier
            match = re.match(r'^([a-zA-Z0-9_\-\.]+)\s*([=><~^!].*)?$', line.split(";")[0].strip())
            if not match:
                continue

            pkg_name = match.group(1)
            spec = match.group(2) if match.group(2) else ""

            # Check Dependency Confusion Risk
            pkg_lower = pkg_name.lower()
            is_internal_pattern = any(pkg_lower.startswith(prefix) for prefix in self.SUSPICIOUS_INTERNAL_PREFIXES)
            if is_internal_pattern:
                findings.append(DependencyFinding(
                    severity="CRITICAL",
                    category="DEPENDENCY_CONFUSION_RISK",
                    package=pkg_name,
                    manifest_type="Python (requirements.txt)",
                    current_spec=spec or "unspecified",
                    description=(
                        f"Unscoped internal enterprise package naming pattern '{pkg_name}' "
                        f"detected without private registry scoping or index-url restrictions. "
                        f"Vulnerable to public PyPI namespace pre-registration hijack."
                    ),
                    remediation=(
                        "Publish an empty reservation package to public PyPI, configure '--extra-index-url' "
                        "safely, or enforce an enterprise proxy artifact repository (Nexus/Artifactory)."
                    ),
                    cwe="CWE-427: Uncontrolled Search Path Element",
                    owasp_cicd="CICD-SEC-3: Dependency Chain Abuse"
                ))

            # Check Floating / Loose Version constraints
            if not spec or not spec.startswith("=="):
                findings.append(DependencyFinding(
                    severity="HIGH" if not spec else "MEDIUM",
                    category="UNPINNED_DEPENDENCY",
                    package=pkg_name,
                    manifest_type="Python (requirements.txt)",
                    current_spec=spec if spec else "No version constraint",
                    description=(
                        f"Dependency '{pkg_name}' specifies floating or unrestricted version '{spec or 'latest'}'. "
                        f"Automated CI builds can pull compromised or malicious upstream minor/patch releases."
                    ),
                    remediation=f"Pin exact version with cryptographic hash verification: '{pkg_name}==<exact_version> --hash=sha256:...' in requirements.txt.",
                    cwe="CWE-829: Inclusion of Functionality from Untrusted Sphere",
                    owasp_cicd="CICD-SEC-3: Dependency Chain Abuse"
                ))

            # Check for Typosquatting of critical security packages
            for popular in self.KNOWN_POPULAR_PACKAGES:
                if pkg_lower != popular and self._is_typosquat(pkg_lower, popular):
                    findings.append(DependencyFinding(
                        severity="CRITICAL",
                        category="TYPOSQUATTING_CANDIDATE",
                        package=pkg_name,
                        manifest_type="Python (requirements.txt)",
                        current_spec=spec,
                        description=(
                            f"Package '{pkg_name}' has high Levenshtein similarity to standard library '{popular}'. "
                            f"Likely typosquatting attack vector targeting developer build environments."
                        ),
                        remediation=f"Verify package legitimacy. Replace '{pkg_name}' with verified '{popular}'.",
                        cwe="CWE-829: Inclusion of Functionality from Untrusted Sphere",
                        owasp_cicd="CICD-SEC-3: Dependency Chain Abuse"
                    ))

        if not has_hash_pinning and findings:
            findings.append(DependencyFinding(
                severity="MEDIUM",
                category="MISSING_CRYPTOGRAPHIC_HASHES",
                package="requirements.txt",
                manifest_type="Python (requirements.txt)",
                current_spec="None",
                description="Requirements manifest does not enforce '--require-hashes' or per-wheel SHA-256 integrity digests.",
                remediation="Compile locked dependencies using pip-tools or poetry with '--generate-hashes' to enforce immutable builds.",
                cwe="CWE-353: Missing Support for Integrity Check",
                owasp_cicd="CICD-SEC-3: Dependency Chain Abuse"
            ))

        self.findings.extend(findings)
        return findings

    def scan_package_json(self, content: str, file_path: str = "package.json") -> List[DependencyFinding]:
        findings: List[DependencyFinding] = []
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return findings

        for section in ["dependencies", "devDependencies"]:
            deps = data.get(section, {})
            for pkg, ver in deps.items():
                pkg_lower = pkg.lower()

                # Internal package without npm @scope
                if any(pkg_lower.startswith(p) for p in self.SUSPICIOUS_INTERNAL_PREFIXES) and not pkg.startswith("@"):
                    findings.append(DependencyFinding(
                        severity="CRITICAL",
                        category="DEPENDENCY_CONFUSION_RISK",
                        package=pkg,
                        manifest_type=f"Node.js ({section})",
                        current_spec=ver,
                        description=(
                            f"Internal enterprise package '{pkg}' does not use an npm organization scope (e.g., @myorg/{pkg}). "
                            f"Attackers can register this name on the public npm registry."
                        ),
                        remediation="Migrate internal packages under a verified private npm organization scope (e.g. '@corporate-scope/package').",
                        cwe="CWE-427: Uncontrolled Search Path Element",
                        owasp_cicd="CICD-SEC-3: Dependency Chain Abuse"
                    ))

                # Floating versions (^, ~, *)
                if ver.startswith("^") or ver.startswith("~") or ver == "*" or "latest" in ver:
                    findings.append(DependencyFinding(
                        severity="MEDIUM",
                        category="FLOATING_VERSION_RANGE",
                        package=pkg,
                        manifest_type=f"Node.js ({section})",
                        current_spec=ver,
                        description=f"Package '{pkg}' uses loose range '{ver}'. Subject to breaking changes and supply chain injection.",
                        remediation="Enforce exact version pinning and commit package-lock.json with integrity hashes.",
                        cwe="CWE-829: Inclusion of Functionality from Untrusted Sphere",
                        owasp_cicd="CICD-SEC-3: Dependency Chain Abuse"
                    ))

        self.findings.extend(findings)
        return findings

    @staticmethod
    def _is_typosquat(name_a: str, name_b: str) -> bool:
        if abs(len(name_a) - len(name_b)) > 2:
            return False
        # Simple Levenshtein distance check
        m, n = len(name_a), len(name_b)
        dp = [[0] * (n + 1) for _ in range(m + 1)]
        for i in range(m + 1):
            dp[i][0] = i
        for j in range(n + 1):
            dp[0][j] = j
        for i in range(1, m + 1):
            for j in range(1, n + 1):
                cost = 0 if name_a[i - 1] == name_b[j - 1] else 1
                dp[i][j] = min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost)
        dist = dp[m][n]
        return 1 <= dist <= 2
