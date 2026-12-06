# 🛡️ VANGUARD: Enterprise CI/CD Supply Chain Defense & Poisoned Pipeline Execution (PPE) Auditor

[![CI/CD Security](https://img.shields.io/badge/Security-OWASP%20CI%2FCD%20Top%2010-red.svg)](https://owasp.org/)
[![SLSA Framework](https://img.shields.io/badge/Compliance-SLSA%20Level%201--3-blue.svg)](https://slsa.dev/)
[![Tests](https://img.shields.io/badge/Tests-12%20Passing-brightgreen.svg)]()
[![Python](https://img.shields.io/badge/Python-3.9%20%7C%203.10%20%7C%203.11-blue.svg)]()
[![License](https://img.shields.io/badge/License-MIT-green.svg)]()

> **Lead Cybersecurity Researcher**: **Mr. Girish Ramesh Kukreja**  
> *Email*: [kukrejaagirish@gmail.com](mailto:kukrejaagirish@gmail.com) | *GitHub*: [@kukrejaagirish](https://github.com/kukrejaagirish) | *LinkedIn*: [Girish Ramesh Kukreja](https://www.linkedin.com/in/girish-ramesh-kukreja-a12b37365)

---

## Executive Summary

**VANGUARD** is an autonomous DevSecOps and supply chain threat engine designed to detect, audit, and remediate critical security vulnerabilities across automated CI/CD pipelines. Built to counter modern attack vectors—such as the SolarWinds build compromise, Codecov bash uploader tampering, and 3CX desktop client supply chain infiltrations—VANGUARD implements deterministic static analysis and telemetry verification across workflows, build scripts, third-party package dependencies, and hardcoded secrets.

VANGUARD aligns with **OWASP Top 10 CI/CD Security Risks** and enforces strict compliance with the **SLSA (Supply-chain Levels for Software Artifacts)** framework.

---

## Operational Terminal Captures

### 1. Interactive CLI Overview & Security Subsystems
Below is the live operational CLI launcher verifying all defensive engines and active scanning modules:
[![VANGUARD CLI Overview](https://airtap.ai/files/blob_zUwEUwliyAXbbBwXO59E3W8gdNXE/screenshot1_cli_overview.png)](https://github.com/kukrejaagirish/vanguard-cicd-defense#1-interactive-cli-overview--security-subsystems)

### 2. GitHub Actions Workflow & Poisoned Pipeline Execution (PPE) Audit
Deterministic detection of `pull_request_target` abuse, unpinned mutable action tags (`@v2`, `@master`), dangerous `write-all` GITHUB_TOKEN permissions, and unsanitized bash expression injections:
[![Workflow Audit Terminal Capture](https://airtap.ai/files/blob_YcIEOSwqKgOYmnkQ0VZoEiR8ZhI3/screenshot2_workflow_audit.png)](https://github.com/kukrejaagirish/vanguard-cicd-defense#2-github-actions-workflow--poisoned-pipeline-execution-ppe-audit)

### 3. High-Entropy Secrets Sentinel & Token Defense
Real-time regex and Shannon-entropy scanning detecting exposed AWS credentials, GitHub personal access tokens, Stripe API keys, and private webhook endpoints:
[![Secrets Sentinel Terminal Capture](https://airtap.ai/files/blob_C4UplKdQTfhV2Kkk9yC46tv3oA6K/screenshot3_secrets_sentinel.png)](https://github.com/kukrejaagirish/vanguard-cicd-defense#3-high-entropy-secrets-sentinel--token-defense)

### 4. Dependency Shield & Dependency Confusion Detector
Auditing Python (`requirements.txt`) and Node.js (`package.json`) manifests against known typosquatting targets and private namespace hijacking risks:
[![Dependency Shield Terminal Capture](https://airtap.ai/files/blob_XgXxNXfLgXyT7KDFjOuzAhY8JyH9/screenshot4_dependency_shield.png)](https://github.com/kukrejaagirish/vanguard-cicd-defense#4-dependency-shield--dependency-confusion-detector)

### 5. Unified Executive Threat Scorecard & SLSA Compliance Report
Comprehensive security score aggregation calculating overall pipeline posture, OWASP CI/CD violation counts, and actionable remediation roadmaps:
[![Executive Threat Scorecard Terminal Capture](https://airtap.ai/files/blob_yOnflXKG54iaTPy04nLan3p316w5/scorecard.png)](https://github.com/kukrejaagirish/vanguard-cicd-defense#5-unified-executive-threat-scorecard--slsa-compliance-report)

---

## Architecture & Core Modules

VANGUARD is architected into four decoupled, high-performance defense engines:

```
vanguard/
├── core/
│   ├── workflow_auditor.py    # Static AST & YAML parser for CI/CD workflow definitions
│   ├── secrets_sentinel.py    # Entropy-based & heuristic token/credential scanner
│   ├── dependency_shield.py   # Manifest analyzer for typosquatting & namespace confusion
│   └── scorecard.py           # Unified posture scoring, SLSA mapping & reporting
├── vanguard.py                # Unified CLI runner and report generator
└── tests/
    └── test_vanguard.py       # Full comprehensive test suite (12 unit tests)
```

### Module Breakdown
1. **Workflow Auditor (`WorkflowAuditor`)**:
   - Parses GitHub Actions YAML syntax trees (`.github/workflows/*.yml`).
   - Identifies high-risk trigger combinations (e.g., `pull_request_target` triggering with checkout of untrusted PR branches).
   - Detects overprivileged `GITHUB_TOKEN` scopes (`permissions: write-all`).
   - Flags mutable third-party actions not pinned to immutable commit SHAs.
   - Flags unsanitized PR context variables injected into inline `run` scripts (`${{ github.event.pull_request.title }}`).

2. **Secrets Sentinel (`SecretsSentinel`)**:
   - Executes multi-pattern cryptographic token detection for AWS Access/Secret keys, GitHub PATs, Slack/Discord webhooks, Private RSA keys, and Stripe tokens.
   - Employs Shannon entropy analysis ($H \ge 4.5$) to catch undocumented obfuscated API keys and sensitive tokens.

3. **Dependency Shield (`DependencyShield`)**:
   - Inspects `requirements.txt` and `package.json`.
   - Compares package names against high-value targets using Levenshtein distance algorithms to catch typosquatting (e.g., `reqeusts` vs `requests`).
   - Flags unscoped private package names (`corp-fintech-auth-core`) vulnerable to public registry substitution.

4. **Scorecard Engine (`ScorecardEngine`)**:
   - Computes weighted pipeline security scores from 0 to 100.
   - Calculates penalty points based on CVSS severity (Critical: -25, High: -15, Medium: -8, Low: -3).
   - Generates actionable executive summaries with exact file references and line numbers.

---

## OWASP CI/CD Security Coverage

| OWASP Top 10 CI/CD Risk | Description | VANGUARD Detection Engine |
| :--- | :--- | :--- |
| **CICD-SEC-01** | Insufficient Flow Control Mechanisms | `WorkflowAuditor` (pull_request_target bypasses) |
| **CICD-SEC-02** | Inadequate Identity & Access Management | `WorkflowAuditor` (write-all token permissions) |
| **CICD-SEC-03** | Dependency Chain Abuse | `DependencyShield` (Typosquatting & confusion attacks) |
| **CICD-SEC-04** | Poisoned Pipeline Execution (PPE) | `WorkflowAuditor` (Command injection via PR variables) |
| **CICD-SEC-06** | Insufficient Credential Hygiene | `SecretsSentinel` (High-entropy token scanner) |
| **CICD-SEC-08** | Ungoverned 3rd Party Services | `WorkflowAuditor` (Unpinned mutable action tags) |

---

## Quickstart & Installation

### Prerequisites
- Python 3.9+
- pip

### 1. Clone the Repository
```bash
git clone https://github.com/kukrejaagirish/vanguard-cicd-defense.git
cd vanguard-cicd-defense
```

### 2. Install Dependencies
```bash
pip install -r requirements.txt
```

### 3. Run Test Suite
```bash
python -m unittest discover tests -v
```
All 12 unit tests pass across all defensive modules.

### 4. Execute Pipeline Audit on Target Repository
```bash
# Scan a repository directory or CI/CD testbed
python vanguard/vanguard.py /path/to/target-repo
```

To run against the included enterprise testbed:
```bash
python vanguard/vanguard.py demo_env
```

---

## Demo Testbed Vulnerability Manifest

The repository includes a realistic simulated CI/CD test environment (`demo_env/`) demonstrating 10 real-world supply chain flaws:

1. **Dangerous Trigger**: `pull_request_target` workflow checkout of untrusted PR head branch.
2. **Overprivileged Scope**: `permissions: write-all` granted to runner.
3. **Unpinned Actions**: `actions/checkout@v2` and `actions/setup-node@v3` (mutable tags).
4. **Command Injection**: Direct string interpolation of `${{ github.event.pull_request.title }}` inside bash `run:`.
5. **AWS Secret Token**: Hardcoded AWS credentials in `demo_env/src/config.py`.
6. **GitHub Service PAT**: Hardcoded `ghp_` personal access token.
7. **Payment Gateway Secret**: Hardcoded Stripe API secret key.
8. **SOC Webhook Leak**: Unprotected internal Slack incoming webhook URL.
9. **Typosquatted Dependency**: `reqeusts==2.31.0` in `requirements.txt`.
10. **Unscoped Private Package**: `corp-fintech-auth-core` vulnerable to public registry takeover.

---

## Professional Research & Attribution

This project is authored and maintained by **Mr. Girish Ramesh Kukreja**, Cybersecurity Researcher specializing in Enterprise Security, DevSecOps pipeline protection, and automated threat modeling.

- **GitHub Profile**: [@kukrejaagirish](https://github.com/kukrejaagirish)
- **LinkedIn**: [Girish Ramesh Kukreja](https://www.linkedin.com/in/girish-ramesh-kukreja-a12b37365)
- **Direct Inquiries**: `kukrejaagirish@gmail.com`

---

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
