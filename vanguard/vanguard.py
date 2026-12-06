#!/usr/bin/env python3
"""
VANGUARD: Autonomous Enterprise CI/CD Supply Chain Defense & PPE Auditor
CLI Runner and Interactive Executive Reporting Engine
Author: Mr. Girish Ramesh Kukreja | Cybersecurity Researcher
"""

import os
import sys
import argparse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vanguard.core.workflow_auditor import WorkflowAuditor
from vanguard.core.secrets_sentinel import SecretsSentinel
from vanguard.core.dependency_shield import DependencyShield
from vanguard.core.scorecard import ScorecardEngine

COLOR_RED = "\033[91m"
COLOR_YELLOW = "\033[93m"
COLOR_GREEN = "\033[92m"
COLOR_BLUE = "\033[94m"
COLOR_CYAN = "\033[96m"
COLOR_BOLD = "\033[1m"
COLOR_RESET = "\033[0m"

def print_banner():
    banner = f"""{COLOR_CYAN}{COLOR_BOLD}
██╗   ██╗ █████╗ ███╗   ██╗ ██████╗ ██╗   ██╗ █████╗ ██████╗ ██████╗ 
██║   ██║██╔══██╗████╗  ██║██╔════╝ ██║   ██║██╔══██╗██╔══██╗██╔══██╗
██║   ██║███████║██╔██╗ ██║██║  ███╗██║   ██║███████║██████╔╝██║  ██║
╚██╗ ██╔╝██╔══██║██║╚██╗██║██║   ██║██║   ██║██╔══██║██╔══██╗██║  ██║
 ╚████╔╝ ██║  ██║██║ ╚████║╚██████╔╝╚██████╔╝██║  ██║██║  ██║██████╔╝
  ╚═══╝  ╚═╝  ╚═╝╚═╝  ╚═══╝ ╚═════╝  ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═════╝ 
{COLOR_RESET}{COLOR_BOLD}  Enterprise CI/CD Supply Chain Defense & Poisoned Pipeline Execution (PPE) Auditor
  Author: Mr. Girish Ramesh Kukreja | Lead Cybersecurity Researcher{COLOR_RESET}
"""
    print(banner)

def run_workflow_audit(workflow_path: str):
    auditor = WorkflowAuditor()
    print(f"\n{COLOR_BOLD}{COLOR_BLUE}>>> [MODULE 1] Auditing CI/CD Workflow Security: {workflow_path}{COLOR_RESET}")
    if not os.path.exists(workflow_path):
        print(f"{COLOR_RED}[!] Error: File not found: {workflow_path}{COLOR_RESET}")
        return []
    with open(workflow_path, 'r', encoding='utf-8') as f:
        content = f.read()
    findings = auditor.audit_workflow_content(content, workflow_path)
    print(f"[*] Analysis complete. {len(findings)} workflow anomalies identified.")
    for f in findings:
        color = COLOR_RED if f.severity in ["CRITICAL", "HIGH"] else COLOR_YELLOW
        print(f"  {color}[{f.severity}] {f.category} ({f.rule_id}){COLOR_RESET}")
        print(f"    Line: {f.line_number or 'Global'} | {f.owasp_cicd}")
        print(f"    Issue: {f.description}")
        print(f"    Remediation: {f.remediation}")
        print()
    return findings

def run_secrets_scan(target_path: str):
    sentinel = SecretsSentinel()
    print(f"\n{COLOR_BOLD}{COLOR_BLUE}>>> [MODULE 2] Scanning Source for Hardcoded Credentials & High-Entropy Secrets: {target_path}{COLOR_RESET}")
    findings = []
    if os.path.isfile(target_path):
        with open(target_path, 'r', encoding='utf-8', errors='ignore') as f:
            findings = sentinel.scan_content(f.read(), target_path)
    elif os.path.isdir(target_path):
        for root, _, files in os.walk(target_path):
            for file in files:
                if file.endswith(('.py', '.js', '.ts', '.env', '.json', '.yml', '.yaml', '.properties')):
                    p = os.path.join(root, file)
                    with open(p, 'r', encoding='utf-8', errors='ignore') as f:
                        findings.extend(sentinel.scan_content(f.read(), p))
    print(f"[*] Credential inspection complete. {len(findings)} exposed secrets detected.")
    for f in findings:
        print(f"  {COLOR_RED}[{f.severity}] {f.secret_type} in {f.file_path}:{f.line_number}{COLOR_RESET}")
        print(f"    Masked: {f.match_masked} | Shannon Entropy: {f.entropy:.2f} bits/char")
        print(f"    Blast Radius: {f.blast_radius}")
        print(f"    Remediation: {f.remediation}")
        print()
    return findings

def run_deps_scan(manifest_path: str):
    shield = DependencyShield()
    print(f"\n{COLOR_BOLD}{COLOR_BLUE}>>> [MODULE 3] Scanning Dependencies for Supply Chain & Confusion Risks: {manifest_path}{COLOR_RESET}")
    findings = []
    if not os.path.exists(manifest_path):
        print(f"{COLOR_RED}[!] Manifest not found: {manifest_path}{COLOR_RESET}")
        return []
    with open(manifest_path, 'r', encoding='utf-8') as f:
        content = f.read()
    if "package.json" in manifest_path:
        findings = shield.scan_package_json(content, manifest_path)
    else:
        findings = shield.scan_requirements_txt(content, manifest_path)
    print(f"[*] Dependency audit complete. {len(findings)} supply chain threats identified.")
    for f in findings:
        color = COLOR_RED if f.severity == "CRITICAL" else COLOR_YELLOW
        print(f"  {color}[{f.severity}] {f.category} on '{f.package}' ({f.manifest_type}){COLOR_RESET}")
        print(f"    Current Spec: {f.current_spec} | {f.owasp_cicd}")
        print(f"    Details: {f.description}")
        print(f"    Remediation: {f.remediation}")
        print()
    return findings

def run_full_audit(target_dir: str):
    print_banner()
    print(f"{COLOR_BOLD}Initiating Autonomous Enterprise Supply Chain Audit on: {target_dir}{COLOR_RESET}")
    wf_findings = []
    sec_findings = []
    dep_findings = []

    # 1. Workflow checks
    workflows_dir = os.path.join(target_dir, ".github", "workflows")
    if os.path.exists(workflows_dir):
        for wf in os.listdir(workflows_dir):
            if wf.endswith((".yml", ".yaml")):
                wf_findings.extend(run_workflow_audit(os.path.join(workflows_dir, wf)))

    # 2. Secrets checks
    sec_findings.extend(run_secrets_scan(target_dir))

    # 3. Dependency checks
    for manifest in ["requirements.txt", "package.json"]:
        p = os.path.join(target_dir, manifest)
        if os.path.exists(p):
            dep_findings.extend(run_deps_scan(p))

    # 4. Scorecard Calculation
    engine = ScorecardEngine()
    card = engine.compute(wf_findings, sec_findings, dep_findings)

    print(f"\n{COLOR_BOLD}{COLOR_CYAN}=================================================================================={COLOR_RESET}")
    print(f"{COLOR_BOLD}{COLOR_CYAN}                  VANGUARD EXECUTIVE SUPPLY CHAIN SCORECARD                       {COLOR_RESET}")
    print(f"{COLOR_BOLD}{COLOR_CYAN}=================================================================================={COLOR_RESET}")
    print(f"  Overall Posture Grade : {COLOR_RED if card.grade in ['D', 'F'] else COLOR_GREEN}{COLOR_BOLD}[ {card.grade} ] ({card.score}/100){COLOR_RESET}")
    print(f"  SLSA Framework Level  : {COLOR_BOLD}{card.slsa_level}{COLOR_RESET}")
    print(f"  Total Vulnerabilities : {card.total_findings} (Critical: {card.critical_count}, High: {card.high_count}, Medium: {card.medium_count}, Low: {card.low_count})")
    print(f"\n  {COLOR_BOLD}OWASP Top 10 CI/CD Security Matrix Coverage:{COLOR_RESET}")
    for k, v in card.owasp_coverage.items():
        print(f"    - {k:<45} : {COLOR_RED if v > 0 else COLOR_GREEN}{v} finding(s){COLOR_RESET}")
    print(f"\n  {COLOR_BOLD}Priority Actionable Remediation Roadmap:{COLOR_RESET}")
    for idx, step in enumerate(card.remediation_roadmap, start=1):
        print(f"    {idx}. {step}")
    print(f"{COLOR_BOLD}{COLOR_CYAN}=================================================================================={COLOR_RESET}\n")

def main():
    parser = argparse.ArgumentParser(description="VANGUARD: Enterprise CI/CD Supply Chain Defense Engine")
    subparsers = parser.add_subparsers(dest="command", help="VANGUARD commands")

    p_wf = subparsers.add_parser("scan-pipeline", help="Audit GitHub Actions workflows for PPE and injection")
    p_wf.add_argument("--workflow", required=True, help="Path to workflow file")

    p_sec = subparsers.add_parser("scan-secrets", help="Scan files/directories for high-entropy secrets")
    p_sec.add_argument("--path", required=True, help="Path to file or directory")

    p_dep = subparsers.add_parser("scan-deps", help="Audit dependencies for dependency confusion and floating versions")
    p_dep.add_argument("--manifest", required=True, help="Path to requirements.txt or package.json")

    p_full = subparsers.add_parser("full-audit", help="Run comprehensive audit against an enterprise repository")
    p_full.add_argument("--target", default=".", help="Root directory of target repository")

    args = parser.parse_args()

    if not args.command:
        print_banner()
        parser.print_help()
        sys.exit(0)

    if args.command == "scan-pipeline":
        print_banner()
        run_workflow_audit(args.workflow)
    elif args.command == "scan-secrets":
        print_banner()
        run_secrets_scan(args.path)
    elif args.command == "scan-deps":
        print_banner()
        run_deps_scan(args.manifest)
    elif args.command == "full-audit":
        run_full_audit(args.target)

if __name__ == "__main__":
    main()
