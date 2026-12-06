"""
VANGUARD: CI/CD Workflow & Poisoned Pipeline Execution (PPE) Auditor
Parses GitHub Actions workflows (.github/workflows/*.yml) to detect high-impact
supply chain attack vectors: PPE, script injection, permissive tokens, and unpinned actions.
"""

import re
import yaml
from dataclasses import dataclass
from typing import List, Dict, Any, Optional

@dataclass
class WorkflowFinding:
    severity: str
    category: str
    rule_id: str
    file_path: str
    line_number: Optional[int]
    description: str
    remediation: str
    cwe: str
    owasp_cicd: str

class WorkflowAuditor:
    def __init__(self):
        self.findings: List[WorkflowFinding] = []

    def audit_workflow_content(self, content: str, file_path: str = ".github/workflows/ci.yml") -> List[WorkflowFinding]:
        findings: List[WorkflowFinding] = []

        try:
            workflow = yaml.safe_load(content)
        except Exception as e:
            findings.append(WorkflowFinding(
                severity="HIGH",
                category="SYNTAX_ERROR",
                rule_id="VANG-WF-000",
                file_path=file_path,
                line_number=None,
                description=f"Invalid YAML structure in workflow: {str(e)}",
                remediation="Ensure workflow file adheres to valid GitHub Actions YAML specification.",
                cwe="CWE-20: Improper Input Validation",
                owasp_cicd="CICD-SEC-1: Insufficient Flow Control Mechanisms"
            ))
            return findings

        if not isinstance(workflow, dict):
            return findings

        triggers = workflow.get("on") or workflow.get(True) # YAML 'on' parses as True if unquoted
        has_pr_target = False
        if isinstance(triggers, dict):
            has_pr_target = "pull_request_target" in triggers
        elif isinstance(triggers, list):
            has_pr_target = "pull_request_target" in triggers
        elif triggers == "pull_request_target":
            has_pr_target = True

        # Check 1: Root Permissions Block
        root_permissions = workflow.get("permissions")
        if root_permissions is None:
            findings.append(WorkflowFinding(
                severity="HIGH",
                category="TOKEN_PERMISSIONS",
                rule_id="VANG-WF-001",
                file_path=file_path,
                line_number=None,
                description="Workflow is missing top-level 'permissions:' block. Defaults to repository-wide read/write permissions.",
                remediation="Add 'permissions: read-all' or 'permissions: contents: read' at the root of the workflow.",
                cwe="CWE-250: Execution with Unnecessary Privileges",
                owasp_cicd="CICD-SEC-2: Inadequate Identity and Access Management"
            ))
        elif root_permissions == "write-all" or (isinstance(root_permissions, dict) and any(v == "write" for v in root_permissions.values())):
            findings.append(WorkflowFinding(
                severity="CRITICAL" if root_permissions == "write-all" else "HIGH",
                category="TOKEN_PERMISSIONS",
                rule_id="VANG-WF-002",
                file_path=file_path,
                line_number=None,
                description=f"Overly permissive GITHUB_TOKEN scope detected: '{root_permissions}'. Violates Principle of Least Privilege.",
                remediation="Restrict token permissions to minimum necessary scopes (e.g. 'contents: read', 'pull-requests: read').",
                cwe="CWE-250: Execution with Unnecessary Privileges",
                owasp_cicd="CICD-SEC-2: Inadequate Identity and Access Management"
            ))

        jobs = workflow.get("jobs", {})
        if not isinstance(jobs, dict):
            return findings

        for job_name, job_def in jobs.items():
            if not isinstance(job_def, dict):
                continue

            steps = job_def.get("steps", [])
            if not isinstance(steps, list):
                continue

            for step_idx, step in enumerate(steps, start=1):
                if not isinstance(step, dict):
                    continue

                uses = step.get("uses", "")
                run_cmd = step.get("run", "")
                with_params = step.get("with", {})

                # Check 2: Poisoned Pipeline Execution (PPE) via pull_request_target checkout
                if has_pr_target and "actions/checkout" in uses:
                    ref = ""
                    if isinstance(with_params, dict):
                        ref = str(with_params.get("ref", ""))
                    if "github.event.pull_request.head" in ref or "head.sha" in ref or "head.ref" in ref:
                        findings.append(WorkflowFinding(
                            severity="CRITICAL",
                            category="PPE",
                            rule_id="VANG-WF-003",
                            file_path=file_path,
                            line_number=step_idx,
                            description=(
                                f"Poisoned Pipeline Execution (PPE) critical vulnerability in job '{job_name}'. "
                                f"Workflow triggered on 'pull_request_target' checks out untrusted PR head commit '{ref}'. "
                                f"Enables unauthorized fork PRs to execute arbitrary code with repository write secrets."
                            ),
                            remediation="Switch event trigger to standard 'pull_request' or checkout base commit and isolate build steps.",
                            cwe="CWE-829: Inclusion of Functionality from Untrusted Sphere",
                            owasp_cicd="CICD-SEC-4: Poisoned Pipeline Execution (PPE)"
                        ))

                # Check 3: Script Injection via GitHub Context Expressions in 'run'
                if run_cmd and isinstance(run_cmd, str):
                    injection_patterns = [
                        r'\$\{\{\s*github\.event\.issue\.title\s*\}\}',
                        r'\$\{\{\s*github\.event\.issue\.body\s*\}\}',
                        r'\$\{\{\s*github\.event\.pull_request\.title\s*\}\}',
                        r'\$\{\{\s*github\.event\.pull_request\.body\s*\}\}',
                        r'\$\{\{\s*github\.event\.comment\.body\s*\}\}',
                        r'\$\{\{\s*github\.head_ref\s*\}\}'
                    ]
                    for pattern in injection_patterns:
                        match = re.search(pattern, run_cmd)
                        if match:
                            findings.append(WorkflowFinding(
                                severity="HIGH",
                                category="SCRIPT_INJECTION",
                                rule_id="VANG-WF-004",
                                file_path=file_path,
                                line_number=step_idx,
                                description=(
                                    f"Potential shell script injection in job '{job_name}' step '{step.get('name', step_idx)}'. "
                                    f"Untrusted context variable '{match.group(0)}' expanded directly inside inline shell script."
                                ),
                                remediation="Pass GitHub context variables via environment variables ('env:') instead of direct shell expansion.",
                                cwe="CWE-78: OS Command Injection",
                                owasp_cicd="CICD-SEC-1: Insufficient Flow Control Mechanisms"
                            ))

                # Check 4: Third-party Action Pinning to Full Commit SHA
                if uses and not uses.startswith("docker://") and not uses.startswith("./"):
                    if "@" in uses:
                        action_name, version = uses.split("@", 1)
                        # Secure pinning requires 40-character hex commit SHA
                        is_sha = bool(re.match(r'^[a-f0-9]{40}$', version))
                        if not is_sha and action_name not in ["actions/checkout", "actions/setup-python"]:
                            findings.append(WorkflowFinding(
                                severity="MEDIUM",
                                category="ACTION_PINNING",
                                rule_id="VANG-WF-005",
                                file_path=file_path,
                                line_number=step_idx,
                                description=f"Action '{uses}' is pinned to mutable tag/branch '{version}' instead of immutable 40-character commit SHA.",
                                remediation=f"Pin third-party action to an immutable commit SHA (e.g. {action_name}@<full-40-char-sha> # {version}).",
                                cwe="CWE-1357: Reliance on Insufficiently Trustworthy Component",
                                owasp_cicd="CICD-SEC-3: Dependency Chain Abuse"
                            ))

        self.findings.extend(findings)
        return findings
