"""
Unit Test Suite for VANGUARD CI/CD Supply Chain Security Engine
Validates detection logic across workflow auditing, secret scanning, dependency confusion, and scoring.
"""

import unittest
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vanguard.core.workflow_auditor import WorkflowAuditor
from vanguard.core.secrets_sentinel import SecretsSentinel
from vanguard.core.dependency_shield import DependencyShield
from vanguard.core.scorecard import ScorecardEngine

class TestWorkflowAuditor(unittest.TestCase):
    def setUp(self):
        self.auditor = WorkflowAuditor()

    def test_detect_ppe_pull_request_target(self):
        workflow = """
name: Insecure CI
on:
  pull_request_target:
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v2
        with:
          ref: ${{ github.event.pull_request.head.sha }}
"""
        findings = self.auditor.audit_workflow_content(workflow)
        ppe = [f for f in findings if f.category == "PPE"]
        self.assertTrue(len(ppe) > 0)
        self.assertEqual(ppe[0].severity, "CRITICAL")

    def test_detect_script_injection(self):
        workflow = """
name: Injection Test
on: [issues]
jobs:
  run:
    steps:
      - run: echo "Issue: ${{ github.event.issue.title }}"
"""
        findings = self.auditor.audit_workflow_content(workflow)
        inj = [f for f in findings if f.category == "SCRIPT_INJECTION"]
        self.assertTrue(len(inj) > 0)
        self.assertEqual(inj[0].severity, "HIGH")

    def test_detect_unpinned_action(self):
        workflow = """
name: Unpinned Test
on: [push]
jobs:
  run:
    steps:
      - uses: actions/checkout@v3
"""
        findings = self.auditor.audit_workflow_content(workflow)
        unpinned = [f for f in findings if f.category == "ACTION_PINNING"]
        self.assertTrue(len(unpinned) > 0)

    def test_detect_missing_permissions(self):
        workflow = """
name: No Permissions
on: [push]
jobs:
  build:
    steps:
      - run: echo "build"
"""
        findings = self.auditor.audit_workflow_content(workflow)
        perms = [f for f in findings if f.category == "TOKEN_PERMISSIONS"]
        self.assertTrue(len(perms) > 0)

class TestSecretsSentinel(unittest.TestCase):
    def setUp(self):
        self.sentinel = SecretsSentinel()

    def test_detect_aws_access_key(self):
        code = 'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"'
        findings = self.sentinel.scan_content(code)
        aws = [f for f in findings if "AWS" in f.secret_type]
        self.assertTrue(len(aws) > 0)
        self.assertEqual(aws[0].severity, "CRITICAL")

    def test_detect_github_token(self):
        code = 'TOKEN = "ghp_1234567890abcdefghijklmnopqrstuvwxyz"'
        findings = self.sentinel.scan_content(code)
        gh = [f for f in findings if "GitHub" in f.secret_type]
        self.assertTrue(len(gh) > 0)

    def test_detect_stripe_key(self):
        code = 'STRIPE = "sk_test_1234567890abcdefghijklmnopqrst"'
        findings = self.sentinel.scan_content(code)
        stripe = [f for f in findings if "Stripe" in f.secret_type]
        self.assertTrue(len(stripe) > 0)

    def test_shannon_entropy_calculation(self):
        low_entropy = SecretsSentinel.calculate_shannon_entropy("aaaaaaa")
        high_entropy = SecretsSentinel.calculate_shannon_entropy("4k8F#m9$zL2@qP7*")
        self.assertLess(low_entropy, 1.0)
        self.assertGreater(high_entropy, 3.5)

class TestDependencyShield(unittest.TestCase):
    def setUp(self):
        self.shield = DependencyShield()

    def test_detect_unpinned_requirements(self):
        reqs = "requests>=2.28.0\nflask\n"
        findings = self.shield.scan_requirements_txt(reqs)
        unpinned = [f for f in findings if f.category == "UNPINNED_DEPENDENCY"]
        self.assertTrue(len(unpinned) >= 2)

    def test_detect_dependency_confusion(self):
        reqs = "corp-fintech-auth-core==1.0.0\n"
        findings = self.shield.scan_requirements_txt(reqs)
        confusion = [f for f in findings if f.category == "DEPENDENCY_CONFUSION_RISK"]
        self.assertTrue(len(confusion) > 0)

    def test_detect_package_json_floating_version(self):
        pkg_json = '{"dependencies": {"express": "^4.18.2", "lodash": "*"}}'
        findings = self.shield.scan_package_json(pkg_json)
        floating = [f for f in findings if f.category == "FLOATING_VERSION_RANGE"]
        self.assertEqual(len(floating), 2)

class TestScorecardEngine(unittest.TestCase):
    def setUp(self):
        self.engine = ScorecardEngine()
        self.wf = WorkflowAuditor()
        self.sentinel = SecretsSentinel()
        self.shield = DependencyShield()

    def test_scorecard_calculation(self):
        # Empty findings -> Hardened
        card = self.engine.compute([], [], [])
        self.assertEqual(card.grade, "A")
        self.assertEqual(card.score, 100)
        self.assertIn("SLSA Level 3", card.slsa_level)

if __name__ == "__main__":
    unittest.main()
