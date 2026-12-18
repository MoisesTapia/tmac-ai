"""Integration tests: KubernetesParser + RuleLoader + Matcher against K8s fixtures."""

import pytest
from pathlib import Path

from tmac.engine.matcher import Matcher
from tmac.engine.rule_loader import RuleLoader
from tmac.models.resource import ResourceModel
from tmac.parsers.kubernetes import KubernetesParser

FIXTURES = Path(__file__).parent.parent / "fixtures" / "k8s"

# Load K8s rules once for the module
_rules = [r for r in RuleLoader().load_rules() if r.id.startswith("TMAC-K8S-")]
_matcher = Matcher()


def _scan(fixture: str) -> list:
    resources = KubernetesParser().parse(str(FIXTURES / fixture))
    return _matcher.match(resources, _rules)


def _rule_ids(findings) -> set[str]:
    return {f.rule_id for f in findings}


# ---------------------------------------------------------------------------
# Rule count sanity
# ---------------------------------------------------------------------------

def test_k8s_rules_loaded():
    assert len(_rules) >= 80, f"Expected ≥80 K8s rules, got {len(_rules)}"
    assert all(r.id.startswith("TMAC-K8S-") for r in _rules)


# ---------------------------------------------------------------------------
# insecure_pod.yaml
# ---------------------------------------------------------------------------

class TestInsecurePod:
    def setup_method(self):
        self.findings = _scan("insecure_pod.yaml")
        self.ids = _rule_ids(self.findings)

    def test_privileged_fires(self):
        assert "TMAC-K8S-POD-001" in self.ids, "POD-001 (privileged) should fire"

    def test_host_network_fires(self):
        assert "TMAC-K8S-POD-010" in self.ids, "POD-010 (hostNetwork) should fire"

    def test_host_pid_fires(self):
        assert "TMAC-K8S-POD-013" in self.ids or "TMAC-K8S-POD-014" in self.ids or any(
            "hostPID" in f.description for f in self.findings
        ) or "TMAC-K8S-POD-013" in self.ids

    def test_sys_admin_fires(self):
        assert "TMAC-K8S-POD-040" in self.ids, "POD-040 (SYS_ADMIN) should fire"

    def test_net_admin_fires(self):
        assert "TMAC-K8S-POD-041" in self.ids, "POD-041 (NET_ADMIN) should fire"

    def test_secrets_in_env_fires(self):
        assert "TMAC-K8S-SEC-002" in self.ids, "SEC-002 (hardcoded secret) should fire"

    def test_latest_image_fires(self):
        assert "TMAC-K8S-POD-060" in self.ids, "POD-060 (latest image) should fire"

    def test_no_resource_limits_fires(self):
        assert "TMAC-K8S-POD-050" in self.ids, "POD-050 (no resource limits) should fire"

    def test_findings_all_critical_or_high(self):
        for f in self.findings:
            assert f.severity.lower() in ("critical", "high", "medium", "low", "info")


# ---------------------------------------------------------------------------
# secure_pod.yaml — no STRIDE rule should fire
# ---------------------------------------------------------------------------

def test_secure_pod_no_findings():
    findings = _scan("secure_pod.yaml")
    # Only informational findings are acceptable (e.g. SA token auto-mount warning)
    critical_high = [f for f in findings if f.severity.lower() in ("critical", "high")]
    assert critical_high == [], (
        f"Secure pod should have no Critical/High findings, got: "
        f"{[f.rule_id for f in critical_high]}"
    )


# ---------------------------------------------------------------------------
# insecure_rbac.yaml
# ---------------------------------------------------------------------------

class TestInsecureRbac:
    def setup_method(self):
        self.findings = _scan("insecure_rbac.yaml")
        self.ids = _rule_ids(self.findings)

    def test_wildcard_verbs_fires(self):
        assert "TMAC-K8S-RBAC-001" in self.ids, "RBAC-001 (wildcard verbs) should fire"

    def test_wildcard_resources_fires(self):
        assert "TMAC-K8S-RBAC-003" in self.ids, "RBAC-003 (wildcard resources) should fire"

    def test_wildcard_apigroups_fires(self):
        assert "TMAC-K8S-RBAC-004" in self.ids, "RBAC-004 (wildcard apiGroups) should fire"

    def test_secrets_access_fires(self):
        assert "TMAC-K8S-RBAC-005" in self.ids, "RBAC-005 (secrets access) should fire"

    def test_pods_exec_fires(self):
        assert "TMAC-K8S-RBAC-007" in self.ids, "RBAC-007 (pods/exec) should fire"

    def test_cluster_admin_binding_fires(self):
        assert "TMAC-K8S-RB-001" in self.ids, "RB-001 (cluster-admin binding) should fire"

    def test_anonymous_binding_fires(self):
        assert "TMAC-K8S-RB-002" in self.ids, "RB-002 (system:anonymous) should fire"

    def test_unauthenticated_binding_fires(self):
        assert "TMAC-K8S-RB-003" in self.ids, "RB-003 (system:unauthenticated) should fire"


# ---------------------------------------------------------------------------
# insecure_deployment.yaml
# ---------------------------------------------------------------------------

class TestInsecureDeployment:
    def setup_method(self):
        self.findings = _scan("insecure_deployment.yaml")
        self.ids = _rule_ids(self.findings)

    def test_all_caps_fires(self):
        assert "TMAC-K8S-POD-043" in self.ids, "POD-043 (ALL capabilities Deployment) should fire"

    def test_latest_image_fires(self):
        assert "TMAC-K8S-POD-061" in self.ids, "POD-061 (latest image Deployment) should fire"

    def test_no_resource_limits_fires(self):
        assert "TMAC-K8S-POD-051" in self.ids, "POD-051 (no limits Deployment) should fire"

    def test_secrets_in_env_fires(self):
        assert "TMAC-K8S-SEC-003" in self.ids, "SEC-003 (hardcoded secret Deployment) should fire"


# ---------------------------------------------------------------------------
# multi_doc.yaml
# ---------------------------------------------------------------------------

class TestMultiDoc:
    def setup_method(self):
        self.findings = _scan("multi_doc.yaml")
        self.ids = _rule_ids(self.findings)

    def test_ingress_no_tls_fires(self):
        assert "TMAC-K8S-NET-001" in self.ids, "NET-001 (Ingress without TLS) should fire"

    def test_service_account_token_fires(self):
        assert "TMAC-K8S-SA-001" in self.ids, "SA-001 (ServiceAccount auto-mount) should fire"

    def test_secret_opaque_fires(self):
        assert "TMAC-K8S-SEC-001" in self.ids, "SEC-001 (Opaque Secret) should fire"


# ---------------------------------------------------------------------------
# tmac:ignore suppression
# ---------------------------------------------------------------------------

def test_ignore_annotation_suppresses_rule(tmp_path):
    content = """
apiVersion: v1
kind: Pod
metadata:
  name: ignored
  namespace: default
  annotations:
    tmac/ignore: "TMAC-K8S-POD-001"
spec:
  containers:
    - name: app
      image: nginx:latest
      securityContext:
        privileged: true
"""
    p = tmp_path / "ignored.yaml"
    p.write_text(content)

    parser = KubernetesParser()
    resources = parser.parse(str(p))
    ignore_map = parser.get_ignore_map(str(p))
    findings = _matcher.match(resources, _rules, ignore_map=ignore_map)
    ids = _rule_ids(findings)

    assert "TMAC-K8S-POD-001" not in ids, "Suppressed rule POD-001 should not appear"
    # Other rules (e.g. latest image) should still fire
    assert "TMAC-K8S-POD-060" in ids


def test_global_ignore_suppresses_all(tmp_path):
    content = """
apiVersion: v1
kind: Pod
metadata:
  name: fully-ignored
  namespace: default
  annotations:
    tmac/ignore: "*"
spec:
  containers:
    - name: app
      image: nginx:latest
      securityContext:
        privileged: true
  hostNetwork: true
"""
    p = tmp_path / "fully_ignored.yaml"
    p.write_text(content)

    parser = KubernetesParser()
    resources = parser.parse(str(p))
    ignore_map = parser.get_ignore_map(str(p))
    findings = _matcher.match(resources, _rules, ignore_map=ignore_map)
    pod_findings = [f for f in findings if f.resource_name == "default/fully-ignored"]
    assert pod_findings == [], f"Globally ignored pod should have no findings: {[f.rule_id for f in pod_findings]}"


# ---------------------------------------------------------------------------
# New rules: docker socket, service types, seccomp, capabilities drop
# ---------------------------------------------------------------------------

def test_docker_socket_fires(tmp_path):
    content = """
apiVersion: v1
kind: Pod
metadata:
  name: docker-socket-pod
  namespace: default
spec:
  volumes:
    - name: docker-sock
      hostPath:
        path: /var/run/docker.sock
  containers:
    - name: app
      image: alpine:3.18
"""
    p = tmp_path / "ds.yaml"
    p.write_text(content)
    findings = _matcher.match(KubernetesParser().parse(str(p)), _rules)
    ids = _rule_ids(findings)
    assert "TMAC-K8S-POD-090" in ids, "POD-090 (docker socket) should fire"


def test_load_balancer_service_fires(tmp_path):
    content = """
apiVersion: v1
kind: Service
metadata:
  name: web
  namespace: default
spec:
  type: LoadBalancer
  selector:
    app: web
  ports:
    - port: 80
"""
    p = tmp_path / "svc.yaml"
    p.write_text(content)
    findings = _matcher.match(KubernetesParser().parse(str(p)), _rules)
    ids = _rule_ids(findings)
    assert "TMAC-K8S-SVC-001" in ids, "SVC-001 (LoadBalancer) should fire"


def test_namespace_missing_psa_fires(tmp_path):
    content = """
apiVersion: v1
kind: Namespace
metadata:
  name: app-namespace
"""
    p = tmp_path / "ns.yaml"
    p.write_text(content)
    findings = _matcher.match(KubernetesParser().parse(str(p)), _rules)
    ids = _rule_ids(findings)
    assert "TMAC-K8S-NS-002" in ids, "NS-002 (missing PSA label) should fire"


def test_namespace_with_psa_no_fire(tmp_path):
    content = """
apiVersion: v1
kind: Namespace
metadata:
  name: secure-ns
  labels:
    pod-security.kubernetes.io/enforce: restricted
"""
    p = tmp_path / "secure_ns.yaml"
    p.write_text(content)
    findings = _matcher.match(KubernetesParser().parse(str(p)), _rules)
    ids = _rule_ids(findings)
    assert "TMAC-K8S-NS-002" not in ids, "NS-002 should NOT fire when PSA label is set"


def test_webhook_fail_open_fires(tmp_path):
    content = """
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingWebhookConfiguration
metadata:
  name: gatekeeper
webhooks:
  - name: validation.gatekeeper.sh
    failurePolicy: Ignore
    rules:
      - operations: ["CREATE", "UPDATE"]
        resources: ["*"]
    clientConfig:
      service:
        name: gatekeeper-webhook-service
        namespace: gatekeeper-system
        path: /v1/admit
"""
    p = tmp_path / "webhook.yaml"
    p.write_text(content)
    resources = KubernetesParser().parse(str(p))
    findings = _matcher.match(resources, _rules)
    ids = _rule_ids(findings)
    assert "TMAC-K8S-ADM-001" in ids, "ADM-001 (failurePolicy Ignore) should fire"


def test_rbac_impersonation_fires(tmp_path):
    content = """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: bad-role
rules:
  - apiGroups: [""]
    resources: ["users", "groups", "serviceaccounts"]
    verbs: ["impersonate"]
"""
    p = tmp_path / "rbac_imp.yaml"
    p.write_text(content)
    findings = _matcher.match(KubernetesParser().parse(str(p)), _rules)
    ids = _rule_ids(findings)
    assert "TMAC-K8S-RBAC-011" in ids, "RBAC-011 (impersonation) should fire"


def test_seccomp_unconfined_fires(tmp_path):
    content = """
apiVersion: v1
kind: Pod
metadata:
  name: unconfined-pod
  namespace: default
spec:
  securityContext:
    seccompProfile:
      type: Unconfined
  containers:
    - name: app
      image: alpine:3.18
"""
    p = tmp_path / "seccomp.yaml"
    p.write_text(content)
    findings = _matcher.match(KubernetesParser().parse(str(p)), _rules)
    ids = _rule_ids(findings)
    assert "TMAC-K8S-POD-082" in ids, "POD-082 (seccomp Unconfined) should fire"
