"""K8s audit tests — covers all bugs found and fixed in the tmac k8s audit wave.

BUG-1  _K8S_MARKER_RE dead-code removed from kubernetes.py
BUG-2  _IGNORE_INLINE_RE compiled but never used — inline # tmac:ignore comment
       suppression now implemented in _comment_ignores() / _build_attributes()
BUG-3  _build_line_map() incorrectly matched 'name:' inside annotation values;
       fixed by tracking metadata indentation depth
BUG-4  NET-001/NET-002 duplicate rules — NET-002 removed
BUG-5  RBAC-006/RBAC-013 duplicate rules — RBAC-013 removed
BUG-6  ING-001 path 'spec.rules.http' → 'rules.http' (never fired before)
BUG-7  NET-010 path 'spec.egress' → 'egress' (fired for every NetworkPolicy)
BUG-8  NET-011 path 'spec.podSelector' → 'podSelector' (never fired before)
BUG-9  NS-003 constant-fire: rule removed and replaced with a comment
BUG-10 RBAC-011 overbroad: now requires both resources contains 'users' AND
       verbs contains 'impersonate' via and_check
BUG-11 SEC-002/003/011/012 misleading names fixed (not 'hardcoded value')
NEW    RB-004: RoleBinding referencing cluster-admin ClusterRole
NEW    INIT-001..006: initContainers security rules (privileged, image tag, etc.)
"""

from __future__ import annotations

import re
import textwrap
import tempfile
import os
from pathlib import Path

import pytest

from tmac.parsers.kubernetes import (
    KubernetesParser,
    _IGNORE_INLINE_RE,
    _parse_ignore_comment,
)
from tmac.engine.matcher import Matcher
from tmac.engine.rule_loader import RuleLoader

# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

_loader = RuleLoader()
_all_k8s_rules = [r for r in _loader.load_rules() if r.id.startswith("TMAC-K8S-")]
_matcher = Matcher()


def _parse(yaml_text: str) -> list:
    with tempfile.NamedTemporaryFile(
        suffix=".yaml", mode="w", encoding="utf-8", delete=False
    ) as f:
        f.write(textwrap.dedent(yaml_text))
        name = f.name
    try:
        return KubernetesParser().parse(name)
    finally:
        os.unlink(name)


def _scan(yaml_text: str, rules=None) -> list:
    """Parse YAML and run the rules, honouring _tmac_ignore suppressions."""
    from tmac.parsers.terraform import merge_ignores as _mi
    resources = _parse(yaml_text)
    # Build the ignore_map from embedded _tmac_ignore (mirrors scanner.py logic)
    ignore_map: dict = {}
    for r in resources:
        ignores = r.attributes.get("_tmac_ignore", [])
        if ignores:
            key = (r.resource_type, r.name)
            ignore_map[key] = _mi(ignore_map.get(key, []), ignores)
    return _matcher.match(resources, rules or _all_k8s_rules, ignore_map=ignore_map)


def _ids(findings) -> set:
    return {f.rule_id for f in findings}


# ---------------------------------------------------------------------------
# BUG-1 — _K8S_MARKER_RE dead code removed
# ---------------------------------------------------------------------------

def test_k8s_marker_re_gone():
    """The dead _K8S_MARKER_RE constant must no longer exist in the module."""
    import tmac.parsers.kubernetes as k8s_mod
    assert not hasattr(k8s_mod, "_K8S_MARKER_RE"), (
        "_K8S_MARKER_RE was dead code and should have been removed"
    )


# ---------------------------------------------------------------------------
# BUG-2 — inline comment suppression (# tmac:ignore)
# ---------------------------------------------------------------------------

class TestParseIgnoreComment:
    """Unit tests for the _parse_ignore_comment() helper."""

    def _match(self, text: str) -> re.Match:
        m = _IGNORE_INLINE_RE.search(text)
        assert m is not None, f"Pattern did not match: {text!r}"
        return m

    def test_bare_ignore_returns_wildcard(self):
        assert _parse_ignore_comment(self._match("# tmac:ignore")) == ["*"]

    def test_single_rule_in_list(self):
        assert _parse_ignore_comment(self._match("# tmac:ignore[K8S-POD-001]")) == ["K8S-POD-001"]

    def test_two_rules_split_by_comma(self):
        result = _parse_ignore_comment(
            self._match("# tmac:ignore[TMAC-K8S-POD-001,TMAC-K8S-POD-002]")
        )
        assert result == ["TMAC-K8S-POD-001", "TMAC-K8S-POD-002"]

    def test_whitespace_trimmed(self):
        result = _parse_ignore_comment(
            self._match("# tmac:ignore[ RULE-A , RULE-B ]")
        )
        assert result == ["RULE-A", "RULE-B"]

    def test_empty_bracket_returns_wildcard(self):
        assert _parse_ignore_comment(self._match("# tmac:ignore[]")) == ["*"]


class TestInlineCommentSuppression:
    """Integration tests: comment-based suppression in K8s YAML."""

    def test_comment_above_resource_suppresses_rule(self):
        """# tmac:ignore comment directly above apiVersion: suppresses the rule."""
        yaml_text = """\
# tmac:ignore[TMAC-K8S-NS-002]
apiVersion: v1
kind: Namespace
metadata:
  name: test-ns
"""
        resources = _parse(yaml_text)
        assert len(resources) == 1
        ignores = resources[0].attributes.get("_tmac_ignore", [])
        assert "TMAC-K8S-NS-002" in ignores

    def test_bare_comment_becomes_wildcard(self):
        yaml_text = """\
# tmac:ignore
apiVersion: v1
kind: Namespace
metadata:
  name: test-ns
"""
        resources = _parse(yaml_text)
        assert resources[0].attributes.get("_tmac_ignore") == ["*"]

    def test_multi_rule_comment_split(self):
        """Comma-separated rule IDs all appear in _tmac_ignore."""
        yaml_text = """\
# tmac:ignore[TMAC-K8S-NS-002,TMAC-K8S-NS-001]
apiVersion: v1
kind: Namespace
metadata:
  name: test-ns
"""
        resources = _parse(yaml_text)
        ignores = resources[0].attributes.get("_tmac_ignore", [])
        assert "TMAC-K8S-NS-002" in ignores
        assert "TMAC-K8S-NS-001" in ignores

    def test_annotation_and_comment_merged(self):
        """Annotation-based and comment-based ignores are merged."""
        yaml_text = """\
# tmac:ignore[TMAC-K8S-POD-001]
apiVersion: v1
kind: Pod
metadata:
  name: test-pod
  namespace: default
  annotations:
    tmac/ignore: "TMAC-K8S-POD-002"
spec:
  containers:
    - name: app
      image: alpine:3.18
"""
        resources = _parse(yaml_text)
        ignores = resources[0].attributes.get("_tmac_ignore", [])
        assert "TMAC-K8S-POD-001" in ignores
        assert "TMAC-K8S-POD-002" in ignores

    def test_no_comment_no_ignores(self):
        yaml_text = """\
apiVersion: v1
kind: Namespace
metadata:
  name: clean-ns
"""
        resources = _parse(yaml_text)
        assert "_tmac_ignore" not in resources[0].attributes

    def test_rule_suppressed_by_inline_comment(self):
        """A finding is suppressed when the resource has a matching comment ignore."""
        yaml_text = """\
# tmac:ignore[TMAC-K8S-NS-002]
apiVersion: v1
kind: Namespace
metadata:
  name: suppressed-ns
"""
        findings = _scan(yaml_text)
        ids = _ids(findings)
        assert "TMAC-K8S-NS-002" not in ids, (
            "NS-002 should be suppressed by inline comment"
        )

    def test_multi_doc_comment_scoped_to_correct_resource(self):
        """In a multi-document YAML, comments are scoped to their respective document."""
        yaml_text = """\
# tmac:ignore[TMAC-K8S-NS-002]
apiVersion: v1
kind: Namespace
metadata:
  name: suppressed-ns
---
apiVersion: v1
kind: Namespace
metadata:
  name: not-suppressed-ns
"""
        resources = _parse(yaml_text)
        assert len(resources) == 2
        # First resource has the ignore
        first = next(r for r in resources if "suppressed-ns" in r.name)
        second = next(r for r in resources if "not-suppressed-ns" in r.name)
        assert "TMAC-K8S-NS-002" in first.attributes.get("_tmac_ignore", [])
        assert "_tmac_ignore" not in second.attributes


# ---------------------------------------------------------------------------
# BUG-3 — _build_line_map false name matches inside annotations
# ---------------------------------------------------------------------------

class TestBuildLineMap:
    """Line map must not capture 'name:' keys nested inside annotation values."""

    def test_nested_name_in_annotation_not_captured(self):
        """A 'name:' key inside a multi-line annotation value must not overwrite
        the resource name in the line map."""
        yaml_text = """\
apiVersion: v1
kind: Pod
metadata:
  name: real-name
  annotations:
    description: |
      name: something-else
      This is a multi-line annotation with a name: key inside.
spec:
  containers:
    - name: app
      image: alpine:3.18
"""
        resources = _parse(yaml_text)
        assert len(resources) == 1
        # The resource name should be 'real-name', not 'something-else'
        assert "real-name" in resources[0].name

    def test_correct_line_number_reported(self):
        """Line number should point to the name: line, not to nested annotation content."""
        yaml_text = """\
apiVersion: v1
kind: Pod
metadata:
  name: my-pod
spec:
  containers:
    - name: app
      image: alpine:3.18
"""
        resources = _parse(yaml_text)
        assert len(resources) == 1
        # Line 4 is 'name: my-pod' (1-indexed)
        assert resources[0].line_number == 4


# ---------------------------------------------------------------------------
# BUG-4 — NET-001/NET-002 duplicate removed
# ---------------------------------------------------------------------------

def test_net002_rule_removed():
    """TMAC-K8S-NET-002 must not exist — it was an exact duplicate of NET-001."""
    ids = {r.id for r in _all_k8s_rules}
    assert "TMAC-K8S-NET-002" not in ids, (
        "TMAC-K8S-NET-002 was a duplicate of NET-001 and should be removed"
    )


def test_net001_still_fires_on_insecure_ingress():
    """TMAC-K8S-NET-001 (High) must fire on an Ingress without TLS."""
    yaml_text = """\
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: insecure-ingress
  namespace: default
spec:
  rules:
    - host: example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: web
                port:
                  number: 80
"""
    findings = _scan(yaml_text)
    assert "TMAC-K8S-NET-001" in _ids(findings), "NET-001 must still fire after NET-002 removal"


def test_insecure_ingress_produces_only_one_tls_finding():
    """After removing NET-002, a TLS-less Ingress should fire NET-001 exactly once."""
    yaml_text = """\
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: insecure
  namespace: default
spec:
  rules:
    - host: example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: web
                port:
                  number: 80
"""
    findings = [f for f in _scan(yaml_text) if f.rule_id in ("TMAC-K8S-NET-001", "TMAC-K8S-NET-002")]
    assert len(findings) == 1 and findings[0].rule_id == "TMAC-K8S-NET-001"


# ---------------------------------------------------------------------------
# BUG-5 — RBAC-006/RBAC-013 duplicate removed
# ---------------------------------------------------------------------------

def test_rbac013_rule_removed():
    """TMAC-K8S-RBAC-013 must not exist — it was an exact duplicate of RBAC-006."""
    ids = {r.id for r in _all_k8s_rules}
    assert "TMAC-K8S-RBAC-013" not in ids


def test_rbac006_still_fires_on_secrets_role():
    """TMAC-K8S-RBAC-006 must still fire on a Role with secrets access."""
    yaml_text = """\
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: secret-reader
  namespace: default
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["get", "list"]
"""
    findings = _scan(yaml_text)
    assert "TMAC-K8S-RBAC-006" in _ids(findings)


def test_secrets_role_fires_once_not_twice():
    """After RBAC-013 removal, a secrets Role should fire RBAC-006 exactly once."""
    yaml_text = """\
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: secret-reader
  namespace: default
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["get"]
"""
    findings = [f for f in _scan(yaml_text) if f.rule_id in ("TMAC-K8S-RBAC-006", "TMAC-K8S-RBAC-013")]
    assert len(findings) == 1 and findings[0].rule_id == "TMAC-K8S-RBAC-006"


# ---------------------------------------------------------------------------
# BUG-6 — ING-001 path fix: spec.rules.http → rules.http
# ---------------------------------------------------------------------------

def test_ing001_fires_on_http_ingress():
    """ING-001 must fire on an Ingress with HTTP rules but no TLS."""
    yaml_text = """\
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: http-ingress
  namespace: default
spec:
  rules:
    - host: example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: web
                port:
                  number: 80
"""
    findings = _scan(yaml_text)
    assert "TMAC-K8S-ING-001" in _ids(findings), (
        "ING-001 (rules.http exists) must fire on an HTTP Ingress"
    )


def test_ing001_does_not_fire_when_no_http_rules():
    """ING-001 must not fire on a minimal Ingress with no HTTP rules at all."""
    yaml_text = """\
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: passthrough-ingress
  namespace: default
spec:
  tls:
    - hosts:
        - example.com
      secretName: tls-secret
"""
    findings = _scan(yaml_text)
    assert "TMAC-K8S-ING-001" not in _ids(findings), (
        "ING-001 must not fire when there are no HTTP rules"
    )


# ---------------------------------------------------------------------------
# BUG-7 — NET-010 path fix: spec.egress → egress
# ---------------------------------------------------------------------------

def test_net010_fires_on_networkpolicy_without_egress():
    """NET-010 must fire when a NetworkPolicy has no egress rules."""
    yaml_text = """\
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: ingress-only
  namespace: default
spec:
  podSelector:
    matchLabels:
      app: web
  policyTypes:
    - Ingress
  ingress:
    - from:
        - podSelector: {}
"""
    findings = _scan(yaml_text)
    assert "TMAC-K8S-NET-010" in _ids(findings), (
        "NET-010 must fire when spec.egress is absent"
    )


def test_net010_does_not_fire_when_egress_defined():
    """NET-010 must NOT fire when the NetworkPolicy defines explicit egress rules."""
    yaml_text = """\
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: with-egress
  namespace: default
spec:
  podSelector:
    matchLabels:
      app: web
  policyTypes:
    - Egress
  egress:
    - to:
        - ipBlock:
            cidr: 10.0.0.0/8
"""
    findings = _scan(yaml_text)
    assert "TMAC-K8S-NET-010" not in _ids(findings), (
        "NET-010 must not fire when egress rules are defined"
    )


# ---------------------------------------------------------------------------
# BUG-8 — NET-011 path fix: spec.podSelector → podSelector
# ---------------------------------------------------------------------------

def test_net011_fires_on_empty_pod_selector():
    """NET-011 must fire when podSelector is an empty dict."""
    yaml_text = """\
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny
  namespace: default
spec:
  podSelector: {}
  policyTypes:
    - Ingress
"""
    findings = _scan(yaml_text)
    assert "TMAC-K8S-NET-011" in _ids(findings), (
        "NET-011 must fire when podSelector: {} (applies to all pods)"
    )


def test_net011_does_not_fire_with_specific_selector():
    """NET-011 must not fire when podSelector targets specific pods."""
    yaml_text = """\
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: targeted
  namespace: default
spec:
  podSelector:
    matchLabels:
      app: frontend
  policyTypes:
    - Ingress
"""
    findings = _scan(yaml_text)
    assert "TMAC-K8S-NET-011" not in _ids(findings), (
        "NET-011 must not fire when podSelector targets specific pods"
    )


# ---------------------------------------------------------------------------
# BUG-9 — NS-003 removed (constant-fire false-positive)
# ---------------------------------------------------------------------------

def test_ns003_rule_removed():
    """TMAC-K8S-NS-003 must not exist — it fired unconditionally on every Namespace."""
    ids = {r.id for r in _all_k8s_rules}
    assert "TMAC-K8S-NS-003" not in ids


def test_namespace_scan_does_not_produce_ns003():
    """Scanning any Namespace must not produce TMAC-K8S-NS-003 findings."""
    yaml_text = """\
apiVersion: v1
kind: Namespace
metadata:
  name: app-namespace
"""
    findings = _scan(yaml_text)
    assert "TMAC-K8S-NS-003" not in _ids(findings)


# ---------------------------------------------------------------------------
# BUG-10 — RBAC-011 now requires both resources AND verbs
# ---------------------------------------------------------------------------

def test_rbac011_fires_with_impersonate_verb():
    """RBAC-011 must fire when both 'users' resource and 'impersonate' verb are present."""
    yaml_text = """\
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: impersonator
rules:
  - apiGroups: [""]
    resources: ["users", "groups", "serviceaccounts"]
    verbs: ["impersonate"]
"""
    findings = _scan(yaml_text)
    assert "TMAC-K8S-RBAC-011" in _ids(findings), (
        "RBAC-011 must fire when users+impersonate present"
    )


def test_rbac011_does_not_fire_without_impersonate_verb():
    """RBAC-011 must NOT fire when 'users' is a resource but verb is only 'get'."""
    yaml_text = """\
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: user-reader
rules:
  - apiGroups: [""]
    resources: ["users"]
    verbs: ["get", "list", "watch"]
"""
    findings = _scan(yaml_text)
    assert "TMAC-K8S-RBAC-011" not in _ids(findings), (
        "RBAC-011 must not fire when impersonate verb is absent"
    )


# ---------------------------------------------------------------------------
# BUG-11 — Rule names corrected (SEC-002/003/011/012)
# ---------------------------------------------------------------------------

def test_sec_rule_names_corrected():
    """SEC-002/003/011/012 names must NOT say 'Hardcoded' (they check key names, not values)."""
    rules_by_id = {r.id: r for r in _all_k8s_rules}
    for rule_id in ("TMAC-K8S-SEC-002", "TMAC-K8S-SEC-003", "TMAC-K8S-SEC-011", "TMAC-K8S-SEC-012"):
        if rule_id not in rules_by_id:
            continue
        name = rules_by_id[rule_id].name
        assert "hardcoded" not in name.lower(), (
            f"{rule_id} name still says 'hardcoded': {name!r}. "
            "The rule checks variable key names, not values."
        )
        assert "secret-named" in name.lower() or "sensitive" in name.lower() or "plain-text" in name.lower(), (
            f"{rule_id} name should convey it checks variable names: {name!r}"
        )


# ---------------------------------------------------------------------------
# NEW — RB-004: RoleBinding grants cluster-admin
# ---------------------------------------------------------------------------

def test_rb004_fires_on_role_binding_to_cluster_admin():
    """RB-004 must fire on a RoleBinding that references cluster-admin."""
    yaml_text = """\
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: bad-binding
  namespace: default
subjects:
  - kind: ServiceAccount
    name: app-sa
    namespace: default
roleRef:
  kind: ClusterRole
  name: cluster-admin
  apiGroup: rbac.authorization.k8s.io
"""
    findings = _scan(yaml_text)
    assert "TMAC-K8S-RB-004" in _ids(findings), (
        "RB-004 must fire when a RoleBinding references cluster-admin"
    )


def test_rb004_does_not_fire_on_safe_role_binding():
    """RB-004 must NOT fire when roleRef.name is not cluster-admin."""
    yaml_text = """\
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: safe-binding
  namespace: default
subjects:
  - kind: User
    name: dev-user
roleRef:
  kind: Role
  name: pod-reader
  apiGroup: rbac.authorization.k8s.io
"""
    findings = _scan(yaml_text)
    assert "TMAC-K8S-RB-004" not in _ids(findings)


def test_rb001_still_fires_on_cluster_role_binding_to_admin():
    """RB-001 must still fire for ClusterRoleBinding to cluster-admin."""
    yaml_text = """\
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: admin-binding
subjects:
  - kind: User
    name: admin-user
roleRef:
  kind: ClusterRole
  name: cluster-admin
  apiGroup: rbac.authorization.k8s.io
"""
    findings = _scan(yaml_text)
    assert "TMAC-K8S-RB-001" in _ids(findings)


# ---------------------------------------------------------------------------
# NEW — INIT-001..006: initContainers security rules
# ---------------------------------------------------------------------------

def test_init001_fires_on_privileged_init_container():
    """INIT-001 must fire on a Pod with a privileged initContainer."""
    yaml_text = """\
apiVersion: v1
kind: Pod
metadata:
  name: pod-with-priv-init
  namespace: default
spec:
  initContainers:
    - name: setup
      image: alpine:3.18
      securityContext:
        privileged: true
  containers:
    - name: app
      image: alpine:3.18
      securityContext:
        privileged: false
"""
    findings = _scan(yaml_text)
    assert "TMAC-K8S-INIT-001" in _ids(findings), (
        "INIT-001 must fire when an initContainer is privileged"
    )


def test_init001_does_not_fire_when_init_container_safe():
    """INIT-001 must not fire when initContainers are non-privileged."""
    yaml_text = """\
apiVersion: v1
kind: Pod
metadata:
  name: safe-pod
  namespace: default
spec:
  initContainers:
    - name: setup
      image: alpine:3.18
      securityContext:
        privileged: false
  containers:
    - name: app
      image: alpine:3.18
"""
    findings = _scan(yaml_text)
    assert "TMAC-K8S-INIT-001" not in _ids(findings)


def test_init002_fires_on_deployment_with_privileged_init():
    """INIT-002 must fire on a Deployment with a privileged initContainer."""
    yaml_text = """\
apiVersion: apps/v1
kind: Deployment
metadata:
  name: dep-priv-init
  namespace: default
spec:
  selector:
    matchLabels:
      app: test
  template:
    metadata:
      labels:
        app: test
    spec:
      initContainers:
        - name: setup
          image: alpine:3.18
          securityContext:
            privileged: true
      containers:
        - name: app
          image: alpine:3.18
          resources:
            limits:
              cpu: "100m"
              memory: "128Mi"
"""
    findings = _scan(yaml_text)
    assert "TMAC-K8S-INIT-002" in _ids(findings)


def test_init005_fires_on_latest_image_in_init_container():
    """INIT-005 must fire when an initContainer uses the 'latest' image tag."""
    yaml_text = """\
apiVersion: v1
kind: Pod
metadata:
  name: latest-init-pod
  namespace: default
spec:
  initContainers:
    - name: setup
      image: alpine:latest
  containers:
    - name: app
      image: alpine:3.18
"""
    findings = _scan(yaml_text)
    assert "TMAC-K8S-INIT-005" in _ids(findings), (
        "INIT-005 must fire when an initContainer uses 'latest' image tag"
    )


def test_init005_does_not_fire_with_pinned_image():
    """INIT-005 must not fire when the initContainer image uses a specific tag."""
    yaml_text = """\
apiVersion: v1
kind: Pod
metadata:
  name: pinned-init-pod
  namespace: default
spec:
  initContainers:
    - name: setup
      image: alpine:3.18
  containers:
    - name: app
      image: alpine:3.18
"""
    findings = _scan(yaml_text)
    assert "TMAC-K8S-INIT-005" not in _ids(findings)


# ---------------------------------------------------------------------------
# Rule uniqueness assertion (TEST-GAP-4)
# ---------------------------------------------------------------------------

def test_k8s_rule_ids_are_unique():
    """No two K8s rules should share the same ID."""
    all_ids = [r.id for r in _all_k8s_rules]
    duplicates = {rid for rid in all_ids if all_ids.count(rid) > 1}
    assert not duplicates, f"Duplicate K8s rule IDs found: {sorted(duplicates)}"
