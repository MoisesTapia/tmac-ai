# Kubernetes Example — TMAC v2.1.0

A multi-tier web application with intentionally insecure and secure variants.

## Scan

```bash
# Full scan (finds 15+ issues in insecure resources)
tmac k8s --dir . --report html --output k8s-report.html

# Architecture diagram (shows serviceAccountName and roleRef edges)
tmac diagram --iac-format k8s --dir . --format mermaid

# Only Critical findings
tmac k8s --dir . --severity critical --no-color
```

## Files

| File | Description | TMAC findings |
|---|---|---|
| `namespace.yaml` | Two namespaces (with/without PSA) | NS-002 |
| `insecure-deployment.yaml` | Privileged, host network, hardcoded secrets | POD-002, POD-011, POD-043, SEC-003, IMG-001 |
| `secure-deployment.yaml` | Fully hardened Deployment + ServiceAccount | None (Critical/High) |
| `rbac.yaml` | Wildcard ClusterRole + cluster-admin binding | RBAC-001..005, RB-001, RB-002 |
| `ingress-service.yaml` | Ingress without TLS + LoadBalancer service | NET-001, SVC-001 |
