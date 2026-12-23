# Azure Bicep Example — TMAC v2.0.2

Webapp Azure infrastructure with insecure and secure resource pairs.

## Scan

```bash
tmac bicep --dir . --report html --output bicep-report.html --diagram
```

## Expected findings

| Resource | Rule IDs |
|---|---|
| insecureStorage | AZ-STG-001, STG-002, STG-003, STG-004 |
| insecureKeyVault | AZ-KV-001, KV-002, KV-003, KV-004 |
| insecureApp | AZ-APP-001, APP-002, APP-004, APP-005 |
| insecureAks | AZ-AKS-001, AKS-003, AKS-004, AKS-005 |
| insecureSqlServer | AZ-SQL-001, SQL-002, SQL-003 |
