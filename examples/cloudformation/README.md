# CloudFormation Example — TMAC v2.2.0

Webapp infrastructure with insecure and secure resource pairs.

## Scan

```bash
# Full scan
tmac cfn --dir . --report html --output cfn-report.html

# Change set risk delta (simulate a stack update)
aws cloudformation create-change-set \
    --stack-name webapp-stack \
    --change-set-name security-review \
    --template-body file://webapp-stack.yaml \
    --capabilities CAPABILITY_IAM \
    --parameters ParameterKey=DBPassword,ParameterValue=placeholder

aws cloudformation describe-change-set \
    --stack-name webapp-stack \
    --change-set-name security-review > change-set.json

tmac cfn-plan --template webapp-stack.yaml --change-set change-set.json
```

## Expected findings

| Resource | Rule IDs | STRIDE |
|---|---|---|
| InsecureBucket | CFN-S3-001, S3-003 | Information Disclosure |
| InsecureSecurityGroup | CFN-NSG-001, NSG-003, NSG-004 | Tampering |
| InsecureRole | CFN-IAM-010 | Elevation of Privilege |
| InsecureDatabase | CFN-RDS-001, RDS-006, RDS-007 | Information Disclosure |
| InsecureLambda | CFN-LMD (env secrets) | Information Disclosure |
