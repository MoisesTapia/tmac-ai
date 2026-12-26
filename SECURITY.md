# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| 2.3.x (latest) | ✅ Active support |
| 2.2.x | ✅ Security fixes only |
| 2.1.x and older | ❌ No longer supported |

## Reporting a Vulnerability

**Please do NOT report security vulnerabilities via public GitHub Issues.**

Report vulnerabilities privately using one of these methods:

1. **GitHub Private Vulnerability Reporting** (preferred):  
   Go to [Security → Report a vulnerability](https://github.com/MoisesTapia/tmac-ai/security/advisories/new)

2. **Email:**  
   Send a detailed report to the maintainer via the email listed on the
   [GitHub profile](https://github.com/MoisesTapia).

### What to include

- A clear description of the vulnerability
- Steps to reproduce (proof of concept if possible)
- Affected versions
- Potential impact and attack scenario
- Any suggested fix or mitigation (optional but appreciated)

## Response SLA

| Severity | Initial Response | Fix Target |
| :--- | :--- | :--- |
| Critical | 24 hours | 7 days |
| High | 48 hours | 14 days |
| Medium/Low | 7 days | 30 days |

## Scope

Security issues in scope:
- `tmac-stride` Python package (rule engine, parsers, CLI)
- GitHub Actions workflows in this repository
- VS Code extension (`moisetapia.tmac-vscode-plugin`)
- MCP server
- AWS Runtime Scan module

Out of scope:
- Rules that produce false positives/negatives (use GitHub Issues for rule quality)
- Vulnerabilities in dependencies (report upstream)
- Vulnerabilities in infrastructure scanned *by* TMAC (that's the tool's purpose)

## Security Design Principles

TMAC follows these security practices:

- **Read-only**: TMAC never writes to or modifies any cloud resource or IaC file
- **No telemetry**: No data is sent to external services. Everything runs offline.
- **No credential storage**: AWS credentials use standard boto3 credential chain (env vars, `~/.aws/credentials`, instance metadata)
- **Safe YAML loading**: All YAML parsing uses `yaml.safe_load()` or a SafeLoader subclass
- **No shell injection**: All subprocess calls use list form (`shell=False`)
- **Pinned GitHub Actions**: All workflow actions use full commit SHAs

## Acknowledgements

We thank all security researchers who responsibly disclose vulnerabilities.
Acknowledged researchers will be credited in the release notes unless anonymity is requested.
