## Summary

<!-- Brief description of what this PR changes and why. -->

## Type of change

- [ ] 🐛 Bug fix
- [ ] ✨ New feature
- [ ] 📋 New STRIDE rule(s)
- [ ] 🔧 Refactor / tech debt
- [ ] 📄 Documentation only
- [ ] 🔒 Security fix

## Changes

<!-- List the specific files/modules changed and what was changed. -->

## Testing

<!-- How was this tested? -->

- [ ] Unit tests added / updated
- [ ] Integration tests pass: `pytest tests/integration/`
- [ ] New rules have both a triggering fixture (positive) and a non-triggering fixture (negative)
- [ ] `tmac scan --dir examples/ecommerce` produces expected output

## Rule checklist (for new rules only)

- [ ] Rule ID follows the naming convention (`TMAC-{CLOUD}-{SERVICE}-{NNN}`)
- [ ] `description` explains the threat (attacker perspective)
- [ ] `mitigation` gives actionable remediation steps
- [ ] `references` include at least one authoritative link
- [ ] `severity` and `stride` are appropriate for the threat
- [ ] Added a fixture to `tests/fixtures/` for the new rule
- [ ] `python scripts/generate_rules_doc.py` run to update DOCS/RULES.md

## Breaking changes

<!-- Does this change break any existing behavior, CLI flags, or rule IDs? -->

None / _describe if yes_

## Related issues

Closes #
