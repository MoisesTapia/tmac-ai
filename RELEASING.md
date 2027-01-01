# Release policy — TMAC

Releases are planned, not a side effect of fixing something. Work lands on `main`
continuously; a version is published only when one of the criteria below is met.

## Versioning

[Semantic Versioning](https://semver.org). The Python package (`tmac-stride`) and the
VS Code extension have independent version numbers.

| Type | Example | Contains | When |
| :--- | :--- | :--- | :--- |
| **Patch** | 2.6.2 | Fixes only | Only for a hotfix (below) |
| **Minor** | 2.7.0 | Features, new or changed rules, behavior changes, accumulated fixes | When its milestone is complete, at most once every 4 weeks |
| **Major** | 3.0.0 | Breaking changes | Announced in the previous minor |

Each minor has a codename (Mexican heritage, see `ROADMAP.md`); its patches keep it.

### What counts as a behavior change (minor at least)

- Exit codes, CLI flags or their defaults.
- The set of findings for the same input (new rules, removed rules, fixed false
  positives or negatives). Users' pipelines may start or stop failing.
- Report formats (SARIF, JSON, Markdown, HTML), MCP tool responses.
- Rule IDs. Renaming or removing one is a **breaking** change.

## Hotfix criteria (patch release)

A patch is published outside the plan only for:

1. A security vulnerability exploitable in normal use (e.g. code execution, reading
   files outside the scanned project, a CI check that passes without scanning).
2. A regression in the latest release that breaks normal use of a command.
3. A failed or broken publish of the latest release.

A patch contains the fix and nothing else. Other work waits for the next minor.

## Minor release criteria

A minor is published when **all** of these hold:

- Its milestone (the planned scope, listed under *Next release*) is complete, or the
  remaining items are explicitly moved to the next milestone.
- At least 4 weeks have passed since the previous minor.
- The CHANGELOG `[Unreleased]` section is complete, including a **Behavior changes**
  subsection when applicable.
- The release checklist below passes.

If a milestone is done earlier, the release waits for the 4-week mark unless it
contains security fixes.

## Limits

- Never two releases on the same day, except a patch for a broken publish (criterion 3).
  If that happens, review which checklist step failed.
- No release "to ship what is on `main`". Unreleased work is not a reason by itself.
- No release without an explicit decision by the maintainer.

## Between releases

- `pyproject.toml`, `src/tmac/__init__.py` and `package.json` keep the **released**
  version. Bump them only in the release commit: `pages.yml` publishes the remote
  rules with the version in `pyproject.toml`, and older clients download any rules
  whose version is newer than theirs.
- Every user-visible change adds an entry to `CHANGELOG.md` under `[Unreleased]`.
- Audit rounds and small fixes are committed and pushed normally; they do not trigger
  a release.

## VS Code extension

- Released on its own schedule with the same minor/patch rules.
- When an extension change and a CLI change depend on each other (e.g. a report format
  change), both are released together and the CHANGELOG says so.
- Publishing needs the `VSCE_PAT` repository secret (`publish-vscode.yml`).

## Release notes

GitHub release notes list only **fixes and new features**, plus a short *Behavior
changes* section when there is one. Internal refactors and test changes stay out.

## Checklist

Run in order; do not skip steps.

1. **Decide.** Confirm the criteria above are met and record the decision.
2. **CHANGELOG.** Rename `[Unreleased]` to `[X.Y.Z] — "Codename" — YYYY-MM-DD` with the
   real date; start a new empty `[Unreleased]`.
3. **Version.** Update every reference; this finds stale ones:
   ```bash
   git grep -nE "OLD_VERSION" -- . ':!CHANGELOG.md' ':!package-lock.json'
   ```
   Files: `pyproject.toml`, `src/tmac/__init__.py`, `tests/unit/test_cli_commands.py`,
   `scripts/generate_rules_manifest.py`, `Dockerfile`, `README.md`, `DOCS/*.md`,
   `DOCS/index.html`, `DOCS/examples.html`, `ci/aws/buildspec.yml`,
   `ci/azure/azure-pipelines.yml`, `ci/jenkins/Jenkinsfile`, `.github/workflows/tmac.yml`.
   Update the rule count in `README.md` and `DOCS/index.html` if it changed.
4. **Generated files.** `python scripts/generate_rules_doc.py` and
   `python scripts/generate_rules_manifest.py --version X.Y.Z`.
5. **Tests.** Full Python suite in a virtualenv with the package installed in editable
   mode (`pip install -e '.[mcp]'`), plus `npm run compile` and `npx jest`.
6. **Findings diff.** Scan every directory in `examples/` with the previous release and
   with the candidate; every difference must be explained in the CHANGELOG.
7. **Build.** Build wheel and sdist in a clean virtualenv, `twine check`, install the
   wheel in another clean virtualenv and run `tmac --version` and one scan per format.
8. **Commit.** Signed release commit (`release: vX.Y.Z "Codename"`), push, and wait for
   `pages.yml` to succeed.
9. **Tag.** `git tag -s vX.Y.Z`, verify with `git tag -v`, push the tag. `publish.yml`
   publishes to PyPI through OIDC; never upload by hand.
10. **Verify PyPI.** Install `tmac-stride==X.Y.Z` in a clean virtualenv; check the
    provenance of both files.
11. **GitHub release.** Notes as described above; attach the wheel and sdist
    downloaded from PyPI (same hashes) and the `.vsix` when the extension ships.
12. **Extension.** Publish to the Marketplace when it is part of the release.
13. **Plan.** Update *Next release* below and `ROADMAP.md`.

## Next release

**2.7.0** — earliest date 2027-01-28 (4 weeks after 2.6.0).

Already on `main`: `tmac scan`/MCP fail-closed and symlink fixes, Helm renderer
(`toYaml`, conditions, `include`), policy-file warning in `tmac ci`, SARIF URI
encoding, cfn/k8s/compose false positive and negative fixes, rules `TMAC-K8S-POD-024`
to `027`.

Milestone:

- [ ] Rules for SAM resources (`AWS::Serverless::*`).
- [ ] Kubernetes rule for `runAsUser: 0`.
- [ ] `tmac aws-scan` exits non-zero when AWS cannot be read.
- [ ] Audit remote rules download and the updater.
- [ ] Remote rules on GitHub Pages published from the release tag, not from `main`.
- [ ] VS Code extension 0.3.9 (decodes SARIF URIs) released together.
