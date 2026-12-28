# Commit & Release Signing — TMAC

TMAC uses **GPG (ED25519)** for commit and tag signing, and **Sigstore** for
Python package provenance on PyPI. This document explains the full setup.

---

## 1. Status

| Check | Status |
|---|---|
| GPG key created | ✅ `67D08CDEB70C6C49` (ED25519, expires 2028-12-16) |
| `commit.gpgsign = true` | ✅ Enabled globally |
| `tag.gpgsign = true` | ✅ Enabled globally |
| v2.4.0 tag signed | ✅ `gpg: Good signature` |
| Public key on GitHub | ⚠️ **TODO — step 3 below** |
| GitHub email matching GPG UID | ⚠️ **TODO — step 4 below** |
| CI signing (GitHub Actions) | ✅ `signed-release.yml` workflow ready |
| Sigstore attestations on PyPI | ✅ `publish.yml` updated |

---

## 2. Add the GPG public key to GitHub

1. Open https://github.com/settings/keys
2. Click **New GPG key**
3. Paste the following public key block:

```
-----BEGIN PGP PUBLIC KEY BLOCK-----
mDMEayQx/xYJKwYBBAHaRw8BAQdAI+rWSZmNWg7pGHOKzTDyMs7Ocdbyzv5YUV0q
9WGOLme0M01vaXNlcyBQYWJsbyBPcnRpeiBUYXBpYSA8bW9pc2VzdGFwaWE3NDFA
Z21haWwuY29tPoi1BBMWCgBdFiEENeIBOTp8olPCJM4qZ9CM3rcMbEkFAmskMf8b
FIAAAAAABAAObWFudTIsMi41KzEuMTIsMCwzAhsDBQkDwmcABQsJCAcCAiICBhUK
CQgLAgQWAgMBAh4HAheAAAoJEGfQjN63DGxJrPsA/1wfvDrmakyMSMuy03HBnWlN
R4totrLI0/KdrIVdtS4XAPwKPdiwjBTfwlEGuSY2IRAePbrNIXZekKsCf1aUNNCO
Bg==
=fWsY
-----END PGP PUBLIC KEY BLOCK-----
```

After adding the key, GitHub will show a **Verified** badge on signed commits
and tags — once the email issue (step 4) is resolved.

---

## 3. Fix email mismatch

The GPG key UID has `moisestapia741@gmail.com` but git commits use
`sytechnology_it@petalmail.com`. GitHub requires the commit email to match
a UID in the uploaded GPG key.

**Option A — Add work email to GPG key (recommended):**

```bash
gpg --edit-key 67D08CDEB70C6C49
# In the GPG prompt:
adduid
# Enter: Moises Tapia
# Enter: sytechnology_it@petalmail.com
# Enter: (blank comment)
# Confirm: O (Okay)
save
```

Then re-export and re-add the public key to GitHub (step 2).

**Option B — Add personal email to GitHub and use it for this repo:**

```bash
# 1. Add moisestapia741@gmail.com in https://github.com/settings/emails
# 2. Set the email for this repo only:
git config user.email moisestapia741@gmail.com
```

---

## 4. Set up CI signing (GitHub Actions)

The `signed-release.yml` workflow creates signed tags from GitHub Actions.
To enable it, add these **GitHub Secrets** in the repository settings
(Settings → Secrets and variables → Actions):

| Secret | How to get it |
|---|---|
| `GPG_PRIVATE_KEY` | `gpg --armor --export-secret-keys 67D08CDEB70C6C49` |
| `GPG_PASSPHRASE` | Your GPG key passphrase (empty string if none) |

**Export your private key:**

```bash
# macOS — copies to clipboard
gpg --armor --export-secret-keys 67D08CDEB70C6C49 | pbcopy

# Linux
gpg --armor --export-secret-keys 67D08CDEB70C6C49 > /tmp/private.asc
# Then paste the contents of /tmp/private.asc as the GitHub Secret
# Delete the file afterwards: rm /tmp/private.asc
```

⚠️ **Never commit the private key to the repository.**

---

## 5. Using the signed-release workflow

Once the secrets are configured, create a signed release from GitHub Actions:

1. Go to **Actions → Create Signed Release**
2. Click **Run workflow**
3. Enter the version (e.g. `2.5.0`) and release notes
4. Click **Run workflow**

The workflow will:
- Create a GPG-signed annotated tag
- Build the Python wheel + sdist
- Sign them with Sigstore (provenance attestation)
- Create the GitHub Release with all assets

---

## 6. Verify a signed tag locally

```bash
# Verify v2.4.0 tag
git tag -v v2.4.0

# Expected output:
# gpg: Signature made ...
# gpg:                using EDDSA key 35E201393A7CA253C224CE2A67D08CDEB70C6C49
# gpg: Good signature from "Moises Pablo Ortiz Tapia <moisestapia741@gmail.com>"
```

---

## 7. Verify Sigstore attestation on PyPI

After publishing, every wheel uploaded with Sigstore attestations can be
verified independently:

```bash
pip install sigstore
sigstore verify github --bundle dist/tmac_stride-*.sigstore \
  --repository MoisesTapia/tmac-ai
```

---

## Key information

| Field | Value |
|---|---|
| Key type | ED25519 (modern, compact) |
| Key ID | `67D08CDEB70C6C49` |
| Fingerprint | `35E2 0139 3A7C A253 C224 CE2A 67D0 8CDE B70C 6C49` |
| Created | 2026-12-17 |
| Expires | 2028-12-16 |
| Primary UID | `Moises Pablo Ortiz Tapia <moisestapia741@gmail.com>` |
