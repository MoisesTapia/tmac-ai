# Commit & Release Signing — TMAC

TMAC uses **SSH (ED25519)** for commit and tag signing. This is the recommended
approach for GitHub — it uses the same key already configured for SSH
authentication, so no separate key management is needed.

> **Why not GPG?** The GPG key on this machine was generated with GPG 2.5.x,
> which sets `Features byte 0x07` (AEAD + v5keys flags from RFC 9580 / LibrePGP).
> GitHub's key upload parser only supports OpenPGP v4 without those flags.
> SSH signing bypasses this entirely and shows the same "Verified" badge.

---

## Status

| Check | Status |
|---|---|
| `gpg.format = ssh` | ✅ Configured |
| `commit.gpgsign = true` | ✅ Enabled globally |
| `tag.gpgsign = true` | ✅ Enabled globally |
| Signing key | ✅ `~/.ssh/id_ed25519.pub` |
| Local verification | ✅ `gpg.ssh.allowedSignersFile` configured |
| v2.4.0 tag SSH-signed | ✅ `Good "git" signature for moisestapia741@gmail.com` |
| SSH signing key on GitHub | ✅ Added as Signing Key |
| Commits show Verified on GitHub | ✅ `verified: true, reason: valid` |
| CI signing (GitHub Actions) | ✅ `signed-release.yml` workflow ready |

---

## 1. Add SSH key as a Signing Key on GitHub

This is the **only manual step needed**. The SSH key is already on GitHub for
authentication — you need to also add it as a **signing key**:

1. Go to https://github.com/settings/keys
2. Click **New SSH key**
3. Set **Key type** to **Signing Key** (not Authentication Key)
4. Paste this public key:

```
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILv6ZiRYobBxDI5awHJoL6wxu9lCz4fToSdcFfheQrkm moisestapia741@gmail.com
```

5. Title: `TMAC signing key (macOS)` (or whatever you prefer)
6. Click **Add SSH key**

After this step, all commits and tags pushed from this machine will show a
green **Verified** badge on GitHub.

---

## 2. Verify a signed commit locally

```bash
git log --show-signature -1

# Expected output:
# Good "git" signature for sytechnology_it@petalmail.com with ED25519 key SHA256:2Zc3lR+WePeXeKtr7ragHvDigW0/5IXr0VhkplVNRwc
# commit abc123...
# Author: moises tapia <sytechnology_it@petalmail.com>
```

---

## 3. Verify a signed tag locally

```bash
git tag -v v2.4.0

# Expected output:
# Good "git" signature for sytechnology_it@petalmail.com with ED25519 key SHA256:...
# object 4bad57ab5da4fd9640164aee44f718aa8e1ac21c
# type commit
# tag v2.4.0
```

---

## 4. Set up CI signing (GitHub Actions)

The `signed-release.yml` workflow creates signed tags and releases from CI.

Add these **GitHub Secrets** (Settings → Secrets and variables → Actions):

| Secret | Value |
|---|---|
| `SSH_SIGNING_KEY` | Contents of `~/.ssh/id_ed25519` (the private key) |

**Export your SSH private key:**

```bash
# macOS — copies to clipboard
cat ~/.ssh/id_ed25519 | pbcopy
# Paste as the GitHub Secret value
```

> ⚠️ Never commit the private key to the repository.

The `signed-release.yml` workflow will be updated to use SSH signing in CI.
Until then, create releases locally with `git tag -s` and push.

---

## 5. Using the signed-release workflow

Once the SSH signing key secret is configured, create signed releases from GitHub Actions:

1. Go to **Actions → Create Signed Release**
2. Click **Run workflow**
3. Enter the version and release notes
4. Click **Run workflow**

---

## SSH key fingerprint

```
Algorithm : ED25519
Fingerprint: SHA256:2Zc3lR+WePeXeKtr7ragHvDigW0/5IXr0VhkplVNRwc
Public key : ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILv6ZiRYobBxDI5awHJoL6wxu9lCz4fToSdcFfheQrkm
Email      : moisestapia741@gmail.com
```

---

## Notes on GPG (future)

If a project specifically requires GPG signing (not SSH), generate a new key
using **GPG 2.4.x** (not 2.5.x) or use the RSA-4096 type which GitHub accepts
from any GPG version:

```bash
gpg --batch --gen-key <<EOF
Key-Type: RSA
Key-Length: 4096
Key-Usage: sign
Name-Real: Moises Tapia
Name-Email: sytechnology_it@petalmail.com
Expire-Date: 2y
%no-protection
%commit
EOF
```

GPG 2.5.x (the version installed here) generates ED25519 keys with OpenPGP
RFC 9580 feature flags (`AEAD=0x02`, `v5keys=0x04`) that GitHub's key parser
rejects. RSA-4096 keys don't set these flags.
