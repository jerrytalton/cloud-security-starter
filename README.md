# Cloud Security Starter

A practical guide and scripts for securing your personal AWS, Google Cloud, and GitHub accounts. Written for graduate students and researchers who use cloud services for their work but haven't had time to think about security.

**Time commitment:** ~1 hour for the full audit and hardening. 15 minutes per quarter to maintain.

## Why This Matters

If you have an AWS or Google Cloud account, you probably have at least one of these problems:

- An IAM user with `AdministratorAccess` whose access key is sitting in `~/.aws/credentials`
- S3 buckets that are one misconfigured policy away from being public
- A Google Cloud project with 30+ APIs auto-enabled by Firebase, half of which you've never heard of
- Service account keys that never expire, sitting on a device or in a config file somewhere
- No audit trail — if someone compromises your account, you won't know what they did
- GitHub repos that deploy to production with no branch protection — anyone with your token can push code that exfiltrates your secrets

None of these are hypothetical. They are the default state of most personal cloud accounts. This guide helps you fix them.

## Prerequisites

- [AWS CLI v2](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html) installed and configured (`aws configure`) — for AWS auditing
- [Google Cloud CLI](https://cloud.google.com/sdk/docs/install) installed and authenticated (`gcloud auth login`) — for GCP auditing
- [GitHub CLI](https://cli.github.com/) installed and authenticated (`gh auth login`) — for GitHub auditing
- About an hour of uninterrupted time

You only need the CLIs for the platforms you use. Each audit/hardening script is independent.

## Step 1: Audit

Run the audit scripts first. They are read-only and change nothing.

```bash
# Make scripts executable
chmod +x scripts/*.sh

# Audit GitHub
./scripts/audit-github.sh

# Audit AWS (needs at least SecurityAudit-level permissions — see below)
./scripts/audit-aws.sh

# Audit Google Cloud (needs Owner or Viewer role on your projects)
./scripts/audit-gcp.sh                    # all projects
./scripts/audit-gcp.sh my-project-id      # specific project
```

Read through the output carefully. The scripts flag issues by severity:
- **CRITICAL** — fix today
- **WARNING** — fix this week

### If your AWS audit shows "access denied" everywhere

Your IAM user probably only has permissions for the specific services you use (S3, EC2, etc.) and can't read IAM configuration. That's actually a good sign — it means someone set up least-privilege access. But you need broader read access to audit.

Option A: Log in to the AWS Console as root, or ask whoever manages your account to run the audit.

Option B: Create a SecurityAudit role (the hardening script does this automatically).

## Step 2: Harden

Review each script before running it. They are idempotent (safe to re-run) but make real changes to your account.

### GitHub

```bash
./scripts/harden-github.sh
```

This will:
- **Enable Dependabot** alerts and automated security fixes on all your repos
- **Enable branch protection** on any repo that has GitHub Actions workflows (requires a pull request with 1 review, blocks force pushes and branch deletion)

### AWS

```bash
./scripts/harden-aws.sh
```

This will:
- **Block public S3 access** at the account level — prevents any bucket from being accidentally made public
- **Set a password policy** — 14 character minimum, mixed case, numbers, symbols, 90-day rotation
- **Enable CloudTrail log file validation** — ensures audit logs can't be tampered with
- **Enable versioning** on all S3 buckets — protects against accidental deletion
- **Create a SecurityAudit IAM role** — read-only access for future audits

### Google Cloud

```bash
./scripts/harden-gcp.sh                    # all projects
./scripts/harden-gcp.sh my-project-id      # specific project
```

This will:
- **Warn about user-managed service account keys** — long-lived credentials that should be rotated or deleted
- **Disable commonly unused APIs** — Firebase auto-enables BigQuery, Analytics Hub, Dataform, and others that most projects don't need. Each enabled API increases attack surface.
- **Verify audit logging** — checks that the default audit log sinks are active

## Step 3: Manual Fixes

The scripts handle the easy stuff. These require your judgment:

### Delete or disable unused IAM users

If the audit found users you don't recognize or no longer need:

```bash
# List everything attached to a user before deleting
aws iam list-access-keys --user-name OLD_USER
aws iam list-attached-user-policies --user-name OLD_USER

# Delete access keys first
aws iam delete-access-key --user-name OLD_USER --access-key-id AKIA...

# Detach policies
aws iam detach-user-policy --user-name OLD_USER --policy-arn arn:aws:iam::aws:policy/POLICY_NAME

# Delete the user
aws iam delete-user --user-name OLD_USER
```

### Scope down overly broad IAM policies

If any user has `AmazonS3FullAccess`, `AdministratorAccess`, or similar `*FullAccess` policies, replace them with a scoped inline policy. For example, a user that only deploys to one S3 bucket should have:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": ["s3:PutObject", "s3:GetObject", "s3:ListBucket"],
    "Resource": [
      "arn:aws:s3:::YOUR-BUCKET-NAME",
      "arn:aws:s3:::YOUR-BUCKET-NAME/*"
    ]
  }]
}
```

Save that as `policy.json`, then:

```bash
# Remove the broad policy
aws iam detach-user-policy --user-name THE_USER \
  --policy-arn arn:aws:iam::aws:policy/AmazonS3FullAccess

# Attach the scoped one
aws iam put-user-policy --user-name THE_USER \
  --policy-name ScopedS3Access \
  --policy-document file://policy.json
```

### Enable MFA on human IAM users

Every IAM user that a human logs in with should have MFA. Service accounts (used by scripts or CI/CD) can't easily use MFA, but should be tightly scoped instead.

Console: IAM > Users > your user > Security credentials > Assign MFA device

### Delete unused GCP service account keys

If the audit found user-managed service account keys you don't recognize:

```bash
# List keys for a service account
gcloud iam service-accounts keys list \
  --iam-account=SA_EMAIL --project=PROJECT_ID

# Delete a specific key
gcloud iam service-accounts keys delete KEY_ID \
  --iam-account=SA_EMAIL --project=PROJECT_ID
```

If you do need the key (e.g., it's on a device running your code), consider rotating it: create a new key, update the device, then delete the old one. Never-expiring keys are the GCP equivalent of a static AWS access key — they work forever if leaked.

### Scope down GCP service account roles

If a service account has `roles/editor` or `roles/owner`, replace it with specific roles:

```bash
# Remove the broad role
gcloud projects remove-iam-policy-binding PROJECT_ID \
  --member="serviceAccount:SA_EMAIL" \
  --role="roles/editor"

# Add specific roles
gcloud projects add-iam-policy-binding PROJECT_ID \
  --member="serviceAccount:SA_EMAIL" \
  --role="roles/pubsub.publisher"
```

### Rotate old access keys

If any keys are older than 90 days:

```bash
# Create a new key
aws iam create-access-key --user-name THE_USER

# Update wherever the old key is used (scripts, CI, config files)

# Test that the new key works

# Delete the old key
aws iam delete-access-key --user-name THE_USER --access-key-id OLD_KEY_ID
```

## Quarterly Maintenance

Set a calendar reminder. Once a quarter:

- [ ] Re-run `./scripts/audit-github.sh`, `./scripts/audit-aws.sh`, and `./scripts/audit-gcp.sh`
- [ ] Review and resolve any open Dependabot alerts
- [ ] Rotate AWS access keys older than 90 days
- [ ] Review GCP service account keys — delete any that are no longer needed
- [ ] Review GitHub org memberships — leave any you no longer need
- [ ] Check for IAM users, roles, or service accounts you don't recognize

## Common Setups and How to Secure Them

### "I deploy a static website from GitHub Actions to S3 + CloudFront"

1. Create a dedicated `deployer` IAM user (not your personal account)
2. Give it an inline policy scoped to your specific S3 bucket and CloudFront distribution
3. Store the access key in GitHub repo secrets (Settings > Secrets and variables > Actions)
4. Enable branch protection on the repo — otherwise a compromised GitHub token can push a workflow that exfiltrates those secrets
5. Consider [OIDC authentication](https://docs.github.com/en/actions/deployment/security-hardening-your-deployments/configuring-openid-connect-in-amazon-web-services) instead of static keys (more setup, but no keys to rotate)

### "I have a cron job that backs up data to S3"

1. Create a dedicated IAM user with access only to the backup bucket
2. Store the credentials in `~/.aws/credentials` with a named profile
3. Make sure the file is `chmod 600` (owner-only)
4. The cron job should use `--profile yourprofile` to reference the credentials
5. If you use a credential manager like 1Password for AWS, note that it requires interactive auth — cron jobs need static credentials

### "I use the AWS Console and CLI for coursework"

1. Don't use root. Create an IAM user for daily work.
2. Enable MFA on both root and your IAM user
3. Use `AdministratorAccess` for your personal user if you need broad access, but protect it with MFA
4. Enable CloudTrail so you have a record of what happened
5. Set a billing alarm (CloudWatch > Billing > Create alarm) so you notice if something unexpected runs up charges

### "I created a Google Cloud project for a class or hackathon"

1. Check if billing is enabled — if so, set a budget alert so you don't get surprised
2. Run `./scripts/audit-gcp.sh your-project-id` to see what's enabled
3. Firebase auto-enables 30+ APIs when you create a project through its console. Most of them do nothing, but they increase attack surface. Run `./scripts/harden-gcp.sh` to clean them up.
4. If you created service account keys, know where they are. Delete them when the class/project is done.
5. If you're completely done with the project, delete it: `gcloud projects delete PROJECT_ID`

### "I use Google Cloud for IoT / Home automation"

1. Your GCP project is probably a registration stub for Google Home — the devices talk locally, and the project just holds the Action definition
2. Service account keys on your devices (Raspberry Pi, etc.) are the main risk — treat them like passwords
3. Disable billing if you're not using paid APIs — this is the single best protection against accidental charges
4. Firebase will auto-enable APIs you don't need. Clean them up with `./scripts/harden-gcp.sh`

## Credential Hygiene

### Where secrets should live

| Secret | Good | Bad |
|--------|------|-----|
| AWS access keys | `~/.aws/credentials` (chmod 600), or a credential manager | Environment variables in `.bashrc`, hardcoded in scripts, committed to git |
| GCP service account keys | Application Default Credentials (`gcloud auth application-default login`), or a key file with strict permissions (chmod 600) | Committed to git, shared drives, world-readable directories |
| GitHub tokens | `gh auth login` (keychain), or GitHub secrets for CI | `.env` files, hardcoded in code |
| SSH private keys | Credential manager (1Password, etc.), or `~/.ssh/` (chmod 600) | Anywhere else, especially repos |

### Things that should never be in a git repo

- `.env` files
- `credentials.json`, `serviceaccount.json`, `*-key.json` (GCP service account keys)
- `*.pem`, `*.key` files
- `~/.aws/credentials`
- `application_default_credentials.json`
- API keys, tokens, passwords in any form

Add a `.gitignore` that excludes these. GitHub's [gitignore templates](https://github.com/github/gitignore) are a good start.

### Check for accidentally committed secrets

```bash
# Search your repo history for common secret patterns
git log --all -p | grep -iE "AKIA[A-Z0-9]{16}|aws_secret|api_key|password" | head -20
```

If you find something, the key is already compromised even if you delete the commit — rotate it immediately.

## Further Reading

- [AWS Security Best Practices](https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html)
- [Google Cloud Security Best Practices](https://cloud.google.com/iam/docs/using-iam-securely)
- [GitHub Security Hardening](https://docs.github.com/en/actions/security-guides/security-hardening-for-github-actions)
- [The Open Web Application Security Project (OWASP)](https://owasp.org/)

## License

MIT
