#!/bin/bash
set -euo pipefail

# Audits your AWS account for common security issues.
# Requires: aws CLI, authenticated with a user/role that has SecurityAudit permissions.
#
# Usage:
#   ./audit-aws.sh                    # uses default profile/credentials
#   AWS_PROFILE=myprofile ./audit-aws.sh   # uses a specific profile

AWS=${AWS_CLI:-aws}

echo "=== AWS Security Audit ==="
echo ""

IDENTITY=$($AWS sts get-caller-identity --output json 2>&1) || {
  echo "ERROR: Not authenticated. Configure credentials first."
  echo "  aws configure"
  echo "  or set AWS_PROFILE=yourprofile"
  exit 1
}

ACCOUNT_ID=$(echo "$IDENTITY" | python3 -c "import sys,json; print(json.load(sys.stdin)['Account'])")
echo "Account: $ACCOUNT_ID"
echo "Identity: $(echo "$IDENTITY" | python3 -c "import sys,json; print(json.load(sys.stdin)['Arn'])")"
echo ""

# ---------- Account summary ----------
echo "=== Account Summary ==="
SUMMARY=$($AWS iam get-account-summary --output json 2>/dev/null) || {
  echo "  ERROR: Cannot read account summary. Your user may lack IAM read permissions."
  echo "  Consider creating a SecurityAudit role (see README)."
  SUMMARY=""
}

if [[ -n "$SUMMARY" ]]; then
  ROOT_KEYS=$(echo "$SUMMARY" | python3 -c "import sys,json; print(json.load(sys.stdin)['SummaryMap']['AccountAccessKeysPresent'])")
  ROOT_MFA=$(echo "$SUMMARY" | python3 -c "import sys,json; print(json.load(sys.stdin)['SummaryMap']['AccountMFAEnabled'])")
  USERS=$(echo "$SUMMARY" | python3 -c "import sys,json; print(json.load(sys.stdin)['SummaryMap']['Users'])")
  MFA_DEVICES=$(echo "$SUMMARY" | python3 -c "import sys,json; print(json.load(sys.stdin)['SummaryMap']['MFADevicesInUse'])")

  if [[ "$ROOT_KEYS" -gt 0 ]]; then
    echo "  CRITICAL: Root account has access keys! Delete them immediately."
    echo "  https://console.aws.amazon.com/iam/home#/security_credentials"
  else
    echo "  OK: No root access keys."
  fi

  if [[ "$ROOT_MFA" -eq 0 ]]; then
    echo "  CRITICAL: Root account has NO MFA! Enable it now."
    echo "  https://console.aws.amazon.com/iam/home#/security_credentials"
  else
    echo "  OK: Root MFA enabled."
  fi

  echo "  Users: $USERS, MFA devices in use: $MFA_DEVICES"
  if [[ "$USERS" -gt 0 && "$MFA_DEVICES" -lt "$USERS" ]]; then
    echo "  WARNING: Not all users have MFA. See user details below."
  fi
fi
echo ""

# ---------- IAM Users ----------
echo "=== IAM Users ==="
USER_LIST=$($AWS iam list-users --query 'Users[].UserName' --output text 2>/dev/null) || {
  echo "  ERROR: Cannot list users (access denied)."
  USER_LIST=""
}

for user in $USER_LIST; do
  echo "  --- $user ---"

  # Access keys
  $AWS iam list-access-keys --user-name "$user" --output json 2>/dev/null | \
    python3 -c "
import sys,json
from datetime import datetime, timezone
keys = json.load(sys.stdin)['AccessKeyMetadata']
for k in keys:
    age_days = (datetime.now(timezone.utc) - datetime.fromisoformat(k['CreateDate'])).days
    status = k['Status']
    flag = ''
    if age_days > 90: flag = ' <- ROTATE (>90 days old)'
    if status == 'Inactive': flag = ' (inactive — consider deleting)'
    print(f'    Key {k[\"AccessKeyId\"]}: {status}, {age_days} days old{flag}')
" 2>/dev/null || echo "    (could not read access keys)"

  # MFA
  MFA_COUNT=$($AWS iam list-mfa-devices --user-name "$user" --query 'length(MFADevices)' --output text 2>/dev/null || echo "?")
  if [[ "$MFA_COUNT" == "0" ]]; then
    echo "    WARNING: No MFA"
  else
    echo "    MFA: $MFA_COUNT device(s)"
  fi

  # Policies
  POLICIES=$($AWS iam list-attached-user-policies --user-name "$user" --query 'AttachedPolicies[].PolicyName' --output text 2>/dev/null || echo "(access denied)")
  echo "    Policies: $POLICIES"

  # Check for overly broad policies
  if echo "$POLICIES" | grep -qiE "AdministratorAccess|FullAccess"; then
    echo "    WARNING: Overly broad policy detected. Scope down to least privilege."
  fi
  echo ""
done

# ---------- Password policy ----------
echo "=== Password Policy ==="
$AWS iam get-account-password-policy --output json 2>/dev/null | \
  python3 -c "
import sys,json
p = json.load(sys.stdin)['PasswordPolicy']
print(f'  Min length: {p.get(\"MinimumPasswordLength\", \"not set\")}')
print(f'  Require uppercase: {p.get(\"RequireUppercaseCharacters\", False)}')
print(f'  Require lowercase: {p.get(\"RequireLowercaseCharacters\", False)}')
print(f'  Require numbers: {p.get(\"RequireNumbers\", False)}')
print(f'  Require symbols: {p.get(\"RequireSymbols\", False)}')
print(f'  Max age (days): {p.get(\"MaxPasswordAge\", \"no expiry\")}')
" 2>/dev/null || echo "  WARNING: No password policy set."
echo ""

# ---------- S3 ----------
echo "=== S3 Buckets ==="
BUCKETS=$($AWS s3api list-buckets --query 'Buckets[].Name' --output text 2>/dev/null) || {
  echo "  ERROR: Cannot list buckets."
  BUCKETS=""
}

for bucket in $BUCKETS; do
  ISSUES=""

  # Public access block
  BLOCK=$($AWS s3api get-public-access-block --bucket "$bucket" 2>/dev/null) || BLOCK=""
  if [[ -z "$BLOCK" ]]; then
    ISSUES="${ISSUES} NO_PUBLIC_ACCESS_BLOCK"
  fi

  # Bucket policy — check for Principal: *
  POLICY=$($AWS s3api get-bucket-policy --bucket "$bucket" --output text 2>/dev/null) || POLICY=""
  if echo "$POLICY" | grep -q '"Principal".*"\*"' 2>/dev/null; then
    ISSUES="${ISSUES} PUBLIC_POLICY"
  fi

  # Versioning
  VERSIONING=$($AWS s3api get-bucket-versioning --bucket "$bucket" --query 'Status' --output text 2>/dev/null)
  if [[ "$VERSIONING" != "Enabled" ]]; then
    ISSUES="${ISSUES} NO_VERSIONING"
  fi

  # Encryption
  $AWS s3api get-bucket-encryption --bucket "$bucket" &>/dev/null || ISSUES="${ISSUES} NO_ENCRYPTION"

  if [[ -n "$ISSUES" ]]; then
    echo "  WARNING: $bucket:$ISSUES"
  else
    echo "  OK: $bucket"
  fi
done
echo ""

# ---------- CloudTrail ----------
echo "=== CloudTrail ==="
TRAILS=$($AWS cloudtrail describe-trails --query 'trailList[].Name' --output text 2>/dev/null) || TRAILS=""
if [[ -z "$TRAILS" ]]; then
  echo "  CRITICAL: No CloudTrail trails configured. You have no audit logging."
  echo "  Create one at: https://console.aws.amazon.com/cloudtrail/"
else
  for trail in $TRAILS; do
    IS_LOGGING=$($AWS cloudtrail get-trail-status --name "$trail" --query 'IsLogging' --output text 2>/dev/null || echo "unknown")
    VALIDATION=$($AWS cloudtrail describe-trails --trail-name-list "$trail" --query 'trailList[0].LogFileValidationEnabled' --output text 2>/dev/null || echo "unknown")
    echo "  Trail: $trail"
    echo "    Logging: $IS_LOGGING"
    echo "    Log file validation: $VALIDATION"
    if [[ "$IS_LOGGING" != "True" ]]; then
      echo "    WARNING: Trail is not actively logging!"
    fi
    if [[ "$VALIDATION" != "True" ]]; then
      echo "    WARNING: Log file validation disabled — logs could be tampered with."
    fi
  done
fi
echo ""

# ---------- Security Groups ----------
echo "=== Security Groups (public ingress) ==="
$AWS ec2 describe-security-groups --output json 2>/dev/null | \
  python3 -c "
import sys,json
sgs = json.load(sys.stdin)['SecurityGroups']
found = False
for sg in sgs:
    for perm in sg.get('IpPermissions', []):
        for r in perm.get('IpRanges', []):
            if r.get('CidrIp') == '0.0.0.0/0':
                port = perm.get('FromPort', 'all')
                proto = perm.get('IpProtocol', '?')
                if proto == '-1': port = 'all'
                print(f'  WARNING: {sg[\"GroupId\"]} ({sg[\"GroupName\"]}): {proto} port {port} open to 0.0.0.0/0')
                found = True
if not found:
    print('  OK: No security groups with public ingress.')
" 2>/dev/null || echo "  (could not check — access denied)"
echo ""

# ---------- EC2 ----------
echo "=== EC2 Instances ==="
INSTANCES=$($AWS ec2 describe-instances --query 'Reservations[].Instances[].{Id:InstanceId,State:State.Name,Public:PublicIpAddress}' --output json 2>/dev/null) || INSTANCES="[]"
RUNNING=$(echo "$INSTANCES" | python3 -c "import sys,json; items=[i for i in json.load(sys.stdin) if i['State']=='running']; print(len(items))")
if [[ "$RUNNING" -gt 0 ]]; then
  echo "  $RUNNING running instance(s):"
  echo "$INSTANCES" | python3 -c "
import sys,json
for i in json.load(sys.stdin):
    if i['State']=='running':
        pub = i.get('Public') or 'no public IP'
        print(f'    {i[\"Id\"]}: {pub}')
"
else
  echo "  None running."
fi
echo ""

echo "=== Audit Complete ==="
