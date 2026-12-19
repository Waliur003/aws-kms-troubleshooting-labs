# Lab 07 — AWS KMS Cross-Account Access Failure

**Production-Style AWS Cloud Engineering & Cloud Security Engineering Troubleshooting**

## Overview

This lab demonstrates how to investigate and resolve AWS Key Management Service (AWS KMS) cross-account authorization failures.

Organizations commonly use multiple AWS accounts to separate security administration, development, testing, and production workloads.

A centralized security account may own customer-managed KMS keys while application accounts use those keys to encrypt and decrypt sensitive information.

However, cross-account KMS access requires authorization from both accounts.

The KMS key policy in the owning account must authorize the external principal, and an IAM policy in the caller's account must allow the required cryptographic operations.

If either authorization is missing, KMS requests can fail with `AccessDeniedException`.

In this lab, we create a customer-managed symmetric KMS key in **Account A** and an application IAM role in **Account B**.

We establish successful cross-account encryption and decryption.

Next, we deliberately remove the external application's allow statement from the KMS key policy in Account A.

The application begins receiving `AccessDeniedException` for both encryption and decryption, even though its IAM permissions remain unchanged.

We investigate the failure using KMS key policies, IAM policies, STS identity verification, policy simulation, and CloudTrail evidence from both AWS accounts.

Finally, we restore the approved key policy, verify encryption and decryption recovery, and safely remove the temporary resources.

**Primary Learning Outcome:** Understand the two-sided authorization model of AWS KMS cross-account access and troubleshoot permission failures without granting unnecessary administrative privileges.

---

## 01. Incident Metadata

| Item | Configuration |
|---|---|
| Incident ID | `INC-KMS-007` |
| Lab | 07 — Cross-Account KMS Access |
| Difficulty | Advanced |
| Incident Category | Cross-Account Authorization Failure |
| Primary Service | AWS Key Management Service |
| Supporting Services | IAM, STS, CloudTrail |
| Number of AWS Accounts | Two |
| Account A | KMS key owner |
| Account B | Application account |
| AWS Region | `us-east-1` |
| Operating System | WSL2 Ubuntu |
| Tools | AWS CLI v2, Bash, jq |
| Account A CLI Profile | `kms-lab07-owner` |
| Account B CLI Profile | `kms-lab07-app-admin` |
| KMS Key Type | Customer-managed symmetric |
| KMS Key Specification | `SYMMETRIC_DEFAULT` |
| KMS Alias | `alias/kms-lab07-shared-key` |
| Application Role | `kms-lab07-app-role` |
| IAM Policy | `KMSLab07AppPolicy` |
| STS Session | `KMSLab07Session` |
| Cross-Account Policy SID | `AllowAccountBLab07Application` |
| Project Tag | `KMS-Troubleshooting-Lab07` |
| Healthy Baseline | `ORD-7001` |
| Fault Event | `ORD-7002` |
| Recovery Event | `ORD-7003` |
| Fault Injection | Remove external role permission from key policy |
| Expected Error | `AccessDeniedException` |
| Root Cause | Missing authorization in Account A's KMS key policy |
| Remediation | Restore the approved key policy |
| Cleanup | Remove Account B role and schedule Account A key deletion |

### Incident Severity

**Simulated Severity:** SEV-2

### Potential Business Impact

- Application encryption requests fail.
- Previously encrypted data becomes inaccessible to the external application.
- Cross-account application workflows stop.
- Centralized encryption services become unavailable.
- Customer-facing APIs may report errors.
- Background processing can fail.
- Security teams must investigate authorization across account boundaries.

### Expected Outcome

The application in Account B successfully encrypts and decrypts data using Account A's KMS key after the cross-account key-policy permission is restored.

---

## 02. Learning Objectives

This lab covers:

1. AWS multi-account architecture.
2. Centralized KMS key management.
3. Cross-account KMS authorization.
4. Customer-managed symmetric keys.
5. KMS key policies.
6. IAM identity-based policies.
7. Resource-based authorization.
8. Cross-account IAM principals.
9. IAM role ARNs.
10. AWS STS AssumeRole.
11. Temporary AWS credentials.
12. KMS key ARNs.
13. KMS key aliases.
14. `kms:Encrypt`.
15. `kms:Decrypt`.
16. `kms:DescribeKey`.
17. `kms:GetKeyPolicy`.
18. `kms:PutKeyPolicy`.
19. IAM role creation.
20. IAM policy simulation.
21. Missing allow permissions.
22. Implicit versus explicit deny.
23. KMS key-policy safety checks.
24. Cross-account CloudTrail investigation.
25. Controlled policy fault injection.
26. Root cause analysis.
27. Least-privilege remediation.
28. Existing ciphertext recovery.
29. Secure multi-account cleanup.
30. Production interview preparation.

---

## 03. Production Incident Scenario

### Business Context

A company maintains two AWS accounts.

**Account A — Centralized Security Account**

Owns and administers a customer-managed KMS key.

**Account B — Production Application Account**

Hosts an application named `OrderService`.

The application encrypts sensitive business information using Account A's KMS key.

### Healthy Architecture

```text
Account B                            Account A
Application                          Security
    |                                    |
    v                                    v
Application IAM Role                KMS Key Policy
    |                                    |
    v                                    v
IAM Encrypt/Decrypt Allow           External Role Allow
    |                                    |
    +----------------+-------------------+
                     |
                     v
              AWS KMS Key
                     |
                     v
             Encrypt / Decrypt
                     |
                     v
                  Success
```

### Production Incident

A security engineer deploys an updated KMS key policy in Account A.

The deployment accidentally removes the statement authorizing the external application role.

Account B's IAM role still permits `kms:Encrypt` and `kms:Decrypt`.

However, Account A no longer authorizes the role to use its KMS key.

### Application Error

```text
AccessDeniedException
```

### Troubleshooting Objective

Identify which account's authorization configuration caused the failure and restore access without weakening the application's permissions.

---

## 04. Healthy System Architecture

```text
                        AWS ORGANIZATION
   +---------------------------------------------------------+
   |                                                         |
   |   ACCOUNT B                       ACCOUNT A             |
   |   Application Account             Security Account       |
   |                                                         |
   |   +------------------+           +------------------+    |
   |   |   OrderService   |           | Customer-Managed |    |
   |   |                  |           |     KMS Key      |    |
   |   +--------+---------+           +--------+---------+    |
   |            |                              |              |
   |            v                              v              |
   |   +------------------+           +------------------+    |
   |   | Application Role |           |  KMS Key Policy  |    |
   |   |                  |           |                  |    |
   |   | kms:Encrypt      |           | Account B Role   |    |
   |   | kms:Decrypt      |           | Encrypt/Decrypt  |    |
   |   +--------+---------+           +--------+---------+    |
   |            |                              |              |
   |            +--------------+---------------+              |
   |                           |                              |
   |                           v                              |
   |                    AWS KMS Request                        |
   |                           |                              |
   |                           v                              |
   |                       Authorized                         |
   |                           |                              |
   |                           v                              |
   |                        Success                           |
   |                                                         |
   +---------------------------------------------------------+
```

### Healthy Authorization Requirements

| Authorization Layer | Required |
|---|---|
| Account A KMS key policy | Allow Account B application role |
| Account B IAM policy | Allow KMS cryptographic actions |
| KMS key state | Enabled |
| KMS key ARN | Correct Account A ARN |
| AWS Region | Correct |
| Applicable organizational policies | Must not block the request |

### Expected Behavior

Account B's application role successfully calls AWS KMS Encrypt and Decrypt using Account A's customer-managed KMS key.

---

## 05. Faulty System Architecture

```text
Account B IAM Role
        |
        v
kms:Encrypt = ALLOW
kms:Decrypt = ALLOW
        |
        v
Cross-Account KMS Request
        |
        v
Account A KMS Key Policy
        |
        v
External Role Allow Missing
        |
        X
AccessDeniedException
        |
        v
Application Encryption Failure
```

### Fault Characteristics

| Component | State |
|---|---|
| Account A KMS key | Exists |
| KMS key state | Enabled |
| Account B IAM role | Exists |
| Account B IAM policy | Correct |
| Original ciphertext | Valid |
| Account A administrative access | Preserved |
| Account A external role allow | Removed |
| KMS Encrypt | Denied |
| KMS Decrypt | Denied |

### Important

This incident involves an **implicit deny**.

We remove an allow statement instead of creating an explicit deny statement.

The application lacks the required cross-account authorization from the key owner.

---

## 06. Understanding AWS KMS Cross-Account Authorization

AWS KMS supports certain cryptographic operations using keys owned by another AWS account.

Cross-account access requires authorization from both sides.

### Account A — Key Owner

The KMS key policy authorizes the external IAM role.

Example:

```json
{
  "Sid": "AllowAccountBLab07Application",
  "Effect": "Allow",
  "Principal": {
    "AWS": "arn:aws:iam::ACCOUNT_B_ID:role/kms-lab07-app-role"
  },
  "Action": [
    "kms:Encrypt",
    "kms:Decrypt",
    "kms:DescribeKey"
  ],
  "Resource": "*"
}
```

The `Resource: "*"` value in this key-policy statement refers to the KMS key to which the policy is attached.

### Account B — Application Account

The application IAM role needs permission to use the external key.

Example:

```json
{
  "Effect": "Allow",
  "Action": [
    "kms:Encrypt",
    "kms:Decrypt",
    "kms:DescribeKey"
  ],
  "Resource": "arn:aws:kms:us-east-1:ACCOUNT_A_ID:key/KEY_ID"
}
```

### Authorization Matrix

| Account A Key Policy | Account B IAM Policy | Result |
|---|---|---|
| Allow | Allow | Can succeed |
| Allow | Missing | Denied |
| Missing | Allow | Denied |
| Missing | Missing | Denied |
| Explicit deny applies | Allow | Denied |

Other applicable policy restrictions and key-state requirements must also be satisfied.

### Security Principle

The key-owning account retains control over who may use its customer-managed KMS key.

---

## 07. Understanding Implicit and Explicit Deny

### Implicit Deny

An operation is denied because the required permission is absent.

Example:

```text
Account A Key Policy:
No Allow for Account B Role

Result:
Implicit Deny
```

### Explicit Deny

A policy contains an applicable deny statement.

Example:

```json
{
  "Effect": "Deny",
  "Principal": "*",
  "Action": "kms:Encrypt",
  "Resource": "*"
}
```

This example is only conceptual. Do not deploy it.

### Comparison

| Feature | Implicit Deny | Explicit Deny |
|---|---|---|
| Cause | No applicable allow | Applicable deny statement |
| Result | Access denied | Access denied |
| Can another allow override it? | Appropriate missing authorization can be added | No |
| This lab | Yes | No |

### Production Lesson

Adding permissions to Account B's IAM role does not compensate for missing authorization from Account A's KMS key policy.

---

## 08. Cross-Account Security and Least Privilege

### Why Companies Use Separate Accounts

- Reduce security blast radius.
- Separate security administration from applications.
- Centralize cryptographic key governance.
- Restrict key administration.
- Improve audit visibility.
- Support multi-account infrastructure.
- Apply organizational security policies.

### Cross-Account Key Administration

Account B's application only requires cryptographic usage permissions.

It does not need:

```text
kms:PutKeyPolicy
kms:DisableKey
kms:EnableKey
kms:ScheduleKeyDeletion
kms:CreateGrant
```

### Least-Privilege Design

```text
Account A
    |
    v
Owns and Administers KMS Key

Account B
    |
    v
Uses KMS Encrypt / Decrypt

No Key Administration Delegated
```

### Production Consideration

A centralized key policy should target specific approved principals instead of granting unrestricted access to external accounts.

---

## 09. Prerequisites and Safety

### Required Environment

- Two distinct authorized AWS accounts.
- WSL2 Ubuntu.
- AWS CLI v2.
- jq.
- Bash.
- Two configured AWS CLI profiles.
- Sufficient IAM and KMS permissions in both accounts.

### Account A Permissions

```text
sts:GetCallerIdentity

kms:CreateKey
kms:CreateAlias
kms:DescribeKey
kms:GetKeyPolicy
kms:PutKeyPolicy
kms:Encrypt
kms:Decrypt
kms:ListResourceTags
kms:DeleteAlias
kms:ScheduleKeyDeletion

cloudtrail:LookupEvents
```

### Account B Permissions

```text
sts:GetCallerIdentity
sts:AssumeRole

iam:CreateRole
iam:GetRole
iam:PutRolePolicy
iam:GetRolePolicy
iam:DeleteRolePolicy
iam:DeleteRole
iam:ListRoleTags
iam:SimulatePrincipalPolicy

cloudtrail:LookupEvents
```

### Safety Rules

1. Use two sandbox AWS accounts.
2. Verify that their account IDs are different.
3. Create a dedicated KMS key.
4. Never modify a production key policy.
5. Preserve the original key policy.
6. Keep Account A's administration permissions intact.
7. Never use `--bypass-policy-lockout-safety-check`.
8. Restrict external permissions to cryptographic operations.
9. Use fabricated test data.
10. Never commit temporary AWS credentials.
11. Restore policies before cleanup.
12. Verify resource ownership before scheduling deletion.

### Important Warning

Incorrect KMS key policies can lock administrators out of key management.

Always preserve the existing administrative access statements.

---

## 10. Prepare WSL2 Ubuntu

### Step 1 — Open Repository

```bash
cd ~/aws-kms-troubleshooting-labs
```

### Step 2 — Create Lab Folder

```bash
mkdir -p 07-cross-account-kms-access

cd 07-cross-account-kms-access

mkdir -p evidence
```

### Step 3 — Verify AWS CLI

```bash
aws --version
```

### Step 4 — Verify jq

```bash
jq --version
```

### Step 5 — Inspect Configured Profiles

```bash
aws configure list-profiles
```

### Step 6 — Configure Profiles

```bash
export OWNER_PROFILE="kms-lab07-owner"

export APP_ADMIN_PROFILE="kms-lab07-app-admin"
```

Replace these values with your actual configured profile names if different.

### Step 7 — Configure Region

```bash
export AWS_REGION="us-east-1"

export AWS_DEFAULT_REGION="$AWS_REGION"

export AWS_PAGER=""
```

### Step 8 — Configure Resource Names

```bash
export PROJECT_TAG="KMS-Troubleshooting-Lab07"

export KEY_ALIAS="alias/kms-lab07-shared-key"

export ROLE_NAME="kms-lab07-app-role"

export POLICY_NAME="KMSLab07AppPolicy"

export CROSS_ACCOUNT_SID="AllowAccountBLab07Application"
```

---

## 11. Verify Both AWS Accounts

### Step 1 — Identify Account A

```bash
aws sts get-caller-identity \
  --profile "$OWNER_PROFILE" \
  > evidence/owner-identity.json
```

### Step 2 — Identify Account B

```bash
aws sts get-caller-identity \
  --profile "$APP_ADMIN_PROFILE" \
  > evidence/app-admin-identity.json
```

### Step 3 — Extract Account IDs

```bash
export OWNER_ACCOUNT_ID=$(jq -r \
  '.Account' evidence/owner-identity.json)

export APP_ACCOUNT_ID=$(jq -r \
  '.Account' evidence/app-admin-identity.json)
```

### Step 4 — Verify Accounts Are Different

```bash
echo "Account A: $OWNER_ACCOUNT_ID"

echo "Account B: $APP_ACCOUNT_ID"

test "$OWNER_ACCOUNT_ID" != "$APP_ACCOUNT_ID" \
  && echo "TWO DISTINCT AWS ACCOUNTS VERIFIED"
```

Expected:

```text
TWO DISTINCT AWS ACCOUNTS VERIFIED
```

**Do not continue if both profiles point to the same AWS account.**

### Step 5 — Define Application Role ARN

```bash
export ROLE_ARN="arn:aws:iam::${APP_ACCOUNT_ID}:role/${ROLE_NAME}"

echo "$ROLE_ARN"
```

### Step 6 — Create `.gitignore`

```bash
cat > .gitignore <<'EOF'
# Private evidence
evidence/

# Generated IAM and KMS policies
role-trust.json
app-iam-policy.json
key-policy-original.json
key-policy-healthy.json
key-policy-faulty.json
lab07-resources.env

# Test data
plaintext.txt
baseline-plaintext.txt
decrypted.txt
ciphertext.bin

# Credentials and secrets
.env
.env.*
*.pem
*.key
*.log
EOF
```

---

## 12. Verify Existing Resources

### Account A — Check KMS Alias

```bash
aws kms describe-key \
  --key-id "$KEY_ALIAS" \
  --region "$AWS_REGION" \
  --profile "$OWNER_PROFILE"
```

### Account B — Check Application Role

```bash
aws iam get-role \
  --role-name "$ROLE_NAME" \
  --profile "$APP_ADMIN_PROFILE"
```

### Expected

In a fresh sandbox environment, both resources should be absent.

If either exists, verify its ownership before proceeding.

Do not overwrite unrelated resources.

---

## 13. Create Application IAM Role — Account B

### Step 1 — Generate Trust Policy

```bash
jq -n \
  --arg account "$APP_ACCOUNT_ID" \
  '{
    Version: "2012-10-17",
    Statement: [
      {
        Sid: "AllowSameAccountRoleAssumption",
        Effect: "Allow",
        Principal: {
          AWS: ("arn:aws:iam::" + $account + ":root")
        },
        Action: "sts:AssumeRole"
      }
    ]
  }' > role-trust.json
```

This is a simplified same-account trust policy for the sandbox.

The Account B setup identity must also have `sts:AssumeRole` permission.

Production trust policies should authorize specific application principals.

### Step 2 — Create IAM Role

```bash
aws iam create-role \
  --role-name "$ROLE_NAME" \
  --assume-role-policy-document file://role-trust.json \
  --tags "Key=Project,Value=$PROJECT_TAG" \
  --profile "$APP_ADMIN_PROFILE" \
  > evidence/app-role-created.json
```

### Step 3 — Retrieve Role

```bash
aws iam get-role \
  --role-name "$ROLE_NAME" \
  --profile "$APP_ADMIN_PROFILE" \
  > evidence/app-role-baseline.json
```

### Step 4 — Inspect Role ARN

```bash
jq -r '.Role.Arn' \
  evidence/app-role-baseline.json
```

Expected format:

```text
arn:aws:iam::ACCOUNT_B_ID:role/kms-lab07-app-role
```

### Step 5 — Verify Role ARN

```bash
jq -e \
  --arg role "$ROLE_ARN" '
  .Role.Arn == $role
' evidence/app-role-baseline.json
```

Expected:

```text
true
```

---

## 14. Create Customer-Managed KMS Key — Account A

### Step 1 — Create Symmetric KMS Key

```bash
aws kms create-key \
  --description "Lab 07 - Cross Account KMS Access" \
  --key-spec SYMMETRIC_DEFAULT \
  --key-usage ENCRYPT_DECRYPT \
  --tags "TagKey=Project,TagValue=$PROJECT_TAG" \
  --region "$AWS_REGION" \
  --profile "$OWNER_PROFILE" \
  > evidence/kms-key-created.json
```

### Step 2 — Extract Key ID

```bash
export KEY_ID=$(jq -r \
  '.KeyMetadata.KeyId' \
  evidence/kms-key-created.json)
```

### Step 3 — Extract Key ARN

```bash
export KEY_ARN=$(jq -r \
  '.KeyMetadata.Arn' \
  evidence/kms-key-created.json)
```

### Step 4 — Verify Identifiers

```bash
echo "$KEY_ID"

echo "$KEY_ARN"
```

### Step 5 — Verify Owning Account

```bash
KEY_OWNER_FROM_ARN=$(echo "$KEY_ARN" | cut -d: -f5)

test "$KEY_OWNER_FROM_ARN" = "$OWNER_ACCOUNT_ID" \
  && echo "KMS KEY OWNED BY ACCOUNT A"
```

Expected:

```text
KMS KEY OWNED BY ACCOUNT A
```

### Step 6 — Create Alias

```bash
aws kms create-alias \
  --alias-name "$KEY_ALIAS" \
  --target-key-id "$KEY_ID" \
  --region "$AWS_REGION" \
  --profile "$OWNER_PROFILE"
```

### Step 7 — Retrieve Key Metadata

```bash
aws kms describe-key \
  --key-id "$KEY_ID" \
  --region "$AWS_REGION" \
  --profile "$OWNER_PROFILE" \
  > evidence/key-baseline.json
```

### Step 8 — Verify Key State

```bash
jq -e '
  .KeyMetadata.KeyState == "Enabled"
  and .KeyMetadata.KeySpec == "SYMMETRIC_DEFAULT"
  and .KeyMetadata.KeyUsage == "ENCRYPT_DECRYPT"
' evidence/key-baseline.json
```

Expected:

```text
true
```

---

## 15. Preserve Original KMS Key Policy — Account A

### Step 1 — Retrieve Key Policy

```bash
aws kms get-key-policy \
  --key-id "$KEY_ID" \
  --policy-name default \
  --query Policy \
  --output text \
  --region "$AWS_REGION" \
  --profile "$OWNER_PROFILE" \
  > key-policy-original.json
```

### Step 2 — Validate JSON

```bash
jq empty key-policy-original.json
```

Expected: no output.

### Step 3 — Inspect Policy

```bash
jq . key-policy-original.json
```

### Step 4 — Verify Account A Administrative Statement

```bash
jq -e \
  --arg root "arn:aws:iam::${OWNER_ACCOUNT_ID}:root" '
  any(.Statement[];
    .Effect == "Allow"
    and .Principal.AWS == $root
    and (
      .Action == "kms:*"
      or (
        (.Action | type) == "array"
        and (.Action | index("kms:*"))
      )
    )
  )
' key-policy-original.json
```

Expected:

```text
true
```

This check assumes the standard programmatically created key policy.

If your account uses a customized key policy, inspect its administrative statements and preserve them.

### Important Safety Rule

Never remove the original administrative key-policy statements.

Never bypass the policy lockout safety check.

---

## 16. Grant Cross-Account KMS Access — Account A

### Step 1 — Generate Healthy Key Policy

```bash
jq \
  --arg role "$ROLE_ARN" \
  --arg sid "$CROSS_ACCOUNT_SID" '
  .Statement += [
    {
      Sid: $sid,
      Effect: "Allow",
      Principal: {
        AWS: $role
      },
      Action: [
        "kms:Encrypt",
        "kms:Decrypt",
        "kms:DescribeKey"
      ],
      Resource: "*"
    }
  ]
' key-policy-original.json > key-policy-healthy.json
```

### Step 2 — Inspect New Statement

```bash
jq \
  --arg sid "$CROSS_ACCOUNT_SID" '
  .Statement[]
  | select(.Sid == $sid)
' key-policy-healthy.json
```

### Step 3 — Verify Role Principal

```bash
jq -e \
  --arg sid "$CROSS_ACCOUNT_SID" \
  --arg role "$ROLE_ARN" '
  any(.Statement[];
    .Sid == $sid
    and .Effect == "Allow"
    and .Principal.AWS == $role
  )
' key-policy-healthy.json
```

Expected:

```text
true
```

### Step 4 — Compare Policies

```bash
diff -u \
  key-policy-original.json \
  key-policy-healthy.json
```

Expected: only the new external application allow statement.

### Step 5 — Apply Healthy Key Policy

```bash
aws kms put-key-policy \
  --key-id "$KEY_ID" \
  --policy-name default \
  --policy file://key-policy-healthy.json \
  --region "$AWS_REGION" \
  --profile "$OWNER_PROFILE"
```

If the new IAM role has not fully propagated, AWS KMS may reject its principal ARN. Verify the role and retry after propagation.

### Step 6 — Retrieve Active Key Policy

```bash
aws kms get-key-policy \
  --key-id "$KEY_ID" \
  --policy-name default \
  --query Policy \
  --output text \
  --region "$AWS_REGION" \
  --profile "$OWNER_PROFILE" \
  > evidence/key-policy-healthy.json
```

### Step 7 — Verify Cross-Account Permission

```bash
jq -e \
  --arg sid "$CROSS_ACCOUNT_SID" \
  --arg role "$ROLE_ARN" '
  any(.Statement[];
    .Sid == $sid
    and .Effect == "Allow"
    and .Principal.AWS == $role
    and (.Action | index("kms:Encrypt"))
    and (.Action | index("kms:Decrypt"))
  )
' evidence/key-policy-healthy.json
```

Expected:

```text
true
```

### Result

Account A's key policy now permits the specified application role in Account B to perform authorized cryptographic operations.

---

## 17. Create Application IAM Policy — Account B

### Step 1 — Generate IAM Policy

```bash
jq -n \
  --arg key "$KEY_ARN" \
  '{
    Version: "2012-10-17",
    Statement: [
      {
        Sid: "AllowCrossAccountKMSUsage",
        Effect: "Allow",
        Action: [
          "kms:Encrypt",
          "kms:Decrypt",
          "kms:DescribeKey"
        ],
        Resource: $key
      }
    ]
  }' > app-iam-policy.json
```

### Step 2 — Attach Policy

```bash
aws iam put-role-policy \
  --role-name "$ROLE_NAME" \
  --policy-name "$POLICY_NAME" \
  --policy-document file://app-iam-policy.json \
  --profile "$APP_ADMIN_PROFILE"
```

### Step 3 — Retrieve Policy

```bash
aws iam get-role-policy \
  --role-name "$ROLE_NAME" \
  --policy-name "$POLICY_NAME" \
  --profile "$APP_ADMIN_PROFILE" \
  > evidence/app-iam-policy-baseline.json
```

### Step 4 — Verify Permission Scope

```bash
jq -e \
  --arg key "$KEY_ARN" '
  any(.PolicyDocument.Statement[];
    .Effect == "Allow"
    and .Resource == $key
    and (.Action | index("kms:Encrypt"))
    and (.Action | index("kms:Decrypt"))
  )
' evidence/app-iam-policy-baseline.json
```

Expected:

```text
true
```

### Authorization Summary

| Action | Account A Key Policy | Account B IAM Policy |
|---|---|---|
| `kms:Encrypt` | Allow | Allow |
| `kms:Decrypt` | Allow | Allow |
| `kms:DescribeKey` | Allow | Allow |
| `kms:PutKeyPolicy` | Not delegated to B | Not granted |
| `kms:ScheduleKeyDeletion` | Not delegated to B | Not granted |

---

## 18. Assume Account B Application Role

### Step 1 — Assume Role

```bash
aws sts assume-role \
  --role-arn "$ROLE_ARN" \
  --role-session-name KMSLab07Session \
  --duration-seconds 3600 \
  --profile "$APP_ADMIN_PROFILE" \
  > evidence/assumed-app-role.json
```

### Step 2 — Define Application AWS CLI Function

```bash
app_aws() (
  export AWS_ACCESS_KEY_ID=$(
    jq -r '.Credentials.AccessKeyId' \
      evidence/assumed-app-role.json
  )

  export AWS_SECRET_ACCESS_KEY=$(
    jq -r '.Credentials.SecretAccessKey' \
      evidence/assumed-app-role.json
  )

  export AWS_SESSION_TOKEN=$(
    jq -r '.Credentials.SessionToken' \
      evidence/assumed-app-role.json
  )

  unset AWS_PROFILE

  aws "$@"
)
```

### Step 3 — Verify Role Identity

```bash
app_aws sts get-caller-identity \
  > evidence/app-session-identity.json
```

### Step 4 — Inspect Identity

```bash
jq -r '.Arn' \
  evidence/app-session-identity.json
```

Expected structure:

```text
arn:aws:sts::ACCOUNT_B_ID:assumed-role/kms-lab07-app-role/KMSLab07Session
```

### Step 5 — Verify Account ID

```bash
jq -e \
  --arg account "$APP_ACCOUNT_ID" '
  .Account == $account
' evidence/app-session-identity.json
```

Expected:

```text
true
```

### Security Note

Never commit `evidence/assumed-app-role.json`.

It contains temporary AWS credentials.

---

## 19. Establish Healthy Baseline — ORD-7001

### Step 1 — Create Test Plaintext

```bash
cat > plaintext.txt <<'EOF'
Order ID: ORD-7001
Application: OrderService
KMS Key Owner: Account A
Application Account: Account B
Status: BASELINE
EOF
```

### Step 2 — Preserve Original Data

```bash
cp plaintext.txt baseline-plaintext.txt
```

### Step 3 — Encrypt Through Account B Role

```bash
app_aws kms encrypt \
  --key-id "$KEY_ARN" \
  --plaintext fileb://plaintext.txt \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  > evidence/baseline-encrypt.json
```

### Step 4 — Verify Key ARN

```bash
jq -e \
  --arg key "$KEY_ARN" '
  .KeyId == $key
  and .CiphertextBlob != null
' evidence/baseline-encrypt.json
```

Expected:

```text
true
```

### Step 5 — Decode Ciphertext

```bash
jq -r '.CiphertextBlob' \
  evidence/baseline-encrypt.json |
base64 --decode > ciphertext.bin
```

### Step 6 — Decrypt Using Account B Role

```bash
app_aws kms decrypt \
  --ciphertext-blob fileb://ciphertext.bin \
  --key-id "$KEY_ARN" \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  --query Plaintext \
  --output text |
base64 --decode > decrypted.txt
```

### Step 7 — Verify Plaintext

```bash
cmp -s baseline-plaintext.txt decrypted.txt \
  && echo "CROSS-ACCOUNT BASELINE PASSED"
```

Expected:

```text
CROSS-ACCOUNT BASELINE PASSED
```

### Step 8 — Save Ciphertext Checksum

```bash
sha256sum ciphertext.bin \
  > evidence/ciphertext.sha256
```

### Baseline Matrix

| Component | Expected |
|---|---|
| Key owner | Account A |
| Application role | Account B |
| Key state | Enabled |
| Account A key policy | Allows Account B role |
| Account B IAM policy | Allows Encrypt and Decrypt |
| Encryption | Successful |
| Decryption | Successful |
| Plaintext comparison | Matched |

**Do not inject the fault until the healthy baseline succeeds.**

---

## 20. Fault Injection — Remove Cross-Account Allow

### Objective

Remove Account B's application allow statement from Account A's key policy without changing the administrative statements.

### Step 1 — Generate Faulty Key Policy

```bash
jq \
  --arg sid "$CROSS_ACCOUNT_SID" '
  .Statement |= map(
    select(.Sid != $sid)
  )
' key-policy-healthy.json > key-policy-faulty.json
```

### Step 2 — Compare Policies

```bash
diff -u \
  key-policy-healthy.json \
  key-policy-faulty.json
```

Expected: the cross-account allow statement is removed.

### Step 3 — Verify External Statement Is Missing

```bash
jq -e \
  --arg sid "$CROSS_ACCOUNT_SID" '
  [.Statement[] | select(.Sid == $sid)]
  | length == 0
' key-policy-faulty.json
```

Expected:

```text
true
```

### Step 4 — Verify Administrative Access Is Preserved

```bash
jq -e \
  --arg root "arn:aws:iam::${OWNER_ACCOUNT_ID}:root" '
  any(.Statement[];
    .Effect == "Allow"
    and .Principal.AWS == $root
    and (
      .Action == "kms:*"
      or (
        (.Action | type) == "array"
        and (.Action | index("kms:*"))
      )
    )
  )
' key-policy-faulty.json
```

Expected:

```text
true
```

### Step 5 — Record Fault Timestamp

```bash
date -u '+%Y-%m-%dT%H:%M:%SZ' \
  > evidence/fault-start.txt
```

### Step 6 — Apply Faulty Key Policy

```bash
aws kms put-key-policy \
  --key-id "$KEY_ID" \
  --policy-name default \
  --policy file://key-policy-faulty.json \
  --region "$AWS_REGION" \
  --profile "$OWNER_PROFILE"
```

Do not use the policy lockout safety bypass.

### Step 7 — Retrieve Active Policy

```bash
aws kms get-key-policy \
  --key-id "$KEY_ID" \
  --policy-name default \
  --query Policy \
  --output text \
  --region "$AWS_REGION" \
  --profile "$OWNER_PROFILE" \
  > evidence/key-policy-faulty.json
```

### Step 8 — Verify Fault

```bash
jq -e \
  --arg sid "$CROSS_ACCOUNT_SID" '
  [.Statement[] | select(.Sid == $sid)]
  | length == 0
' evidence/key-policy-faulty.json
```

Expected:

```text
true
```

### Fault Result

```text
Account B IAM Allow = Present

Account A Key Policy Allow = Missing

Cross-Account KMS Request = Denied
```

---

## 21. Reproduce Encrypt and Decrypt Failures — ORD-7002

### Part A — Encrypt Failure

#### Step 1 — Create Incident Data

```bash
cat > plaintext.txt <<'EOF'
Order ID: ORD-7002
Application: OrderService
Status: CROSS_ACCOUNT_ACCESS_FAILURE
EOF
```

#### Step 2 — Attempt Encryption

```bash
app_aws kms encrypt \
  --key-id "$KEY_ARN" \
  --plaintext fileb://plaintext.txt \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  > evidence/fault-encrypt.json \
  2> evidence/fault-encrypt-error.txt
```

#### Step 3 — Inspect Error

```bash
cat evidence/fault-encrypt-error.txt
```

Expected error classification:

```text
AccessDeniedException
```

#### Step 4 — Verify Failure

```bash
grep -q "AccessDenied" \
  evidence/fault-encrypt-error.txt \
  && echo "CROSS-ACCOUNT ENCRYPT FAILURE REPRODUCED"
```

### Part B — Decrypt Failure

#### Step 5 — Verify Original Ciphertext

```bash
sha256sum -c evidence/ciphertext.sha256
```

Expected:

```text
ciphertext.bin: OK
```

#### Step 6 — Attempt Decryption

```bash
app_aws kms decrypt \
  --ciphertext-blob fileb://ciphertext.bin \
  --key-id "$KEY_ARN" \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  > evidence/fault-decrypt.json \
  2> evidence/fault-decrypt-error.txt
```

#### Step 7 — Inspect Error

```bash
cat evidence/fault-decrypt-error.txt
```

Expected:

```text
AccessDeniedException
```

#### Step 8 — Verify Failure

```bash
grep -q "AccessDenied" \
  evidence/fault-decrypt-error.txt \
  && echo "CROSS-ACCOUNT DECRYPT FAILURE REPRODUCED"
```

### Findings

The KMS key remains enabled, and the original ciphertext remains valid.

The application fails because Account A no longer authorizes its role.

---

## 22. Investigate Account B IAM Authorization

### Step 1 — Retrieve Application IAM Policy

```bash
aws iam get-role-policy \
  --role-name "$ROLE_NAME" \
  --policy-name "$POLICY_NAME" \
  --profile "$APP_ADMIN_PROFILE" \
  > evidence/app-iam-policy-during-fault.json
```

### Step 2 — Compare IAM Policies

```bash
diff -u \
  evidence/app-iam-policy-baseline.json \
  evidence/app-iam-policy-during-fault.json
```

Expected: no meaningful differences.

### Step 3 — Verify Encrypt and Decrypt Permissions

```bash
jq -e \
  --arg key "$KEY_ARN" '
  any(.PolicyDocument.Statement[];
    .Effect == "Allow"
    and .Resource == $key
    and (.Action | index("kms:Encrypt"))
    and (.Action | index("kms:Decrypt"))
  )
' evidence/app-iam-policy-during-fault.json
```

Expected:

```text
true
```

### Step 4 — Verify Application Identity

```bash
app_aws sts get-caller-identity
```

Expected: Account B's assumed application role.

### Step 5 — Simulate Identity-Based Encrypt Permission

```bash
aws iam simulate-principal-policy \
  --policy-source-arn "$ROLE_ARN" \
  --action-names kms:Encrypt \
  --resource-arns "$KEY_ARN" \
  --profile "$APP_ADMIN_PROFILE" \
  > evidence/iam-simulation-encrypt.json
```

### Step 6 — Inspect Simulation Result

```bash
jq '.EvaluationResults[] | {
  EvalActionName,
  EvalResourceName,
  EvalDecision
}' evidence/iam-simulation-encrypt.json
```

The identity-policy evaluation may report:

```text
allowed
```

### Important Limitation

An IAM policy simulation does not establish that the external KMS key policy permits the operation.

The real KMS Encrypt and Decrypt failures are decisive evidence.

### Investigation Conclusion

Account B's IAM policy remains correct.

The failure must be investigated at Account A's KMS authorization layer or another applicable restriction.

---

## 23. Investigate Account A KMS Authorization

### Step 1 — Retrieve Key Metadata

```bash
aws kms describe-key \
  --key-id "$KEY_ID" \
  --region "$AWS_REGION" \
  --profile "$OWNER_PROFILE" \
  > evidence/key-during-fault.json
```

### Step 2 — Verify Key State

```bash
jq -e '
  .KeyMetadata.KeyState == "Enabled"
' evidence/key-during-fault.json
```

Expected:

```text
true
```

### Step 3 — Verify Account A Owns the Key

```bash
jq -e \
  --arg account "$OWNER_ACCOUNT_ID" '
  .KeyMetadata.AWSAccountId == $account
' evidence/key-during-fault.json
```

Expected:

```text
true
```

### Step 4 — Inspect Current Key Policy

```bash
jq '.Statement[] | {
  Sid,
  Effect,
  Principal,
  Action
}' evidence/key-policy-faulty.json
```

### Step 5 — Compare Healthy and Faulty Policies

```bash
diff -u \
  key-policy-healthy.json \
  evidence/key-policy-faulty.json
```

Expected: the cross-account allow statement is absent.

### Step 6 — Verify Missing SID

```bash
jq -e \
  --arg sid "$CROSS_ACCOUNT_SID" '
  [.Statement[] | select(.Sid == $sid)]
  | length == 0
' evidence/key-policy-faulty.json
```

Expected:

```text
true
```

### Investigation Matrix

| Check | Finding |
|---|---|
| Account A KMS key | Exists |
| Key state | Enabled |
| Account A ownership | Correct |
| Account B role | Exists |
| Account B IAM policy | Correct |
| Original ciphertext | Valid |
| Cross-account key-policy allow | Missing |
| Encrypt | AccessDenied |
| Decrypt | AccessDenied |

### Root Cause

The external application role is no longer authorized by Account A's KMS key policy.

---

## 24. CloudTrail Investigation in Both Accounts

Cross-account AWS KMS operations can generate audit events in both the caller account and the key-owner account.

### Step 1 — Account A: Query PutKeyPolicy

```bash
aws cloudtrail lookup-events \
  --lookup-attributes \
    AttributeKey=EventName,AttributeValue=PutKeyPolicy \
  --max-results 50 \
  --region "$AWS_REGION" \
  --profile "$OWNER_PROFILE" \
  > evidence/cloudtrail-owner-policy-changes.json
```

### Step 2 — Account A: Query Encrypt

```bash
aws cloudtrail lookup-events \
  --lookup-attributes \
    AttributeKey=EventName,AttributeValue=Encrypt \
  --max-results 50 \
  --region "$AWS_REGION" \
  --profile "$OWNER_PROFILE" \
  > evidence/cloudtrail-owner-encrypt.json
```

### Step 3 — Account B: Query Encrypt

```bash
aws cloudtrail lookup-events \
  --lookup-attributes \
    AttributeKey=EventName,AttributeValue=Encrypt \
  --max-results 50 \
  --region "$AWS_REGION" \
  --profile "$APP_ADMIN_PROFILE" \
  > evidence/cloudtrail-app-encrypt.json
```

### Step 4 — Account B: Query Decrypt

```bash
aws cloudtrail lookup-events \
  --lookup-attributes \
    AttributeKey=EventName,AttributeValue=Decrypt \
  --max-results 50 \
  --region "$AWS_REGION" \
  --profile "$APP_ADMIN_PROFILE" \
  > evidence/cloudtrail-app-decrypt.json
```

### Step 5 — Inspect Relevant Events

```bash
for FILE in \
  evidence/cloudtrail-owner-policy-changes.json \
  evidence/cloudtrail-owner-encrypt.json \
  evidence/cloudtrail-app-encrypt.json \
  evidence/cloudtrail-app-decrypt.json
do
  echo "FILE: $FILE"

  jq -r '.Events[]?.CloudTrailEvent' "$FILE" |
  jq -c '{
    eventTime,
    eventName,
    eventSource,
    errorCode,
    errorMessage,
    userIdentity,
    recipientAccountId,
    requestParameters
  }'
done
```

### Important Event Fields

| Field | Purpose |
|---|---|
| `eventTime` | When the API call occurred |
| `eventName` | Encrypt, Decrypt, PutKeyPolicy |
| `errorCode` | Failure classification |
| `userIdentity` | Calling principal |
| `recipientAccountId` | Relevant receiving account |
| `requestParameters` | Request details available for investigation |

### CloudTrail Limitations

- Events may be delayed.
- Event history is Region-specific.
- KMS management events can be excluded by logging configuration.
- Some failed requests may not produce the expected lookup records.
- Audit evidence should be correlated with live policy inspection.
- Verify key IDs and principal ARNs when interpreting events.

### Incident Timeline

```text
Healthy Cross-Account Encrypt / Decrypt
                 |
                 v
     Account A Key Policy Updated
                 |
                 v
     External Role Allow Removed
                 |
                 v
     Account B Encrypt AccessDenied
                 |
                 v
     Account B Decrypt AccessDenied
                 |
                 v
        Policy Investigation
                 |
                 v
       Root Cause Identified
```

---

## 25. Root Cause Analysis — Five Whys

### Why 1 — Why did the application fail?

AWS KMS rejected encryption and decryption requests with `AccessDeniedException`.

### Why 2 — Why was access denied?

The Account A KMS key policy no longer authorized the Account B application role.

### Why 3 — Why didn't Account B's IAM policy solve it?

Cross-account KMS operations require permission from both the key-owning account and the external caller's account.

### Why 4 — Why was the required permission missing?

The simulated KMS key policy deployment removed the external role's allow statement.

### Why 5 — How can the problem be prevented?

Use reviewed KMS key policies, infrastructure as code, deployment validation, cross-account encryption smoke tests, and monitoring of key-policy changes.

### Root Cause Summary

| Component | Finding |
|---|---|
| Incident | INC-KMS-007 |
| Key owner | Account A |
| Caller | Account B |
| KMS key state | Enabled |
| Account B IAM policy | Correct |
| Account A key policy | Cross-account allow removed |
| Authorization result | Implicit deny |
| Failed operations | Encrypt and Decrypt |
| Remediation | Restore approved key-policy statement |

### Key Lesson

When a cross-account KMS request fails, inspect both authorization layers before modifying permissions.

---

## 26. Remediation — Restore Account A Key Policy

### Step 1 — Verify Healthy Key Policy

```bash
jq -e \
  --arg sid "$CROSS_ACCOUNT_SID" \
  --arg role "$ROLE_ARN" '
  any(.Statement[];
    .Sid == $sid
    and .Effect == "Allow"
    and .Principal.AWS == $role
    and (.Action | index("kms:Encrypt"))
    and (.Action | index("kms:Decrypt"))
  )
' key-policy-healthy.json
```

Expected:

```text
true
```

### Step 2 — Restore Healthy Policy

```bash
aws kms put-key-policy \
  --key-id "$KEY_ID" \
  --policy-name default \
  --policy file://key-policy-healthy.json \
  --region "$AWS_REGION" \
  --profile "$OWNER_PROFILE"
```

Do not bypass the policy lockout safety check.

### Step 3 — Retrieve Active Policy

```bash
aws kms get-key-policy \
  --key-id "$KEY_ID" \
  --policy-name default \
  --query Policy \
  --output text \
  --region "$AWS_REGION" \
  --profile "$OWNER_PROFILE" \
  > evidence/key-policy-restored.json
```

### Step 4 — Verify External Principal Is Authorized

```bash
jq -e \
  --arg sid "$CROSS_ACCOUNT_SID" \
  --arg role "$ROLE_ARN" '
  any(.Statement[];
    .Sid == $sid
    and .Principal.AWS == $role
    and .Effect == "Allow"
  )
' evidence/key-policy-restored.json
```

Expected:

```text
true
```

### Step 5 — Verify Existing Ciphertext Integrity

```bash
sha256sum -c evidence/ciphertext.sha256
```

Expected:

```text
ciphertext.bin: OK
```

### Step 6 — Decrypt Original Data

```bash
app_aws kms decrypt \
  --ciphertext-blob fileb://ciphertext.bin \
  --key-id "$KEY_ARN" \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  --query Plaintext \
  --output text |
base64 --decode > decrypted.txt
```

### Step 7 — Verify Original Data Recovery

```bash
cmp -s baseline-plaintext.txt decrypted.txt \
  && echo "EXISTING DATA RECOVERED"
```

Expected:

```text
EXISTING DATA RECOVERED
```

### Remediation Result

Restoring Account A's approved cross-account allow statement allows the Account B application role to decrypt the original ciphertext again.

---

## 27. Final Recovery Verification — ORD-7003

### Step 1 — Create Recovery Plaintext

```bash
cat > plaintext.txt <<'EOF'
Order ID: ORD-7003
Application: OrderService
KMS Key Owner: Account A
Application Account: Account B
Status: RECOVERY
EOF
```

### Step 2 — Encrypt from Account B

```bash
app_aws kms encrypt \
  --key-id "$KEY_ARN" \
  --plaintext fileb://plaintext.txt \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  > evidence/recovery-encrypt.json
```

### Step 3 — Verify Key ARN

```bash
jq -e \
  --arg key "$KEY_ARN" '
  .KeyId == $key
  and .CiphertextBlob != null
' evidence/recovery-encrypt.json
```

Expected:

```text
true
```

### Step 4 — Decode Ciphertext

```bash
jq -r '.CiphertextBlob' \
  evidence/recovery-encrypt.json |
base64 --decode > ciphertext.bin
```

### Step 5 — Decrypt from Account B

```bash
app_aws kms decrypt \
  --ciphertext-blob fileb://ciphertext.bin \
  --key-id "$KEY_ARN" \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  --query Plaintext \
  --output text |
base64 --decode > decrypted.txt
```

### Step 6 — Verify Plaintext

```bash
cmp -s plaintext.txt decrypted.txt \
  && echo "CROSS-ACCOUNT RECOVERY SUCCESSFUL"
```

Expected:

```text
CROSS-ACCOUNT RECOVERY SUCCESSFUL
```

### Step 7 — Record Recovery Timestamp

```bash
date -u '+%Y-%m-%dT%H:%M:%SZ' \
  > evidence/recovery-completed.txt
```

### Final Verification Matrix

| Component | Baseline | Fault | Recovery |
|---|---|---|---|
| Account A key | Enabled | Enabled | Enabled |
| Account B application role | Correct | Correct | Correct |
| Account B IAM policy | Allowed | Allowed | Allowed |
| Account A key policy | Allowed | External allow missing | Restored |
| Encrypt | Successful | AccessDenied | Successful |
| Decrypt | Successful | AccessDenied | Successful |
| Existing ciphertext | Decryptable | Inaccessible to B | Decryptable |
| New encryption | Successful | Failed | Successful |

### Recovery Conclusion

The application's cross-account encryption and decryption capabilities are restored without granting additional administrative privileges.

---

## 28. Cost Management and Comprehensive Cleanup

### Cost Considerations

| Resource | Account | Potential Cost |
|---|---|---|
| Customer-managed KMS key | A | Key-related charges |
| Encrypt requests | A/B activity | KMS request charges |
| Decrypt requests | A/B activity | KMS request charges |
| IAM application role | B | No separate IAM role charge |
| CloudTrail | A/B | Applicable logging and storage charges |

### Step 1 — Save Resource Identifiers

```bash
cat > lab07-resources.env <<EOF
export OWNER_PROFILE="$OWNER_PROFILE"
export APP_ADMIN_PROFILE="$APP_ADMIN_PROFILE"
export AWS_REGION="$AWS_REGION"
export AWS_DEFAULT_REGION="$AWS_REGION"
export OWNER_ACCOUNT_ID="$OWNER_ACCOUNT_ID"
export APP_ACCOUNT_ID="$APP_ACCOUNT_ID"
export KEY_ID="$KEY_ID"
export KEY_ARN="$KEY_ARN"
export KEY_ALIAS="$KEY_ALIAS"
export ROLE_NAME="$ROLE_NAME"
export ROLE_ARN="$ROLE_ARN"
export POLICY_NAME="$POLICY_NAME"
export PROJECT_TAG="$PROJECT_TAG"
export CROSS_ACCOUNT_SID="$CROSS_ACCOUNT_SID"
EOF

chmod 600 lab07-resources.env
```

Restore variables in a new terminal:

```bash
source lab07-resources.env
```

### Step 2 — Verify Account A Key Ownership

```bash
aws kms list-resource-tags \
  --key-id "$KEY_ID" \
  --region "$AWS_REGION" \
  --profile "$OWNER_PROFILE"
```

### Step 3 — Verify Account B Role Ownership

```bash
aws iam list-role-tags \
  --role-name "$ROLE_NAME" \
  --profile "$APP_ADMIN_PROFILE"
```

Confirm both resources use the project tag:

```text
KMS-Troubleshooting-Lab07
```

### Step 4 — Delete Account B IAM Policy

```bash
aws iam delete-role-policy \
  --role-name "$ROLE_NAME" \
  --policy-name "$POLICY_NAME" \
  --profile "$APP_ADMIN_PROFILE"
```

### Step 5 — Delete Account B Role

```bash
aws iam delete-role \
  --role-name "$ROLE_NAME" \
  --profile "$APP_ADMIN_PROFILE"
```

### Step 6 — Restore Original Account A Key Policy

```bash
aws kms put-key-policy \
  --key-id "$KEY_ID" \
  --policy-name default \
  --policy file://key-policy-original.json \
  --region "$AWS_REGION" \
  --profile "$OWNER_PROFILE"
```

### Step 7 — Verify Original Policy Restored

```bash
aws kms get-key-policy \
  --key-id "$KEY_ID" \
  --policy-name default \
  --query Policy \
  --output text \
  --region "$AWS_REGION" \
  --profile "$OWNER_PROFILE" \
  > evidence/key-policy-cleanup.json
```

```bash
jq -e \
  --arg sid "$CROSS_ACCOUNT_SID" '
  [.Statement[] | select(.Sid == $sid)]
  | length == 0
' evidence/key-policy-cleanup.json
```

Expected:

```text
true
```

### Step 8 — Delete KMS Alias

```bash
aws kms delete-alias \
  --alias-name "$KEY_ALIAS" \
  --region "$AWS_REGION" \
  --profile "$OWNER_PROFILE"
```

### Step 9 — Schedule KMS Key Deletion

**Only continue after confirming that the key is exclusively used for this lab and protects no data that must be retained.**

```bash
aws kms schedule-key-deletion \
  --key-id "$KEY_ID" \
  --pending-window-in-days 7 \
  --region "$AWS_REGION" \
  --profile "$OWNER_PROFILE" \
  > evidence/key-deletion-scheduled.json
```

### Step 10 — Verify Pending Deletion

```bash
aws kms describe-key \
  --key-id "$KEY_ID" \
  --region "$AWS_REGION" \
  --profile "$OWNER_PROFILE" \
  > evidence/key-pending-deletion.json
```

```bash
jq -e '
  .KeyMetadata.KeyState == "PendingDeletion"
' evidence/key-pending-deletion.json
```

Expected:

```text
true
```

### KMS Deletion Warning

Customer-managed KMS keys have a mandatory deletion waiting period.

Scheduling deletion does not immediately destroy the key.

A key scheduled for deletion cannot perform ordinary cryptographic operations.

Never schedule deletion for a production key protecting required information.

### Step 11 — Remove Local Test Files

```bash
rm -f plaintext.txt

rm -f baseline-plaintext.txt

rm -f decrypted.txt

rm -f ciphertext.bin

rm -f evidence/assumed-app-role.json
```

### Step 12 — Verify Role Deletion

```bash
aws iam get-role \
  --role-name "$ROLE_NAME" \
  --profile "$APP_ADMIN_PROFILE"
```

Expected: resource-not-found error.

### Cleanup Matrix

| Resource | Account | Expected State |
|---|---|---|
| Application IAM policy | B | Deleted |
| Application IAM role | B | Deleted |
| Cross-account key-policy permission | A | Removed |
| Original administrative key policy | A | Restored |
| KMS alias | A | Deleted |
| Customer-managed KMS key | A | PendingDeletion |
| Temporary STS credentials | Local | Deleted |
| Test plaintext | Local | Deleted |
| Test ciphertext | Local | Deleted |
| Sanitized incident evidence | Local | Retained privately if needed |

---

## 29. Interview Preparation — Questions and Answers

### Q1. What is cross-account AWS KMS access?

It allows an authorized principal in one AWS account to use supported cryptographic operations on a KMS key owned by another account.

### Q2. Which account owns the KMS key in this lab?

Account A.

### Q3. Which account owns the application IAM role?

Account B.

### Q4. What authorization is required for cross-account KMS?

The owning account's KMS key policy must permit the external principal, and the caller account's IAM policy must allow the relevant operation.

### Q5. Can Account B's IAM allow policy alone provide access?

No. Account A must also authorize cross-account access.

### Q6. Can Account A's key policy alone replace the caller IAM allow policy?

No. The cross-account caller also requires an appropriate IAM policy.

### Q7. What caused AccessDeniedException in this lab?

The cross-account allow statement was removed from Account A's KMS key policy.

### Q8. Was this an explicit or implicit deny?

Implicit deny. The necessary allow statement was missing.

### Q9. What is the difference between implicit deny and explicit deny?

An implicit deny results from absent authorization. An explicit deny is an applicable denial that overrides allows.

### Q10. Why use the full KMS key ARN?

It identifies the key, AWS account, and Region unambiguously.

### Q11. Why did the KMS key remain enabled while encryption failed?

The problem was authorization, not key availability.

### Q12. What does kms:Encrypt permit?

It authorizes encryption using an appropriate KMS key.

### Q13. What does kms:Decrypt permit?

It authorizes decryption of supported ciphertext using an appropriate KMS key.

### Q14. Why was the application allowed only cryptographic permissions?

To enforce least privilege and separate application operations from key administration.

### Q15. Should Account B receive kms:PutKeyPolicy?

No. The application does not need key-policy administration.

### Q16. Why preserve the original key policy?

To retain administrative access and support safe restoration.

### Q17. What is the policy lockout safety check?

AWS KMS checks whether the caller can continue administering the key after a key-policy update.

### Q18. Why should you avoid bypassing the policy lockout safety check?

Because an incorrect key policy could remove the ability to manage the key.

### Q19. Can CloudTrail show cross-account KMS operations?

Yes. Cross-account KMS operations can appear in both the caller and key-owner accounts.

### Q20. Which account should you investigate first?

Verify the caller identity and IAM policy, then inspect the owning account's KMS key policy and key state. In production, investigate both sides.

### Q21. Why might IAM policy simulation show allowed while KMS returns AccessDenied?

The simulator may not fully represent the external key policy and all applicable authorization controls.

### Q22. What happens to existing ciphertext when external access is removed?

The ciphertext remains unchanged, but the external principal may lose permission to decrypt it.

### Q23. How do you restore access safely?

Restore the approved external principal allow statement without broadening unrelated permissions or changing administrative access.

### Q24. How can Terraform help?

Terraform can manage reviewed KMS key policies and IAM policies across accounts, reducing unauthorized or accidental configuration drift.

### Q25. How would you explain this lab in an interview?

I built a cross-account AWS KMS troubleshooting environment using two AWS accounts.

Account A owned a customer-managed symmetric KMS key, while Account B hosted a dedicated application IAM role.

I configured both Account A's KMS key policy and Account B's IAM policy to authorize encryption and decryption.

I verified successful cross-account encryption and decryption using AWS STS temporary role credentials.

Next, I deliberately removed Account B's application role from Account A's KMS key policy while preserving Account B's IAM permissions.

The application began receiving AccessDeniedException for encryption and decryption.

I investigated the application identity, IAM policy, KMS key state, key-policy statements, IAM simulation, and CloudTrail events across both accounts.

I identified the missing cross-account authorization as the root cause.

I restored the approved KMS key policy and verified successful decryption of existing ciphertext and encryption of new test data.

Finally, I removed the temporary application role, restored Account A's original key policy, and scheduled deletion of the disposable key.

This lab demonstrated cross-account AWS KMS authorization, IAM security, key-policy troubleshooting, CloudTrail investigation, root cause analysis, least privilege, and secure incident remediation.

---

## 30. Repository Structure, Lessons Learned, and Final Outcome

### Repository Structure

```text
aws-kms-troubleshooting-labs/
│
├── README.md
│
├── 01-kms-key-accessdenied/
│   └── README.md
│
├── 02-incorrect-key-policy/
│   └── README.md
│
├── 03-kms-decrypt-failure/
│   └── README.md
│
├── 04-disabled-kms-key/
│   └── README.md
│
├── 05-kms-key-not-found/
│   └── README.md
│
├── 06-s3-sse-kms-permission-failure/
│   └── README.md
│
├── 07-cross-account-kms-access/
│   ├── README.md
│   ├── .gitignore
│   ├── role-trust.json
│   ├── app-iam-policy.json
│   ├── key-policy-original.json
│   ├── key-policy-healthy.json
│   ├── key-policy-faulty.json
│   ├── lab07-resources.env
│   ├── plaintext.txt
│   ├── baseline-plaintext.txt
│   ├── decrypted.txt
│   ├── ciphertext.bin
│   │
│   └── evidence/
│       ├── owner-identity.json
│       ├── app-admin-identity.json
│       ├── app-role-created.json
│       ├── app-role-baseline.json
│       ├── kms-key-created.json
│       ├── key-baseline.json
│       ├── key-policy-healthy.json
│       ├── app-iam-policy-baseline.json
│       ├── assumed-app-role.json
│       ├── app-session-identity.json
│       ├── baseline-encrypt.json
│       ├── ciphertext.sha256
│       ├── fault-start.txt
│       ├── key-policy-faulty.json
│       ├── fault-encrypt.json
│       ├── fault-encrypt-error.txt
│       ├── fault-decrypt.json
│       ├── fault-decrypt-error.txt
│       ├── app-iam-policy-during-fault.json
│       ├── iam-simulation-encrypt.json
│       ├── key-during-fault.json
│       ├── cloudtrail-owner-policy-changes.json
│       ├── cloudtrail-owner-encrypt.json
│       ├── cloudtrail-app-encrypt.json
│       ├── cloudtrail-app-decrypt.json
│       ├── key-policy-restored.json
│       ├── recovery-encrypt.json
│       ├── recovery-completed.txt
│       ├── key-policy-cleanup.json
│       ├── key-deletion-scheduled.json
│       └── key-pending-deletion.json
│
├── 08-kms-grant-misconfiguration/
│   └── README.md
│
├── 09-kms-key-rotation-investigation/
│   └── README.md
│
└── 10-kms-encryption-context-mismatch/
    └── README.md
```

### Recommended Public GitHub Structure

```text
07-cross-account-kms-access/
├── README.md
└── .gitignore
```

Generated IAM and key policies, temporary credentials, plaintext, ciphertext, and private evidence are excluded from Git.

The README provides the commands required to reproduce the incident.

### Skills Demonstrated

- AWS multi-account architecture.
- Centralized AWS KMS administration.
- Customer-managed symmetric KMS keys.
- Cross-account cryptographic authorization.
- KMS key policies.
- IAM identity-based policies.
- AWS STS AssumeRole.
- Temporary credentials.
- Least-privilege IAM design.
- Implicit versus explicit deny.
- Key-policy safety checks.
- AWS CLI v2.
- WSL2 Ubuntu.
- Bash scripting.
- jq JSON analysis.
- IAM policy simulation.
- CloudTrail cross-account investigation.
- Controlled policy fault injection.
- Root cause analysis.
- Cryptographic recovery.
- Safe resource cleanup.

### Lessons Learned

This lab demonstrates that cross-account AWS KMS access requires authorization from both the key-owning account and the external application account.

We created a customer-managed KMS key in Account A and an application IAM role in Account B.

We configured the KMS key policy and application IAM policy to permit cross-account encryption and decryption.

After verifying a healthy baseline, we removed the application's allow statement from Account A's key policy.

The application received AccessDeniedException even though its IAM permissions remained unchanged.

We investigated both accounts, identified the missing key-policy permission, and restored the approved configuration.

We verified that Account B could decrypt previously encrypted data and successfully encrypt and decrypt new data.

### Final Outcome

| Item | Expected Result |
|---|---|
| Incident ID | INC-KMS-007 |
| Scenario | Cross-Account KMS Access Failure |
| KMS owner | Account A |
| Application account | Account B |
| KMS key state | Enabled |
| Baseline | Successful cross-account Encrypt/Decrypt |
| Fault | Missing cross-account key-policy allow |
| Fault result | AccessDeniedException |
| Account B IAM policy | Unchanged |
| Root cause | Missing Account A authorization |
| Remediation | Restore approved key policy |
| Existing data recovery | Successful |
| New encryption recovery | Successful |
| Security | Least-privilege permissions |
| Cleanup | IAM role deleted; key scheduled for deletion |
| Incident Status | Resolved after verification |

### Final Conclusion

Cross-account AWS KMS authorization is a critical cloud security concept in multi-account environments.

An application can have valid IAM permissions and still fail to use an external KMS key if the owning account does not authorize the operation.

Cloud Engineers and Cloud Security Engineers must investigate both authorization layers, confirm the correct principal and key ARN, and preserve key administration permissions during remediation.

**Key Takeaway: For cross-account AWS KMS AccessDenied errors, verify both the external application's IAM policy and the owning account's KMS key policy. Permission from only one side is not enough.**

---

## Official AWS Documentation

- [AWS KMS Developer Guide](https://docs.aws.amazon.com/kms/latest/developerguide/overview.html)
- [Allowing Users in Other Accounts to Use a KMS Key](https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-modifying-external-accounts.html)
- [AWS KMS Policy Evaluation](https://docs.aws.amazon.com/kms/latest/developerguide/policy-evaluation.html)
- [AWS KMS Key Policies](https://docs.aws.amazon.com/kms/latest/developerguide/key-policies.html)
- [Default KMS Key Policy](https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-default.html)
- [AWS KMS IAM Policies](https://docs.aws.amazon.com/kms/latest/developerguide/iam-policies.html)
- [AWS KMS Permissions Reference](https://docs.aws.amazon.com/kms/latest/developerguide/kms-api-permissions-reference.html)
- [AWS KMS CloudTrail Logging](https://docs.aws.amazon.com/kms/latest/developerguide/logging-using-cloudtrail.html)
- [AWS CLI — PutKeyPolicy](https://docs.aws.amazon.com/cli/latest/reference/kms/put-key-policy.html)
- [AWS CLI — GetKeyPolicy](https://docs.aws.amazon.com/cli/latest/reference/kms/get-key-policy.html)
- [AWS CLI — Encrypt](https://docs.aws.amazon.com/cli/latest/reference/kms/encrypt.html)
- [AWS CLI — Decrypt](https://docs.aws.amazon.com/cli/latest/reference/kms/decrypt.html)
- [AWS KMS Key Deletion](https://docs.aws.amazon.com/kms/latest/developerguide/deleting-keys.html)
- [AWS KMS Pricing](https://aws.amazon.com/kms/pricing/)