# Lab 05 — AWS KMS Key Not Found

**Production-Style AWS Cloud Engineering & Cloud Security Engineering Troubleshooting**

## Overview

This lab demonstrates how to investigate and resolve AWS Key Management Service (AWS KMS) failures caused by incorrect key identifiers, missing key aliases, and incorrect AWS Region configurations.

AWS KMS is a managed cryptographic service that allows organizations to protect sensitive information using encryption keys.

Applications interact with AWS KMS using key identifiers such as key IDs, key ARNs, alias names, and alias ARNs.

However, successful encryption requires the application to reference the correct KMS key in the appropriate AWS account and Region.

A production application can receive `NotFoundException` even when the intended KMS key exists and remains enabled.

Common causes include:

- Incorrect KMS key ID.
- Incorrect KMS key ARN.
- Missing KMS alias.
- Incorrect alias spelling.
- Incorrect alias capitalization.
- Wrong AWS Region.
- Wrong AWS account.
- Incorrect application environment variables.
- Outdated deployment configuration.
- Deleted KMS keys.
- Missing or outdated alias references.
- Infrastructure configuration drift.

In this lab, we create a customer-managed symmetric KMS key and a dedicated IAM application role.

We establish a successful encryption and decryption baseline.

Next, we deliberately reproduce three configuration failures:

**Scenario 1 — Incorrect KMS Key ID**

The application references a nonexistent key ID.

**Scenario 2 — Missing KMS Alias**

The application references an alias that does not exist in the intended account and Region.

**Scenario 3 — Wrong AWS Region**

The application sends its KMS request to `us-west-2` while the original key and alias exist in `us-east-1`.

We investigate the failures using AWS CLI, `DescribeKey`, `ListKeys`, `ListAliases`, IAM policy inspection, AWS STS identity verification, and CloudTrail.

Finally, we restore the correct key reference and Region, verify successful encryption and decryption, and safely clean up the lab resources.

**Primary Learning Outcome:** Understand how AWS KMS identifies encryption keys and troubleshoot key-resolution failures without unnecessarily changing IAM policies or creating replacement keys.

---

## 01. Incident Metadata

| Item | Configuration |
|---|---|
| Incident ID | `INC-KMS-005` |
| Lab | 05 — KMS Key Not Found |
| Difficulty | Beginner to Intermediate |
| Incident Category | KMS Resource Resolution Failure |
| Primary Service | AWS Key Management Service |
| Supporting Services | IAM, STS, CloudTrail |
| AWS Accounts | One |
| Primary Region | `us-east-1` |
| Incorrect Region | `us-west-2` |
| Operating System | WSL2 Ubuntu |
| Tools | AWS CLI v2, Bash, jq |
| Key Type | Customer-managed symmetric |
| Key Specification | `SYMMETRIC_DEFAULT` |
| Key Usage | `ENCRYPT_DECRYPT` |
| Valid KMS Alias | `alias/kms-lab05-app-key` |
| Invalid KMS Alias | `alias/kms-lab05-missing-key` |
| Application Role | `kms-lab05-app-role` |
| IAM Policy | `KMSLab05AppPolicy` |
| STS Session | `KMSLab05Session` |
| Project Tag | `KMS-Troubleshooting-Lab05` |
| Baseline Order | `ORD-5001` |
| Invalid Key ID Incident | `ORD-5002` |
| Missing Alias Incident | `ORD-5003` |
| Wrong Region Incident | `ORD-5004` |
| Recovery Order | `ORD-5005` |
| Primary Error | `NotFoundException` |
| Root Cause | Incorrect resource reference or Region |
| Remediation | Restore correct key ID, alias, and Region |
| Cleanup | Delete IAM resources and schedule KMS key deletion |

### Incident Severity

**Simulated Severity:** SEV-2

### Potential Business Impact

- New application encryption requests fail.
- Application workflows relying on KMS become unavailable.
- Order processing can be interrupted.
- Data encryption pipelines may stop.
- Backend services may report unexpected errors.
- Security engineers may initially suspect IAM failures.
- Deployment rollback or configuration remediation may be required.

### Expected Outcome

The application successfully encrypts and decrypts data after restoring the correct KMS key reference and Region.

---

## 02. Learning Objectives

This lab covers:

1. AWS KMS fundamentals.
2. Customer-managed KMS keys.
3. Symmetric encryption.
4. KMS key IDs.
5. KMS key ARNs.
6. KMS alias names.
7. KMS alias ARNs.
8. AWS KMS regional resources.
9. AWS account identification.
10. IAM application roles.
11. IAM identity-based policies.
12. KMS key policies.
13. AWS STS temporary credentials.
14. Application configuration troubleshooting.
15. `kms:DescribeKey`.
16. `kms:ListKeys`.
17. `kms:ListAliases`.
18. `kms:Encrypt`.
19. `kms:Decrypt`.
20. `NotFoundException`.
21. Incorrect key ID troubleshooting.
22. Missing alias troubleshooting.
23. Wrong Region troubleshooting.
24. Resource identifier comparison.
25. CloudTrail investigation.
26. Controlled fault injection.
27. Root cause analysis.
28. Least-privilege remediation.
29. Recovery verification.
30. Safe AWS KMS cleanup.

---

## 03. Production Incident Scenario

### Business Context

An e-commerce company operates an application named `OrderService`.

The application encrypts order information using AWS KMS.

It runs under an IAM application role with permission to encrypt, decrypt, and describe a customer-managed KMS key.

The original KMS key exists in `us-east-1`.

Its alias is:

`alias/kms-lab05-app-key`

### Expected Behavior

The application calls AWS KMS using the correct key reference.

AWS KMS resolves the identifier, evaluates authorization, and performs encryption.

### Incident Trigger

An application deployment modifies one or more KMS configuration values.

The deployment may introduce:

- An invalid key ID.
- A nonexistent alias.
- The wrong AWS Region.

### Observable Symptoms

- Encryption requests fail.
- The original KMS key remains enabled.
- The application IAM role remains available.
- The original IAM policy is unchanged.
- The original KMS key policy is unchanged.
- The application references a different identifier or Region.
- Authorized key lookups can confirm the intended resource is present.

### Important Diagnostic Distinction

A direct `DescribeKey` request using an authorized setup identity can establish that a configured key reference does not resolve.

An application-level `Encrypt` request may also return an authorization-related error depending on the resource reference and applicable permissions.

Therefore, always investigate the actual error instead of assuming every invalid key reference produces identical error text.

---

## 04. Healthy Architecture

```text
                    AWS ACCOUNT
  +------------------------------------------------+
  |                                                |
  |                  OrderService                  |
  |                       |                        |
  |                       v                        |
  |                Application IAM Role            |
  |                       |                        |
  |                       v                        |
  |                STS Temporary Credentials       |
  |                       |                        |
  |                       v                        |
  |                  AWS KMS Encrypt               |
  |                       |                        |
  |                       v                        |
  |             Correct Key / Alias Reference      |
  |                       |                        |
  |                       v                        |
  |                Region: us-east-1               |
  |                       |                        |
  |                       v                        |
  |               Customer-Managed Key             |
  |                       |                        |
  |                       v                        |
  |                 Encryption Success             |
  |                                                |
  +------------------------------------------------+
```

### Healthy Configuration

| Component | Expected Value |
|---|---|
| AWS account | Intended sandbox account |
| AWS Region | us-east-1 |
| KMS key | Exists |
| KMS key state | Enabled |
| Application role | Correct |
| IAM permissions | Allowed |
| Key policy | Correct |
| Key alias | Exists |
| Alias target | Correct key ID |
| Encryption | Successful |
| Decryption | Successful |

### Expected Result

The application encrypts and decrypts fabricated order information without errors.

---

## 05. Faulty Architecture

```text
                   OrderService
                        |
                        v
                Application Configuration
                        |
            +-----------+-----------+
            |           |           |
            v           v           v
       Invalid ID   Missing Alias  Wrong Region
            |           |           |
            v           v           v
        Key Lookup   Alias Lookup  Regional Lookup
            |           |           |
            X           X           X
            |           |           |
            +-----------+-----------+
                        |
                        v
               Resource Not Resolved
                        |
                        v
                 NotFoundException
```

### Fault Characteristics

| Component | State |
|---|---|
| Original KMS key | Exists |
| Original key state | Enabled |
| Application IAM role | Correct |
| IAM policy | Unchanged |
| KMS key policy | Unchanged |
| Invalid key ID | Does not resolve |
| Missing alias | Does not exist |
| Wrong Region | Does not contain the intended alias |
| Application encryption | Fails for injected configurations |

### Main Concept

A healthy KMS key cannot help an application that references the wrong resource.

---

## 06. Understanding KMS Key Identifiers

AWS KMS supports multiple identifiers for locating KMS keys.

### Key ID

Example:

```text
1234abcd-12ab-34cd-56ef-1234567890ab
```

The key ID uniquely identifies a KMS key within AWS KMS.

### Key ARN

Example:

```text
arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab
```

A key ARN includes:

- AWS partition.
- AWS service.
- AWS Region.
- AWS account ID.
- KMS key ID.

### Alias Name

Example:

```text
alias/kms-lab05-app-key
```

An alias is a friendly identifier associated with a KMS key.

### Alias ARN

Example:

```text
arn:aws:kms:us-east-1:123456789012:alias/kms-lab05-app-key
```

### Identifier Comparison

| Identifier | Contains Region | Contains Account ID |
|---|---|---|
| Key ID | No | No |
| Key ARN | Yes | Yes |
| Alias name | No | No |
| Alias ARN | Yes | Yes |

### Production Recommendation

Prefer explicit, verified resource references when configuring security-sensitive applications.

In multi-account environments, full ARNs help identify the intended account and Region.

---

## 07. Understanding KMS Aliases

A KMS alias is a separate AWS resource that provides a friendly reference to a KMS key.

### Example

```text
Application
     |
     v
alias/kms-lab05-app-key
     |
     v
TargetKeyId
     |
     v
Customer-Managed KMS Key
```

### Important Alias Properties

- Aliases are Region-specific.
- Alias names are case-sensitive.
- Alias names must begin with `alias/`.
- A KMS key can have multiple aliases.
- An alias references a KMS key.
- An alias can be updated to target another compatible KMS key.
- Aliases are separate from KMS keys.

### Example Alias Lookup

```bash
aws kms list-aliases \
  --region us-east-1
```

### Production Problem

An application may continue using an alias name that has been removed or accidentally changed.

### Security Lesson

Always verify both the alias name and the key ID to which it points.

---

## 08. Understanding KMS Regional Behavior

AWS KMS is a regional service.

A customer-managed KMS key created in `us-east-1` does not automatically become available in `us-west-2`.

### Example

```text
us-east-1
    |
    v
alias/kms-lab05-app-key
    |
    v
Primary Lab KMS Key
```

Incorrect request:

```text
Application Region: us-west-2
           |
           v
Search for Same Alias
           |
           X
Alias Not Found
```

### Important

A single-Region KMS key cannot be moved simply by changing the AWS CLI Region.

Aliases with the same name can exist independently in multiple AWS Regions.

The alias in each Region may reference a different KMS key.

### Multi-Region Keys

AWS KMS also supports multi-Region keys, but those require explicit configuration and are outside this lab's scope.

This lab uses a normal single-Region customer-managed key.

---

## 09. Prerequisites and Safety

### Required Environment

- AWS sandbox account.
- WSL2 Ubuntu.
- AWS CLI v2.
- Bash.
- jq.
- Authorized AWS credentials.

### Relevant AWS Operations

```text
sts:GetCallerIdentity
sts:AssumeRole

kms:CreateKey
kms:CreateAlias
kms:DescribeKey
kms:ListKeys
kms:ListAliases
kms:Encrypt
kms:Decrypt
kms:ListResourceTags
kms:DeleteAlias
kms:ScheduleKeyDeletion

iam:CreateRole
iam:GetRole
iam:PutRolePolicy
iam:GetRolePolicy
iam:DeleteRolePolicy
iam:DeleteRole
iam:ListRoleTags

cloudtrail:LookupEvents
```

These are relevant API operations, not a complete IAM policy.

### Safety Rules

1. Use a sandbox AWS account.
2. Create a dedicated customer-managed KMS key.
3. Never modify a production key.
4. Never overwrite an unrelated alias.
5. Never expand IAM permissions just to bypass a lookup error.
6. Use fabricated plaintext.
7. Keep temporary credentials private.
8. Verify account and Region before troubleshooting.
9. Verify resource ownership before cleanup.
10. Never schedule deletion of a key protecting required data.

### Cost Warning

Customer-managed AWS KMS keys can incur charges.

AWS requires a mandatory waiting period before permanent KMS key deletion.

---

## 10. Prepare WSL2 Ubuntu

### Step 1 — Open Repository

```bash
cd ~/aws-kms-troubleshooting-labs
```

### Step 2 — Create Lab Directory

```bash
mkdir -p 05-kms-key-not-found

cd 05-kms-key-not-found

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

Install if necessary:

```bash
sudo apt update

sudo apt install -y jq
```

### Step 5 — Verify AWS Identity

```bash
aws sts get-caller-identity
```

### Step 6 — Configure Region

```bash
export AWS_REGION="us-east-1"

export AWS_DEFAULT_REGION="$AWS_REGION"

export WRONG_REGION="us-west-2"

export AWS_PAGER=""
```

### Step 7 — Retrieve Account ID

```bash
export ACCOUNT_ID=$(aws sts get-caller-identity \
  --query Account \
  --output text)
```

### Step 8 — Verify Environment

```bash
echo "Account: $ACCOUNT_ID"

echo "Region: $AWS_REGION"

echo "Wrong Region: $WRONG_REGION"
```

Confirm that the account is an authorized lab environment.

---

## 11. Configure Lab Variables

### Step 1 — Define Key Aliases

```bash
export KEY_ALIAS="alias/kms-lab05-app-key"

export INVALID_ALIAS="alias/kms-lab05-missing-key"
```

### Step 2 — Define IAM Resources

```bash
export ROLE_NAME="kms-lab05-app-role"

export POLICY_NAME="KMSLab05AppPolicy"

export ROLE_ARN="arn:aws:iam::$ACCOUNT_ID:role/$ROLE_NAME"
```

### Step 3 — Define Project Tag

```bash
export PROJECT_TAG="KMS-Troubleshooting-Lab05"
```

### Step 4 — Define Invalid Key ID

```bash
export INVALID_KEY_ID="00000000-0000-4000-8000-000000000000"
```

### Step 5 — Verify Variables

```bash
echo "$KEY_ALIAS"

echo "$INVALID_ALIAS"

echo "$ROLE_NAME"

echo "$ROLE_ARN"

echo "$INVALID_KEY_ID"
```

### Step 6 — Create `.gitignore`

```bash
cat > .gitignore <<'EOF'
# Private evidence
evidence/

# Generated configuration
role-trust.json
app-policy.json
lab05-resources.env

# Local test data
plaintext.txt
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

### Result

Temporary credentials, generated policies, test data, and private troubleshooting evidence are excluded from Git.

---

## 12. Verify Resources Do Not Already Exist

### Step 1 — Check Existing KMS Alias

```bash
aws kms describe-key \
  --key-id "$KEY_ALIAS" \
  --region "$AWS_REGION"
```

### Step 2 — Check Application Role

```bash
aws iam get-role \
  --role-name "$ROLE_NAME"
```

### Step 3 — Check Missing Alias

```bash
aws kms describe-key \
  --key-id "$INVALID_ALIAS" \
  --region "$AWS_REGION"
```

### Expected Results

All three lookups should indicate absent resources in a fresh sandbox.

If the resources already exist, verify ownership before continuing.

The intentionally missing alias must remain absent for Fault 2.

---

## 13. Create Customer-Managed KMS Key

### Step 1 — Create Symmetric Key

```bash
aws kms create-key \
  --description "Lab 05 - KMS Key Not Found Troubleshooting" \
  --key-spec SYMMETRIC_DEFAULT \
  --key-usage ENCRYPT_DECRYPT \
  --tags "TagKey=Project,TagValue=$PROJECT_TAG" \
  --region "$AWS_REGION" \
  > evidence/key-created.json
```

### Step 2 — Extract Key ID

```bash
export KEY_ID=$(jq -r \
  '.KeyMetadata.KeyId' \
  evidence/key-created.json)
```

### Step 3 — Extract Key ARN

```bash
export KEY_ARN=$(jq -r \
  '.KeyMetadata.Arn' \
  evidence/key-created.json)
```

### Step 4 — Verify Key Identifiers

```bash
echo "$KEY_ID"

echo "$KEY_ARN"
```

### Step 5 — Create KMS Alias

```bash
aws kms create-alias \
  --alias-name "$KEY_ALIAS" \
  --target-key-id "$KEY_ID" \
  --region "$AWS_REGION"
```

### Step 6 — Describe Key

```bash
aws kms describe-key \
  --key-id "$KEY_ARN" \
  --region "$AWS_REGION" \
  > evidence/key-baseline.json
```

### Step 7 — Inspect Metadata

```bash
jq '{
  KeyId: .KeyMetadata.KeyId,
  Arn: .KeyMetadata.Arn,
  KeyState: .KeyMetadata.KeyState,
  KeyUsage: .KeyMetadata.KeyUsage,
  KeySpec: .KeyMetadata.KeySpec
}' evidence/key-baseline.json
```

### Step 8 — Verify Key Is Enabled

```bash
jq -e '
  .KeyMetadata.KeyState == "Enabled"
  and .KeyMetadata.KeyUsage == "ENCRYPT_DECRYPT"
' evidence/key-baseline.json
```

Expected:

```text
true
```

### Step 9 — Verify Alias Mapping

```bash
aws kms list-aliases \
  --region "$AWS_REGION" \
  > evidence/alias-baseline.json
```

```bash
jq --arg alias "$KEY_ALIAS" '
  .Aliases[]
  | select(.AliasName == $alias)
' evidence/alias-baseline.json
```

Verify that the returned `TargetKeyId` matches the new key ID.

### Result

The customer-managed KMS key exists, is enabled, and has a valid alias in `us-east-1`.

---

## 14. Create Application IAM Role

### Step 1 — Generate Trust Policy

```bash
jq -n \
  --arg account "$ACCOUNT_ID" \
  '{
    Version: "2012-10-17",
    Statement: [
      {
        Effect: "Allow",
        Principal: {
          AWS: ("arn:aws:iam::" + $account + ":root")
        },
        Action: "sts:AssumeRole"
      }
    ]
  }' > role-trust.json
```

This simplified trust policy is appropriate only for the isolated same-account lab.

The setup identity must also have permission to assume the role.

Production policies should trust the specific application principal.

### Step 2 — Create IAM Role

```bash
aws iam create-role \
  --role-name "$ROLE_NAME" \
  --assume-role-policy-document file://role-trust.json \
  --tags "Key=Project,Value=$PROJECT_TAG" \
  > evidence/role-created.json
```

### Step 3 — Generate Application IAM Policy

```bash
jq -n \
  --arg key "$KEY_ARN" \
  '{
    Version: "2012-10-17",
    Statement: [
      {
        Sid: "AllowLab05Encryption",
        Effect: "Allow",
        Action: [
          "kms:Encrypt",
          "kms:Decrypt",
          "kms:DescribeKey"
        ],
        Resource: $key
      }
    ]
  }' > app-policy.json
```

### Step 4 — Attach IAM Policy

```bash
aws iam put-role-policy \
  --role-name "$ROLE_NAME" \
  --policy-name "$POLICY_NAME" \
  --policy-document file://app-policy.json
```

### Step 5 — Retrieve IAM Policy

```bash
aws iam get-role-policy \
  --role-name "$ROLE_NAME" \
  --policy-name "$POLICY_NAME" \
  > evidence/iam-policy-baseline.json
```

### Step 6 — Verify Permissions

```bash
jq -e \
  --arg key "$KEY_ARN" '
  any(.PolicyDocument.Statement[];
    .Effect == "Allow"
    and .Resource == $key
    and (.Action | index("kms:Encrypt"))
    and (.Action | index("kms:Decrypt"))
  )
' evidence/iam-policy-baseline.json
```

Expected:

```text
true
```

### Result

The application role has cryptographic permissions scoped to the intended KMS key.

The policy is not broadened during the fault injections.

---

## 15. Assume Application Role

### Step 1 — Assume Role

```bash
aws sts assume-role \
  --role-arn "$ROLE_ARN" \
  --role-session-name KMSLab05Session \
  --duration-seconds 3600 \
  > evidence/assumed-role.json
```

Allow IAM changes to propagate if necessary.

### Step 2 — Define Application AWS CLI Function

```bash
app_aws() (
  export AWS_ACCESS_KEY_ID=$(
    jq -r '.Credentials.AccessKeyId' \
      evidence/assumed-role.json
  )

  export AWS_SECRET_ACCESS_KEY=$(
    jq -r '.Credentials.SecretAccessKey' \
      evidence/assumed-role.json
  )

  export AWS_SESSION_TOKEN=$(
    jq -r '.Credentials.SessionToken' \
      evidence/assumed-role.json
  )

  unset AWS_PROFILE

  aws "$@"
)
```

### Step 3 — Verify Application Identity

```bash
app_aws sts get-caller-identity \
  > evidence/application-identity.json
```

### Step 4 — Inspect Identity

```bash
jq -r '.Arn' \
  evidence/application-identity.json
```

Expected ARN format:

```text
arn:aws:sts::ACCOUNT_ID:assumed-role/kms-lab05-app-role/KMSLab05Session
```

### Security Note

The assumed-role credentials are saved inside the Git-ignored evidence directory.

Never publish the temporary credentials.

If the session expires, assume the role again.

---

## 16. Establish Healthy Baseline — ORD-5001

### Step 1 — Create Test Plaintext

```bash
cat > plaintext.txt <<'EOF'
Order ID: ORD-5001
Application: OrderService
Environment: KMS-Lab05
Status: BASELINE
EOF
```

### Step 2 — Encrypt Using Valid Alias

```bash
app_aws kms encrypt \
  --key-id "$KEY_ALIAS" \
  --plaintext fileb://plaintext.txt \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  > evidence/baseline-encrypt.json
```

### Step 3 — Verify Encryption

```bash
jq -e '
  .CiphertextBlob != null
  and .KeyId != null
' evidence/baseline-encrypt.json
```

Expected:

```text
true
```

### Step 4 — Verify Resolved Key ARN

```bash
jq -r '.KeyId' \
  evidence/baseline-encrypt.json
```

Expected: the ARN stored in `$KEY_ARN`.

### Step 5 — Decode Ciphertext

```bash
jq -r '.CiphertextBlob' \
  evidence/baseline-encrypt.json |
base64 --decode > ciphertext.bin
```

### Step 6 — Decrypt Ciphertext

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

### Step 7 — Compare Plaintext

```bash
cmp -s plaintext.txt decrypted.txt \
  && echo "BASELINE PASSED"
```

Expected:

```text
BASELINE PASSED
```

### Baseline Verification Matrix

| Component | Expected |
|---|---|
| KMS key | Enabled |
| IAM role | Assumable |
| IAM policy | Correct |
| Key alias | Exists |
| Alias target | Correct |
| Region | us-east-1 |
| Encryption | Successful |
| Decryption | Successful |
| Plaintext comparison | Matched |

**Do not inject faults until the healthy baseline succeeds.**

---

## 17. Fault Injection 1 — Incorrect KMS Key ID

### Objective

Simulate an application deployment that replaces the correct KMS key ID with a nonexistent key ID.

### Step 1 — Configure Invalid ID

```bash
export INVALID_KEY_ID="00000000-0000-4000-8000-000000000000"

export APP_KMS_KEY_ID="$INVALID_KEY_ID"
```

### Step 2 — Record Incident Timestamp

```bash
date -u '+%Y-%m-%dT%H:%M:%SZ' \
  > evidence/fault1-start.txt
```

### Step 3 — Attempt DescribeKey

Run using the authorized setup identity:

```bash
aws kms describe-key \
  --key-id "$APP_KMS_KEY_ID" \
  --region "$AWS_REGION" \
  > evidence/fault1-describe.json \
  2> evidence/fault1-describe-error.txt
```

### Step 4 — Inspect Error

```bash
cat evidence/fault1-describe-error.txt
```

Expected classification:

```text
NotFoundException
```

### Step 5 — Verify Failure

```bash
grep -q "NotFoundException" \
  evidence/fault1-describe-error.txt \
  && echo "INVALID KEY ID REPRODUCED"
```

### Step 6 — Attempt Application Encryption

```bash
app_aws kms encrypt \
  --key-id "$APP_KMS_KEY_ID" \
  --plaintext fileb://plaintext.txt \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  > evidence/fault1-encrypt.json \
  2> evidence/fault1-encrypt-error.txt
```

### Step 7 — Inspect Application Error

```bash
cat evidence/fault1-encrypt-error.txt
```

### Important Observation

The setup identity's `DescribeKey` request establishes that the key ID does not resolve.

The application role's request may return `NotFoundException` or a different authorization-related error depending on the request context.

Record the actual error instead of assuming its wording.

### Fault Architecture

```text
Application
     |
     v
Incorrect Key ID
     |
     v
AWS KMS Key Lookup
     |
     X
Key Not Found
```

---

## 18. Investigate and Remediate Incorrect Key ID

### Step 1 — Inspect Application Configuration

```bash
echo "$APP_KMS_KEY_ID"
```

### Step 2 — Describe Original Key

```bash
aws kms describe-key \
  --key-id "$KEY_ID" \
  --region "$AWS_REGION" \
  > evidence/fault1-real-key.json
```

### Step 3 — Verify Original Key Exists

```bash
jq -e '
  .KeyMetadata.KeyState == "Enabled"
' evidence/fault1-real-key.json
```

Expected:

```text
true
```

### Step 4 — List KMS Keys

```bash
aws kms list-keys \
  --region "$AWS_REGION" \
  > evidence/fault1-key-list.json
```

### Step 5 — Locate Original Key

```bash
jq --arg key "$KEY_ID" '
  .Keys[]
  | select(.KeyId == $key)
' evidence/fault1-key-list.json
```

Expected: original key ID and ARN.

### Step 6 — Confirm Invalid Key Is Missing

```bash
jq -e \
  --arg key "$INVALID_KEY_ID" '
  [.Keys[] | select(.KeyId == $key)]
  | length == 0
' evidence/fault1-key-list.json
```

Expected:

```text
true
```

The AWS CLI normally handles paginated `ListKeys` results unless pagination has been disabled.

### Step 7 — Compare Identifiers

```bash
echo "Application: $APP_KMS_KEY_ID"

echo "Actual:      $KEY_ID"
```

### Step 8 — Restore Correct ID

```bash
export APP_KMS_KEY_ID="$KEY_ID"
```

### Step 9 — Verify Resource Resolution

```bash
aws kms describe-key \
  --key-id "$APP_KMS_KEY_ID" \
  --region "$AWS_REGION" \
  --query 'KeyMetadata.[KeyId,KeyState]' \
  --output table
```

### Step 10 — Verify Encryption Recovery

```bash
app_aws kms encrypt \
  --key-id "$APP_KMS_KEY_ID" \
  --plaintext fileb://plaintext.txt \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  > evidence/fault1-recovery.json
```

```bash
jq -e '.CiphertextBlob != null' \
  evidence/fault1-recovery.json
```

Expected:

```text
true
```

### Root Cause

The application referenced a nonexistent KMS key ID.

### Remediation

Restore the correct key identifier without modifying the healthy IAM policy.

---

## 19. Fault Injection 2 — Missing KMS Alias

### Objective

Simulate an application referencing an alias that does not exist.

### Step 1 — Configure Missing Alias

```bash
export APP_KMS_ALIAS="$INVALID_ALIAS"
```

### Step 2 — Record Incident Timestamp

```bash
date -u '+%Y-%m-%dT%H:%M:%SZ' \
  > evidence/fault2-start.txt
```

### Step 3 — Attempt DescribeKey

```bash
aws kms describe-key \
  --key-id "$APP_KMS_ALIAS" \
  --region "$AWS_REGION" \
  > evidence/fault2-describe.json \
  2> evidence/fault2-describe-error.txt
```

### Step 4 — Inspect Error

```bash
cat evidence/fault2-describe-error.txt
```

Expected:

```text
NotFoundException
```

### Step 5 — Verify Missing Alias Failure

```bash
grep -q "NotFoundException" \
  evidence/fault2-describe-error.txt \
  && echo "MISSING ALIAS REPRODUCED"
```

### Step 6 — Attempt Encryption

```bash
app_aws kms encrypt \
  --key-id "$APP_KMS_ALIAS" \
  --plaintext fileb://plaintext.txt \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  > evidence/fault2-encrypt.json \
  2> evidence/fault2-encrypt-error.txt
```

### Step 7 — Inspect Application Error

```bash
cat evidence/fault2-encrypt-error.txt
```

The application may receive a not-found or authorization-related error, depending on resource resolution and applicable permissions.

The administrative `DescribeKey` result establishes whether the alias resolves.

### Fault Architecture

```text
Application
     |
     v
alias/kms-lab05-missing-key
     |
     v
AWS KMS Alias Lookup
     |
     X
Alias Does Not Exist
```

---

## 20. Investigate and Remediate Missing Alias

### Step 1 — List KMS Aliases

```bash
aws kms list-aliases \
  --region "$AWS_REGION" \
  > evidence/fault2-alias-list.json
```

### Step 2 — Find Valid Alias

```bash
jq --arg alias "$KEY_ALIAS" '
  .Aliases[]
  | select(.AliasName == $alias)
' evidence/fault2-alias-list.json
```

Expected: the correct alias and target key ID.

### Step 3 — Confirm Invalid Alias Is Missing

```bash
jq -e \
  --arg alias "$INVALID_ALIAS" '
  [.Aliases[] | select(.AliasName == $alias)]
  | length == 0
' evidence/fault2-alias-list.json
```

Expected:

```text
true
```

### Step 4 — Compare Alias Names

```bash
echo "Configured Alias: $APP_KMS_ALIAS"

echo "Actual Alias:     $KEY_ALIAS"
```

### Step 5 — Restore Application Alias

```bash
export APP_KMS_ALIAS="$KEY_ALIAS"
```

### Step 6 — Verify Alias Resolution

```bash
aws kms describe-key \
  --key-id "$APP_KMS_ALIAS" \
  --region "$AWS_REGION" \
  --query 'KeyMetadata.[Arn,KeyState]' \
  --output table
```

### Step 7 — Verify Encryption Recovery

```bash
app_aws kms encrypt \
  --key-id "$APP_KMS_ALIAS" \
  --plaintext fileb://plaintext.txt \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  > evidence/fault2-recovery.json
```

```bash
jq -e '.CiphertextBlob != null' \
  evidence/fault2-recovery.json
```

Expected:

```text
true
```

### Root Cause

The application referenced an alias that was absent in the intended AWS account and Region.

### Production Recommendation

If an alias is genuinely missing, verify its intended target key before recreating it.

Do not create or repoint aliases based solely on an error message.

---

## 21. Fault Injection 3 — Wrong AWS Region

### Objective

Simulate an application making KMS requests in `us-west-2` while the original key exists in `us-east-1`.

### Step 1 — Configure Wrong Region

```bash
export APP_AWS_REGION="$WRONG_REGION"
```

### Step 2 — Verify Current Configuration

```bash
echo "Application Region: $APP_AWS_REGION"

echo "Actual Key Region:  $AWS_REGION"
```

### Step 3 — Record Incident Timestamp

```bash
date -u '+%Y-%m-%dT%H:%M:%SZ' \
  > evidence/fault3-start.txt
```

### Step 4 — Verify Missing Alias in Wrong Region

```bash
aws kms list-aliases \
  --region "$APP_AWS_REGION" \
  > evidence/fault3-wrong-region-aliases.json
```

```bash
jq --arg alias "$KEY_ALIAS" '
  [.Aliases[] | select(.AliasName == $alias)]
' evidence/fault3-wrong-region-aliases.json
```

Expected:

```json
[]
```

If the alias exists in the wrong Region, stop and inspect its target. Do not modify it.

### Step 5 — Attempt DescribeKey in Wrong Region

```bash
aws kms describe-key \
  --key-id "$KEY_ALIAS" \
  --region "$APP_AWS_REGION" \
  > evidence/fault3-describe.json \
  2> evidence/fault3-describe-error.txt
```

### Step 6 — Inspect Error

```bash
cat evidence/fault3-describe-error.txt
```

Expected when the alias is absent:

```text
NotFoundException
```

### Step 7 — Attempt Application Encryption

```bash
app_aws kms encrypt \
  --key-id "$KEY_ALIAS" \
  --plaintext fileb://plaintext.txt \
  --cli-binary-format raw-in-base64-out \
  --region "$APP_AWS_REGION" \
  > evidence/fault3-encrypt.json \
  2> evidence/fault3-encrypt-error.txt
```

### Step 8 — Inspect Application Error

```bash
cat evidence/fault3-encrypt-error.txt
```

### Important

The request is sent to the wrong regional KMS endpoint.

The application role's IAM policy remains scoped to the original key.

The exact application-level failure can depend on regional resource resolution and authorization.

---

## 22. Investigate and Remediate Wrong Region

### Step 1 — Inspect Original Key ARN

```bash
echo "$KEY_ARN"
```

Example structure:

```text
arn:aws:kms:us-east-1:ACCOUNT_ID:key/KEY_ID
```

### Step 2 — Extract Key Region

```bash
KEY_REGION=$(echo "$KEY_ARN" | cut -d: -f4)

echo "$KEY_REGION"
```

Expected:

```text
us-east-1
```

### Step 3 — Verify Key in Correct Region

```bash
aws kms describe-key \
  --key-id "$KEY_ID" \
  --region "$KEY_REGION" \
  > evidence/fault3-correct-region.json
```

### Step 4 — Verify Original Key State

```bash
jq -r '.KeyMetadata.KeyState' \
  evidence/fault3-correct-region.json
```

Expected:

```text
Enabled
```

### Step 5 — Compare Regions

```bash
echo "Configured Region: $APP_AWS_REGION"

echo "Actual Key Region: $KEY_REGION"
```

### Step 6 — Restore Correct Region

```bash
export APP_AWS_REGION="$AWS_REGION"
```

### Step 7 — Verify Alias in Correct Region

```bash
aws kms describe-key \
  --key-id "$KEY_ALIAS" \
  --region "$APP_AWS_REGION" \
  --query 'KeyMetadata.[Arn,KeyState]' \
  --output table
```

### Step 8 — Verify Encryption Recovery

```bash
app_aws kms encrypt \
  --key-id "$KEY_ALIAS" \
  --plaintext fileb://plaintext.txt \
  --cli-binary-format raw-in-base64-out \
  --region "$APP_AWS_REGION" \
  > evidence/fault3-recovery.json
```

```bash
jq -e '.CiphertextBlob != null' \
  evidence/fault3-recovery.json
```

Expected:

```text
true
```

### Root Cause

The application used an AWS Region where its intended alias did not exist.

### Remediation

Restore the correct regional configuration without creating a replacement KMS key.

---

## 23. CloudTrail Investigation and Evidence Collection

### Objective

Investigate KMS requests and correlate the failures with application configuration changes.

### Step 1 — Query Encrypt Events in Primary Region

```bash
aws cloudtrail lookup-events \
  --lookup-attributes \
    AttributeKey=EventName,AttributeValue=Encrypt \
  --max-results 50 \
  --region "$AWS_REGION" \
  > evidence/cloudtrail-encrypt.json
```

### Step 2 — Inspect Primary Region Events

```bash
jq -r '.Events[]?.CloudTrailEvent' \
  evidence/cloudtrail-encrypt.json |
jq -c '{
  eventTime,
  eventSource,
  eventName,
  errorCode,
  errorMessage,
  requestParameters,
  userIdentity
}'
```

### Step 3 — Query Wrong Region Events

```bash
aws cloudtrail lookup-events \
  --lookup-attributes \
    AttributeKey=EventName,AttributeValue=Encrypt \
  --max-results 50 \
  --region "$WRONG_REGION" \
  > evidence/cloudtrail-wrong-region.json
```

### Step 4 — Inspect Wrong Region Events

```bash
jq -r '.Events[]?.CloudTrailEvent' \
  evidence/cloudtrail-wrong-region.json |
jq -c '{
  eventTime,
  eventSource,
  eventName,
  errorCode,
  errorMessage,
  requestParameters
}'
```

### Step 5 — Filter Recorded Errors

```bash
jq -r '.Events[]?.CloudTrailEvent' \
  evidence/cloudtrail-encrypt.json |
jq -c '
  select(.errorCode != null)
  | {
      eventTime,
      errorCode,
      errorMessage,
      requestParameters
    }
'
```

### Important CloudTrail Limitations

- Events can be delayed.
- Available events depend on logging configuration.
- Event lookups may include unrelated AWS activity.
- CloudTrail KMS events can be excluded from configured trails.
- Check both the primary and incorrect Regions.
- A missing event does not prove that the request never occurred.

### Evidence Matrix

| Evidence | Purpose |
|---|---|
| `key-created.json` | Original key identity |
| `key-baseline.json` | Healthy key metadata |
| `alias-baseline.json` | Original alias mapping |
| `iam-policy-baseline.json` | Correct application permissions |
| `application-identity.json` | Assumed-role identity |
| `baseline-encrypt.json` | Successful baseline |
| `fault1-describe-error.txt` | Invalid key ID |
| `fault1-key-list.json` | Key listing |
| `fault2-describe-error.txt` | Missing alias |
| `fault2-alias-list.json` | Alias listing |
| `fault3-describe-error.txt` | Wrong Region |
| `fault3-wrong-region-aliases.json` | Regional alias evidence |
| `cloudtrail-encrypt.json` | Primary Region audit |
| `cloudtrail-wrong-region.json` | Wrong Region audit |

### Production Lesson

CloudTrail supports incident investigation, but key metadata and configuration comparisons are often the fastest way to identify resource-reference errors.

---

## 24. Root Cause Analysis — Five Whys

### Incident Summary

| Scenario | Root Cause | Primary Evidence | Remediation |
|---|---|---|---|
| Fault 1 | Incorrect key ID | DescribeKey, ListKeys | Restore key ID |
| Fault 2 | Nonexistent alias | DescribeKey, ListAliases | Restore alias |
| Fault 3 | Incorrect Region | Key ARN, regional alias lookup | Restore Region |

### Five Whys — Incorrect Key ID

**Why 1 — Why did the key lookup fail?**

The application referenced a nonexistent KMS key ID.

**Why 2 — Why could AWS KMS not resolve the key?**

The requested identifier did not match an existing key.

**Why 3 — Why was an incorrect key ID supplied?**

The simulated application deployment introduced an incorrect configuration value.

**Why 4 — Why was the error not prevented earlier?**

The configuration was not verified against the intended AWS resource before use.

**Why 5 — How can it be prevented?**

Validate KMS identifiers, use reviewed infrastructure configuration, and run deployment smoke tests.

### Five Whys — Missing Alias

**Why 1 — Why did alias resolution fail?**

The alias did not exist.

**Why 2 — Why was the application using that alias?**

An incorrect alias name was configured.

**Why 3 — Why did the configuration differ from the deployed resource?**

The application configuration was not synchronized with the key alias.

**Why 4 — Why did IAM permissions not solve the problem?**

Authorization does not create a missing resource.

**Why 5 — How can it be prevented?**

Manage aliases through infrastructure as code and validate their target keys.

### Five Whys — Wrong Region

**Why 1 — Why could the application not locate the alias?**

The request was sent to the wrong AWS Region.

**Why 2 — Why was the alias missing there?**

The alias was created only in the original Region.

**Why 3 — Why did the application use another Region?**

The simulated deployment changed the regional configuration.

**Why 4 — Why did the key ARN not automatically solve the problem?**

The application continued using an alias name with an incorrect regional endpoint.

**Why 5 — How can it be prevented?**

Validate Region settings, resource ARNs, and alias mappings before deployment.

### Root Cause Diagram

```text
Application Configuration Changed
              |
      +-------+-------+
      |       |       |
      v       v       v
 Invalid   Missing   Wrong
 Key ID    Alias     Region
      |       |       |
      +-------+-------+
              |
              v
    KMS Resource Lookup Fails
              |
              v
      NotFoundException
              |
              v
     Application Encryption Fails
```

### Root Cause Conclusion

The original KMS key remained healthy.

The failures were caused by incorrect resource references and regional configuration, not a change to the original key's IAM authorization or operational state.

---

## 25. Remediation and Final Recovery — ORD-5005

### Step 1 — Restore Application Configuration

```bash
export APP_KMS_KEY_ID="$KEY_ID"

export APP_KMS_ALIAS="$KEY_ALIAS"

export APP_AWS_REGION="$AWS_REGION"
```

### Step 2 — Verify AWS Account

```bash
aws sts get-caller-identity \
  > evidence/recovery-identity.json
```

### Step 3 — Verify Original KMS Key

```bash
aws kms describe-key \
  --key-id "$KEY_ID" \
  --region "$APP_AWS_REGION" \
  > evidence/recovery-key.json
```

### Step 4 — Verify Key Is Enabled

```bash
jq -e '
  .KeyMetadata.KeyState == "Enabled"
' evidence/recovery-key.json
```

Expected:

```text
true
```

### Step 5 — Verify Alias Mapping

```bash
aws kms describe-key \
  --key-id "$APP_KMS_ALIAS" \
  --region "$APP_AWS_REGION" \
  --query 'KeyMetadata.[Arn,KeyState]' \
  --output table
```

### Step 6 — Create Recovery Plaintext

```bash
cat > plaintext.txt <<'EOF'
Order ID: ORD-5005
Application: OrderService
Environment: KMS-Lab05
Status: RECOVERY
EOF
```

### Step 7 — Encrypt Using Correct Alias

```bash
app_aws kms encrypt \
  --key-id "$APP_KMS_ALIAS" \
  --plaintext fileb://plaintext.txt \
  --cli-binary-format raw-in-base64-out \
  --region "$APP_AWS_REGION" \
  > evidence/recovery-encrypt.json
```

### Step 8 — Verify Resolved Key ARN

```bash
jq -e --arg key "$KEY_ARN" '
  .KeyId == $key
  and .CiphertextBlob != null
' evidence/recovery-encrypt.json
```

Expected:

```text
true
```

### Step 9 — Decode Ciphertext

```bash
jq -r '.CiphertextBlob' \
  evidence/recovery-encrypt.json |
base64 --decode > ciphertext.bin
```

### Step 10 — Decrypt

```bash
app_aws kms decrypt \
  --ciphertext-blob fileb://ciphertext.bin \
  --key-id "$KEY_ARN" \
  --cli-binary-format raw-in-base64-out \
  --region "$APP_AWS_REGION" \
  --query Plaintext \
  --output text |
base64 --decode > decrypted.txt
```

### Step 11 — Verify Recovered Data

```bash
cmp -s plaintext.txt decrypted.txt \
  && echo "RECOVERY SUCCESSFUL"
```

Expected:

```text
RECOVERY SUCCESSFUL
```

### Step 12 — Save Recovery Timestamp

```bash
date -u '+%Y-%m-%dT%H:%M:%SZ' \
  > evidence/recovery-completed.txt
```

### Final Verification Matrix

| Component | Baseline | Fault | Recovery |
|---|---|---|---|
| KMS key | Enabled | Enabled | Enabled |
| IAM policy | Correct | Unchanged | Correct |
| Key policy | Correct | Unchanged | Correct |
| Key ID | Correct | Invalid in Fault 1 | Correct |
| Alias | Exists | Missing in Fault 2 | Correct |
| Region | us-east-1 | us-west-2 in Fault 3 | us-east-1 |
| Encryption | Successful | Failed for injected references | Successful |
| Decryption | Successful | Not required | Successful |
| Order | ORD-5001 | ORD-5002–5004 | ORD-5005 |

### Recovery Conclusion

The application can successfully encrypt and decrypt after the correct KMS key reference and Region are restored.

---

## 26. Additional Production Troubleshooting Scenarios

### Scenario A — Wrong AWS Account

An application runs in Account B while the intended KMS key is in Account A.

**Investigation:** Verify caller identity, key ARN, and cross-account permissions.

### Scenario B — Deleted KMS Key

The application references a key that has been permanently deleted.

**Investigation:** Review resource history and key lifecycle records.

### Scenario C — Disabled Key

The key exists, but cryptographic operations fail because it is disabled.

**Investigation:**

```bash
aws kms describe-key \
  --key-id "$KEY_ID" \
  --query KeyMetadata.KeyState \
  --output text
```

### Scenario D — Alias Points to Wrong Key

The configured alias exists but references an unintended target.

**Investigation:** Check `ListAliases` and compare `TargetKeyId` with the expected key ID.

### Scenario E — Wrong Key Policy

The key exists, but the application lacks the required authorization.

**Investigation:** Examine the caller's IAM permissions and key policy.

### Scenario F — Key Pending Deletion

A key remains identifiable but cannot perform normal cryptographic operations.

**Investigation:** Inspect `KeyState` and `DeletionDate`.

### Error Comparison

| Error | Typical Investigation |
|---|---|
| `NotFoundException` | Key ID, alias, account, Region |
| `AccessDeniedException` | IAM policy, key policy, grants, restrictions |
| `DisabledException` | Key state |
| `IncorrectKeyException` | Wrong key for ciphertext |
| `InvalidCiphertextException` | Ciphertext integrity and encryption context |
| `KMSInvalidStateException` | Incompatible KMS key state |

### General Troubleshooting Workflow

```text
AWS KMS Request Failed
         |
         v
Identify Error Code
         |
         v
Verify AWS Account
         |
         v
Verify AWS Region
         |
         v
Inspect Configured Key Reference
         |
         v
DescribeKey
         |
         v
ListKeys / ListAliases
         |
         v
Inspect IAM Permissions
         |
         v
Review CloudTrail
         |
         v
Restore Correct Configuration
         |
         v
Verify Encryption and Decryption
```

---

## 27. Cloud Security Engineering and Prevention

### Least-Privilege Authorization

Do not grant unrestricted KMS permissions in response to a missing key error.

The problem may be an incorrect reference rather than a permission issue.

### Application Configuration Management

Store KMS key ARNs and Region settings in controlled configuration.

Use approved changes for production deployments.

### Infrastructure as Code

Terraform or CloudFormation can create the KMS key and expose its verified ARN to dependent application infrastructure.

### Alias Governance

Document which application owns each alias and which KMS key it should reference.

### Regional Awareness

Validate AWS Region settings in multi-Region and multi-account environments.

### CloudTrail Auditing

Investigate application KMS requests, alias changes, and key management operations.

### Deployment Testing

Run encryption and decryption smoke tests after configuration changes.

### Security Monitoring Matrix

| Control | Purpose |
|---|---|
| IAM least privilege | Limit application KMS access |
| Key ARN validation | Prevent incorrect key references |
| Alias inventory | Detect missing or changed aliases |
| Region validation | Prevent wrong endpoint usage |
| Infrastructure as Code | Reduce configuration drift |
| CloudTrail | Support incident investigation |
| Deployment smoke tests | Detect broken encryption |
| Change review | Reduce accidental outages |

### Production Lesson

Do not assume an encryption error requires changing IAM permissions.

Verify the intended resource before making authorization changes.

---

## 28. Cost Management and Comprehensive Cleanup

### Cost Considerations

| Resource | Potential Cost |
|---|---|
| Customer-managed KMS key | Key-related charges |
| KMS Encrypt operations | API request charges |
| KMS Decrypt operations | API request charges |
| CloudTrail | Applicable logging/storage charges |
| IAM role | No separate IAM role charge |

### Step 1 — Save Resource Variables

```bash
cat > lab05-resources.env <<EOF
export AWS_REGION="$AWS_REGION"
export AWS_DEFAULT_REGION="$AWS_REGION"
export ACCOUNT_ID="$ACCOUNT_ID"
export KEY_ID="$KEY_ID"
export KEY_ARN="$KEY_ARN"
export KEY_ALIAS="$KEY_ALIAS"
export ROLE_NAME="$ROLE_NAME"
export ROLE_ARN="$ROLE_ARN"
export POLICY_NAME="$POLICY_NAME"
export PROJECT_TAG="$PROJECT_TAG"
EOF

chmod 600 lab05-resources.env
```

Restore in a new shell:

```bash
source lab05-resources.env
```

### Step 2 — Verify KMS Key Ownership

```bash
aws kms list-resource-tags \
  --key-id "$KEY_ID" \
  --region "$AWS_REGION"
```

### Step 3 — Verify IAM Role Ownership

```bash
aws iam list-role-tags \
  --role-name "$ROLE_NAME"
```

Confirm the project tag:

```text
KMS-Troubleshooting-Lab05
```

### Step 4 — Delete IAM Inline Policy

```bash
aws iam delete-role-policy \
  --role-name "$ROLE_NAME" \
  --policy-name "$POLICY_NAME"
```

### Step 5 — Delete Application Role

```bash
aws iam delete-role \
  --role-name "$ROLE_NAME"
```

### Step 6 — Delete Valid KMS Alias

```bash
aws kms delete-alias \
  --alias-name "$KEY_ALIAS" \
  --region "$AWS_REGION"
```

The invalid alias was never created.

No cleanup is needed for that alias.

### Step 7 — Schedule Disposable KMS Key Deletion

**Only proceed after confirming that the key protects no data that must be retained.**

```bash
aws kms schedule-key-deletion \
  --key-id "$KEY_ID" \
  --pending-window-in-days 7 \
  --region "$AWS_REGION" \
  > evidence/key-deletion-scheduled.json
```

### Step 8 — Verify Pending Deletion

```bash
aws kms describe-key \
  --key-id "$KEY_ID" \
  --region "$AWS_REGION" \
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

### Key Deletion Warning

AWS requires a waiting period of 7–30 days before permanently deleting a customer-managed KMS key.

Scheduling deletion does not immediately delete the key.

If the key protects required data, do not schedule deletion.

### Step 9 — Remove Local Test Data

```bash
rm -f plaintext.txt

rm -f decrypted.txt

rm -f ciphertext.bin

rm -f evidence/assumed-role.json
```

### Step 10 — Verify IAM Role Deletion

```bash
aws iam get-role \
  --role-name "$ROLE_NAME"
```

Expected: resource-not-found response.

### Step 11 — Verify Alias Deletion

```bash
aws kms list-aliases \
  --region "$AWS_REGION" \
  --query "Aliases[?AliasName=='$KEY_ALIAS']"
```

Expected:

```json
[]
```

### Cleanup Verification Matrix

| Resource | Expected State |
|---|---|
| IAM application role | Deleted |
| Inline IAM policy | Deleted |
| Valid KMS alias | Deleted |
| Invalid KMS alias | Never created |
| Customer-managed KMS key | PendingDeletion |
| Temporary credentials file | Deleted |
| Local plaintext | Deleted |
| Local ciphertext | Deleted |
| Decrypted data | Deleted |
| Private sanitized evidence | Retained if required |

---

## 29. Interview Preparation — Questions and Answers

### Q1. What does NotFoundException mean in AWS KMS?

It indicates that AWS KMS cannot locate or resolve the requested resource in the applicable request context.

### Q2. Can a KMS key exist while the application receives NotFound?

Yes. The application might reference the wrong key identifier, alias, account, or Region.

### Q3. What is a KMS key ID?

An identifier assigned to a KMS key.

### Q4. What is a KMS key ARN?

A complete AWS resource identifier containing the partition, service, Region, account, and key ID.

### Q5. What is a KMS alias?

A friendly resource name associated with a KMS key.

### Q6. How do you inspect a KMS key?

Use `aws kms describe-key`.

### Q7. How do you list KMS keys?

Use `aws kms list-keys`.

### Q8. How do you list KMS aliases?

Use `aws kms list-aliases`.

### Q9. Can the same alias name exist in multiple Regions?

Yes. Each regional alias is a separate resource.

### Q10. Can aliases with the same name point to different keys?

Yes. Alias mappings are independent by Region.

### Q11. What happens when an application references a nonexistent alias?

The key lookup fails, and an operation using that reference may return NotFound or another relevant error.

### Q12. Why is checking the AWS Region important?

KMS keys and aliases must be resolved in the correct regional context.

### Q13. Does changing the CLI Region move a KMS key?

No. A single-Region key does not move automatically.

### Q14. What is the difference between NotFoundException and AccessDeniedException?

NotFound indicates a resource lookup or resolution problem. AccessDenied indicates insufficient authorization.

### Q15. Can an incorrect key ARN cause errors?

Yes. A wrong key ARN can reference an unintended account, Region, or key.

### Q16. Why should you verify the current AWS principal?

To confirm the AWS account and identity making the request.

### Q17. What is the purpose of STS GetCallerIdentity?

It identifies the AWS account and caller associated with the current credentials.

### Q18. Why should IAM permissions not be broadened immediately?

The actual issue may be an incorrect resource identifier rather than missing authorization.

### Q19. How can CloudTrail help?

It can provide audit evidence of supported KMS API activity and associated errors.

### Q20. How does Terraform help prevent this incident?

Terraform can manage KMS key and alias creation while providing verified resource identifiers to dependent infrastructure.

### Q21. What happens if an alias is deleted?

Requests using that alias may fail even when the underlying KMS key still exists.

### Q22. What happens if an alias points to another key?

The application may use an unintended KMS key, potentially causing security or cryptographic failures.

### Q23. Can a key be enabled but not found by an application?

Yes. An enabled key may still be referenced incorrectly.

### Q24. What is the safest remediation for a missing key error?

Verify the intended key, account, Region, and alias mapping before changing application configuration or permissions.

### Q25. How would you explain this lab in an interview?

I created an AWS KMS environment with a customer-managed symmetric key and a dedicated IAM application role.

I configured encryption and decryption permissions and established a successful baseline using the correct KMS alias.

Then I simulated three application configuration failures.

First, I configured a nonexistent KMS key ID and investigated the failure using DescribeKey and ListKeys.

Second, I configured a missing alias and used ListAliases to compare the invalid reference with the actual alias.

Third, I changed the application Region from us-east-1 to us-west-2 while leaving the KMS key in its original Region.

I investigated the key ARN, regional alias mappings, application IAM permissions, and available CloudTrail events.

After identifying the configuration problem in each scenario, I restored the correct key ID, alias, and Region.

Finally, I verified successful encryption and decryption and cleaned up the temporary AWS resources.

This demonstrated hands-on experience with AWS KMS troubleshooting, application configuration management, IAM authorization, regional resource identification, and cloud security incident analysis.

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
│   ├── README.md
│   ├── .gitignore
│   ├── role-trust.json
│   ├── app-policy.json
│   ├── lab05-resources.env
│   ├── plaintext.txt
│   ├── decrypted.txt
│   ├── ciphertext.bin
│   │
│   └── evidence/
│       ├── key-created.json
│       ├── key-baseline.json
│       ├── alias-baseline.json
│       ├── role-created.json
│       ├── iam-policy-baseline.json
│       ├── assumed-role.json
│       ├── application-identity.json
│       ├── baseline-encrypt.json
│       ├── fault1-start.txt
│       ├── fault1-describe-error.txt
│       ├── fault1-encrypt-error.txt
│       ├── fault1-key-list.json
│       ├── fault1-real-key.json
│       ├── fault1-recovery.json
│       ├── fault2-start.txt
│       ├── fault2-describe-error.txt
│       ├── fault2-encrypt-error.txt
│       ├── fault2-alias-list.json
│       ├── fault2-recovery.json
│       ├── fault3-start.txt
│       ├── fault3-describe-error.txt
│       ├── fault3-encrypt-error.txt
│       ├── fault3-wrong-region-aliases.json
│       ├── fault3-correct-region.json
│       ├── fault3-recovery.json
│       ├── cloudtrail-encrypt.json
│       ├── cloudtrail-wrong-region.json
│       ├── recovery-identity.json
│       ├── recovery-key.json
│       ├── recovery-encrypt.json
│       ├── recovery-completed.txt
│       ├── key-deletion-scheduled.json
│       └── key-pending-deletion.json
│
├── 06-s3-sse-kms-permission-failure/
│   └── README.md
│
├── 07-cross-account-kms-access/
│   └── README.md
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

### Recommended Public GitHub Folder

```text
05-kms-key-not-found/
├── README.md
└── .gitignore
```

Generated IAM policies, temporary credentials, local plaintext, ciphertext, and private incident evidence are excluded from Git.

The README provides all commands required to reproduce the troubleshooting scenarios.

### Skills Demonstrated

- AWS Key Management Service.
- Customer-managed symmetric keys.
- KMS key IDs.
- KMS key ARNs.
- KMS alias names and ARNs.
- Regional resource resolution.
- AWS account identification.
- IAM application roles.
- IAM identity-based policies.
- AWS STS temporary credentials.
- AWS CLI v2.
- WSL2 Ubuntu.
- Linux Bash.
- jq JSON analysis.
- `kms:DescribeKey`.
- `kms:ListKeys`.
- `kms:ListAliases`.
- `kms:Encrypt`.
- `kms:Decrypt`.
- `NotFoundException`.
- Application configuration troubleshooting.
- Controlled fault injection.
- CloudTrail investigation.
- Root cause analysis.
- Least-privilege remediation.
- Recovery verification.
- Safe KMS cleanup.

### Lessons Learned

This lab demonstrates that AWS KMS encryption failures can occur even when the original key remains enabled and its authorization policies are correct.

We created a healthy KMS encryption environment and verified successful encryption and decryption.

We then reproduced three independent configuration failures.

The first involved an incorrect key ID.

The second involved a nonexistent alias.

The third involved the application using the wrong AWS Region.

We investigated the failures using AWS CLI resource lookups, alias listings, key ARNs, IAM policies, caller identity, and available CloudTrail evidence.

After restoring the correct configuration, the application successfully encrypted and decrypted data again.

### Final Outcome

| Item | Expected Result |
|---|---|
| Incident ID | INC-KMS-005 |
| Scenario | KMS Key Not Found |
| Primary Region | us-east-1 |
| Wrong Region | us-west-2 |
| Key Alias | alias/kms-lab05-app-key |
| Application Role | kms-lab05-app-role |
| Baseline Order | ORD-5001 |
| Baseline Result | Successful encryption/decryption |
| Fault 1 | Incorrect key ID |
| Fault 2 | Nonexistent alias |
| Fault 3 | Wrong AWS Region |
| Primary Lookup Error | NotFoundException |
| Root Cause | Incorrect KMS resource configuration |
| Remediation | Restore key ID, alias, and Region |
| Recovery Order | ORD-5005 |
| Recovery Result | Successful encryption/decryption |
| Security | IAM permissions unchanged |
| Cleanup | IAM deleted, key deletion scheduled |
| Incident Status | Resolved after recovery verification |

### Final Conclusion

AWS KMS depends on correct key identification and regional configuration.

A healthy customer-managed key cannot serve an application that references the wrong key ID, a nonexistent alias, or an incorrect AWS Region.

Cloud Engineers and Cloud Security Engineers must understand KMS identifiers, aliases, regional behavior, IAM authorization, and resource-resolution troubleshooting.

**Key Takeaway: Before modifying IAM permissions or creating replacement KMS keys, verify the application key identifier, alias mapping, AWS account, and Region.**

---

## Official AWS Documentation

- [AWS KMS Developer Guide](https://docs.aws.amazon.com/kms/latest/developerguide/overview.html)
- [Finding KMS Keys](https://docs.aws.amazon.com/kms/latest/developerguide/finding-keys.html)
- [KMS Key Identifiers](https://docs.aws.amazon.com/kms/latest/developerguide/concepts.html)
- [AWS KMS Aliases](https://docs.aws.amazon.com/kms/latest/developerguide/kms-alias.html)
- [Viewing KMS Aliases](https://docs.aws.amazon.com/kms/latest/developerguide/alias-view.html)
- [AWS CLI — DescribeKey](https://docs.aws.amazon.com/cli/latest/reference/kms/describe-key.html)
- [AWS CLI — ListKeys](https://docs.aws.amazon.com/cli/latest/reference/kms/list-keys.html)
- [AWS CLI — ListAliases](https://docs.aws.amazon.com/cli/latest/reference/kms/list-aliases.html)
- [AWS CLI — Encrypt](https://docs.aws.amazon.com/cli/latest/reference/kms/encrypt.html)
- [AWS CLI — Decrypt](https://docs.aws.amazon.com/cli/latest/reference/kms/decrypt.html)
- [AWS KMS CloudTrail Logging](https://docs.aws.amazon.com/kms/latest/developerguide/logging-using-cloudtrail.html)
- [AWS KMS Troubleshooting](https://docs.aws.amazon.com/kms/latest/developerguide/troubleshooting.html)
- [AWS KMS Key Deletion](https://docs.aws.amazon.com/kms/latest/developerguide/deleting-keys.html)
- [AWS KMS Pricing](https://aws.amazon.com/kms/pricing/)