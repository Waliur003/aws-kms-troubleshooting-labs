# Lab 10 — AWS KMS Encryption Context Mismatch

**Production-Style AWS Cloud Engineering & Cloud Security Engineering Troubleshooting**

## Overview

This lab demonstrates how to investigate and resolve AWS Key Management Service (AWS KMS) decryption failures caused by an incorrect encryption context.

AWS KMS supports authenticated encryption using customer-managed symmetric encryption keys.

An encryption context is a collection of nonsecret key-value pairs supplied during an encryption operation. AWS KMS cryptographically binds the encryption context to the resulting ciphertext as additional authenticated data (AAD).

When decrypting the ciphertext, the application must supply the same context used during encryption.

The context must contain exactly the same keys and values, including capitalization. The ordering of pairs does not matter.

If an application changes, removes, or adds context pairs, AWS KMS cannot authenticate the ciphertext using the supplied context.

The Decrypt operation can fail with `InvalidCiphertextException`, even when the KMS key is enabled and the application's IAM permissions are correct.

This lab simulates a production incident involving an e-commerce application called `OrderService`.

The application encrypts customer order records using an encryption context containing the application name, environment, and order type.

A deployment accidentally modifies the encryption-context values used during decryption.

The application's IAM role still has the required `kms:Decrypt` permission, but it can no longer decrypt the original record.

We create a customer-managed KMS key, an application IAM role, and a healthy encryption baseline.

Next, we deliberately introduce four encryption-context errors: an incorrect value, a missing pair, incorrect capitalization, and an extra pair.

We also demonstrate that reordering the same pairs does not cause a failure.

We investigate the incident using AWS CLI, IAM policy inspection, KMS key metadata, ciphertext checksums, and CloudTrail.

Finally, we restore the original context, confirm successful decryption of the existing ciphertext, test a new recovery transaction, and clean up the AWS resources.

**Primary Learning Outcome:** Understand AWS KMS encryption context, distinguish cryptographic authentication failures from authorization failures, and troubleshoot `InvalidCiphertextException` without unnecessary IAM or key-policy changes.

---

## 01. Incident Metadata

| Item | Configuration |
|---|---|
| Incident ID | `INC-KMS-010` |
| Lab | 10 — KMS Encryption Context Mismatch |
| Difficulty | Advanced |
| Incident Category | Cryptographic Authentication Failure |
| Primary Service | AWS Key Management Service |
| Supporting Services | IAM, STS, CloudTrail |
| AWS Region | `us-east-1` |
| AWS Accounts | One |
| Operating System | WSL2 Ubuntu |
| Tools | AWS CLI v2, Linux Bash, jq |
| Application | `OrderService` |
| Key Type | Customer-managed symmetric |
| Key Specification | `SYMMETRIC_DEFAULT` |
| Key Usage | `ENCRYPT_DECRYPT` |
| KMS Alias | `alias/kms-lab10-context-key` |
| Application IAM Role | `kms-lab10-app-role` |
| IAM Inline Policy | `KMSLab10AppPolicy` |
| STS Session | `KMSLab10Session` |
| Project Tag | `KMS-Troubleshooting-Lab10` |
| Baseline Record | `ORD-10001` |
| Recovery Record | `ORD-10002` |
| Fault 1 | Incorrect encryption-context value |
| Fault 2 | Missing encryption-context pair |
| Fault 3 | Incorrect capitalization |
| Fault 4 | Additional encryption-context pair |
| Control Test | Reordered context pairs |
| Expected Error | `InvalidCiphertextException` |
| Root Cause | Encryption-context authentication mismatch |
| Remediation | Restore original encryption context |
| Cleanup | Remove IAM resources and schedule KMS key deletion |

### Incident Severity

**Simulated Severity: SEV-2**

### Potential Business Impact

- Customer records cannot be decrypted.
- Order-processing jobs fail.
- Application APIs return errors.
- Business workflows stop.
- Previously encrypted information appears inaccessible.
- Engineers may incorrectly expand IAM permissions.
- Teams may mistake a context mismatch for corrupted ciphertext.
- Key-management incidents may take longer to resolve.

### Expected Incident Outcome

The application successfully decrypts the existing ciphertext after the original encryption context is restored.

---

## 02. Learning Objectives

This lab covers:

1. AWS KMS encryption fundamentals.
2. Customer-managed symmetric KMS keys.
3. Authenticated encryption.
4. Additional authenticated data (AAD).
5. KMS encryption context.
6. Context key-value pairs.
7. Context case sensitivity.
8. Context pair ordering.
9. Encryption and decryption compatibility.
10. KMS ciphertext blobs.
11. `kms:Encrypt`.
12. `kms:Decrypt`.
13. `kms:DescribeKey`.
14. IAM application roles.
15. AWS STS temporary credentials.
16. Least-privilege cryptographic permissions.
17. Incorrect context values.
18. Missing context pairs.
19. Extra context pairs.
20. Capitalization mismatches.
21. `InvalidCiphertextException`.
22. `AccessDeniedException`.
23. `IncorrectKeyException`.
24. KMS key-policy investigation.
25. Ciphertext checksum verification.
26. CloudTrail encryption-context evidence.
27. Controlled fault injection.
28. Root cause analysis.
29. Cryptographic recovery.
30. Secure AWS resource cleanup.

---

## 03. Production Incident Scenario

### Business Context

An e-commerce company operates a service called `OrderService`.

The application encrypts customer order information using a customer-managed AWS KMS key.

Every encryption request includes a standardized encryption context.

```text
App=OrderService
Environment=Production
OrderType=Customer
```

The context identifies the logical application and data category associated with the ciphertext.

### Healthy Application Workflow

```text
Customer Order
       |
       v
OrderService
       |
       v
AWS KMS Encrypt
       |
       v
Encryption Context:
App=OrderService
Environment=Production
OrderType=Customer
       |
       v
Encrypted Order Stored
```

During decryption, the application supplies the same encryption context.

### Incident Trigger

A new deployment accidentally changes:

```text
OrderType=Customer
```

to:

```text
OrderType=Internal
```

The application still has:

```text
kms:Decrypt = ALLOW
```

The KMS key is enabled.

The original ciphertext has not changed.

However, the Decrypt request fails.

### Application Error

```text
InvalidCiphertextException
```

### Investigation Goal

Determine whether the failure is caused by:

- Missing IAM permissions.
- Incorrect KMS key.
- Disabled KMS key.
- Corrupted ciphertext.
- Incorrect encryption context.

The lab will demonstrate that the root cause is the incorrect encryption context.

---

## 04. Healthy System Architecture

```text
                       AWS ACCOUNT
 +--------------------------------------------------+
 |                                                  |
 |                  OrderService                    |
 |                       |                          |
 |                       v                          |
 |               Application IAM Role               |
 |                       |                          |
 |                       v                          |
 |                  AWS KMS Key                     |
 |                       |                          |
 |                       v                          |
 |                  Encrypt Request                 |
 |                       |                          |
 |                       v                          |
 |                Encryption Context                |
 |                                                  |
 |               App=OrderService                   |
 |               Environment=Production             |
 |               OrderType=Customer                 |
 |                                                  |
 |                       |                          |
 |                       v                          |
 |                 Ciphertext Blob                  |
 |                       |                          |
 |                       v                          |
 |                  Decrypt Request                 |
 |                       |                          |
 |                       v                          |
 |                Identical Context                 |
 |                       |                          |
 |                       v                          |
 |                 Plaintext Returned               |
 |                                                  |
 +--------------------------------------------------+
```

### Healthy Configuration

| Component | State |
|---|---|
| KMS key | Enabled |
| Application role | Correct |
| `kms:Encrypt` | Allowed |
| `kms:Decrypt` | Allowed |
| KMS key policy | Correct |
| Original encryption context | Known |
| Decryption context | Identical |
| Ciphertext | Valid |
| Decryption | Successful |

### Expected Behavior

The application encrypts and decrypts the customer order successfully.

---

## 05. Faulty System Architecture

```text
                    OrderService
                         |
                         v
                   AWS KMS Key
                         |
                         v
                  Existing Ciphertext
                         |
                         v
                   Decrypt Request
                         |
                         v
             Incorrect Encryption Context
                         |
                         v
                Context Authentication
                         |
                         X
               InvalidCiphertextException
                         |
                         v
                  Application Failure
```

### Incorrect Context

```text
Original:
App=OrderService
Environment=Production
OrderType=Customer

Faulty:
App=OrderService
Environment=Production
OrderType=Internal
```

### Fault Characteristics

| Component | Finding |
|---|---|
| KMS key | Enabled |
| IAM role | Correct |
| IAM permissions | Allowed |
| Key policy | Unchanged |
| Ciphertext | Unchanged |
| Encryption context | Mismatched |
| Decrypt operation | Failed |
| Error | InvalidCiphertextException |

### Important

This incident does not require modifying the IAM policy or KMS key policy.

---

## 06. Understanding Encryption Context

An encryption context is a set of nonsecret key-value pairs used with supported AWS KMS symmetric encryption operations.

Example:

```json
{
  "App": "OrderService",
  "Environment": "Production",
  "OrderType": "Customer"
}
```

### Purpose

Encryption context helps associate encrypted data with expected application metadata.

It is used as additional authenticated data during cryptographic operations.

### Encryption Workflow

```text
Plaintext
    +
Encryption Context
    |
    v
AWS KMS Encrypt
    |
    v
Ciphertext Authenticated
Against Supplied Context
```

### Decryption Workflow

```text
Ciphertext
    +
Original Encryption Context
    |
    v
AWS KMS Decrypt
    |
    v
Authentication Succeeds
    |
    v
Plaintext Returned
```

### Important Properties

| Property | Behavior |
|---|---|
| Key-value pairs | Supported |
| Used as AAD | Yes |
| Encrypted as secret data | No |
| Can appear in CloudTrail | Yes |
| Exact context required for Decrypt | Yes |
| Case-sensitive cryptographic matching | Yes |
| Order-sensitive | No |
| Supported for symmetric encryption keys | Yes |

### Security Note

Do not include passwords, access tokens, credentials, or other secrets in an encryption context.

---

## 07. Understanding Additional Authenticated Data

AAD stands for **Additional Authenticated Data**.

AAD is information cryptographically authenticated alongside encrypted content without being encrypted as part of the plaintext.

### Conceptual Architecture

```text
Plaintext Data
      |
      +------------------+
      |                  |
      v                  v
Encrypted Content    Encryption Context
      |                  |
      +---------+--------+
                |
                v
       Authentication Check
                |
                v
       Secure Decryption
```

### Why It Matters

Even when ciphertext bytes remain unchanged, an incorrect encryption context prevents successful authenticated decryption.

### Example

Encryption:

```text
OrderType=Customer
```

Decryption:

```text
OrderType=Internal
```

Result:

```text
InvalidCiphertextException
```

### Production Lesson

KMS encryption context provides cryptographic integrity binding, not just descriptive logging metadata.

---

## 08. Understanding Context Matching Rules

### Rule 1 — Same Keys

The decrypt request must contain the same context keys used during encryption.

### Rule 2 — Same Values

Each key must have the same value.

### Rule 3 — Case Sensitivity

Keys and values must match exactly, including capitalization.

### Rule 4 — No Missing Pairs

Removing a pair changes the authenticated context.

### Rule 5 — No Extra Pairs

Adding an extra pair also changes the context.

### Rule 6 — Ordering Does Not Matter

The key-value pairs are treated as a map.

### Comparison Matrix

| Decryption Context | Expected |
|---|---|
| Exact original pairs | Success |
| Reordered original pairs | Success |
| Incorrect value | InvalidCiphertextException |
| Missing pair | InvalidCiphertextException |
| Extra pair | InvalidCiphertextException |
| Different key capitalization | InvalidCiphertextException |
| Different value capitalization | InvalidCiphertextException |

### Important Distinction

Cryptographic context matching is separate from IAM condition evaluation and KMS grant constraints.

The latter are authorization controls, with separate matching semantics.

---

## 09. Understanding Common KMS Errors

| Error | Typical Investigation |
|---|---|
| `InvalidCiphertextException` | Encryption context, ciphertext integrity |
| `AccessDeniedException` | IAM, key policy, grants, explicit deny |
| `IncorrectKeyException` | Incorrect specified KMS key |
| `DisabledException` | Disabled KMS key |
| `NotFoundException` | Invalid key reference, Region, or unavailable resource |
| `KMSInvalidStateException` | Key not in a state supporting the operation |

### Important

The error code is a diagnostic starting point.

A failed cryptographic operation should not automatically trigger additional IAM permissions.

### Troubleshooting Workflow

```text
KMS Decrypt Failed
        |
        v
Inspect Exact Error
        |
        +-- AccessDeniedException
        |          |
        |          v
        |    Check Authorization
        |
        +-- InvalidCiphertextException
        |          |
        |          v
        |    Check Context / Ciphertext
        |
        +-- IncorrectKeyException
        |          |
        |          v
        |    Check Key Reference
        |
        +-- DisabledException
                   |
                   v
              Check Key State
```

---

## 10. Prerequisites and Safety

### Required Environment

- AWS sandbox account.
- WSL2 Ubuntu.
- AWS CLI v2.
- Linux Bash.
- jq.
- Authorized AWS credentials.

### Relevant AWS Permissions

```text
sts:GetCallerIdentity
sts:AssumeRole

kms:CreateKey
kms:CreateAlias
kms:DescribeKey
kms:GetKeyPolicy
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

These are relevant IAM actions, not a complete administrator policy.

### Safety Requirements

1. Use a sandbox account.
2. Create a dedicated customer-managed KMS key.
3. Use fabricated order data.
4. Never change a production key policy.
5. Do not expand permissions to bypass cryptographic failures.
6. Preserve the original ciphertext.
7. Save a ciphertext checksum.
8. Never commit temporary AWS credentials.
9. Keep local plaintext out of Git.
10. Confirm resource ownership before cleanup.

### Cost Warning

Customer-managed KMS keys and KMS API requests may incur charges.

---

## 11. Prepare WSL2 Ubuntu

### Step 1 — Open Repository

```bash
cd ~/aws-kms-troubleshooting-labs
```

### Step 2 — Create Lab Folder

```bash
mkdir -p 10-kms-encryption-context-mismatch

cd 10-kms-encryption-context-mismatch

mkdir -p evidence
```

### Step 3 — Verify Tools

```bash
aws --version
jq --version
```

### Step 4 — Verify AWS Identity

```bash
aws sts get-caller-identity
```

### Step 5 — Configure AWS Region

```bash
export AWS_REGION="us-east-1"
export AWS_DEFAULT_REGION="$AWS_REGION"
export AWS_PAGER=""
```

### Step 6 — Retrieve Account ID

```bash
export ACCOUNT_ID=$(aws sts get-caller-identity \
  --query Account \
  --output text)
```

### Step 7 — Define Resource Names

```bash
export KEY_ALIAS="alias/kms-lab10-context-key"

export ROLE_NAME="kms-lab10-app-role"

export POLICY_NAME="KMSLab10AppPolicy"

export ROLE_ARN="arn:aws:iam::${ACCOUNT_ID}:role/${ROLE_NAME}"

export PROJECT_TAG="KMS-Troubleshooting-Lab10"
```

### Step 8 — Define Context Variables

```bash
export HEALTHY_CONTEXT="App=OrderService,Environment=Production,OrderType=Customer"

export WRONG_VALUE_CONTEXT="App=OrderService,Environment=Production,OrderType=Internal"

export MISSING_CONTEXT="App=OrderService,Environment=Production"

export CASE_CONTEXT="app=OrderService,Environment=Production,OrderType=Customer"

export EXTRA_CONTEXT="App=OrderService,Environment=Production,OrderType=Customer,Team=Security"

export REORDERED_CONTEXT="OrderType=Customer,App=OrderService,Environment=Production"
```

### Step 9 — Verify Configuration

```bash
echo "$ACCOUNT_ID"

echo "$AWS_REGION"

echo "$KEY_ALIAS"

echo "$ROLE_ARN"

echo "$HEALTHY_CONTEXT"
```

### Step 10 — Create .gitignore

```bash
cat > .gitignore <<'EOF'
# Private troubleshooting evidence
evidence/

# Generated policy documents
role-trust.json
app-policy.json
lab10-resources.env

# Local plaintext
plaintext.txt
recovery-plaintext.txt
decrypted.txt

# Local ciphertext
ciphertext.bin
recovery-ciphertext.bin
*.bin

# Credentials and sensitive files
.env
.env.*
*.pem
*.key
*.log
EOF
```

---

## 12. Verify Resource Names Are Available

### Step 1 — Check KMS Alias

```bash
aws kms describe-key \
  --key-id "$KEY_ALIAS" \
  --region "$AWS_REGION"
```

### Step 2 — Check IAM Role

```bash
aws iam get-role \
  --role-name "$ROLE_NAME"
```

### Expected

In a fresh environment, both resources should be absent.

If either exists, verify ownership before continuing.

Do not overwrite unrelated resources.

---

## 13. Create Customer-Managed KMS Key

### Step 1 — Create Symmetric Key

```bash
aws kms create-key \
  --description "Lab 10 - Encryption Context Mismatch" \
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

### Step 4 — Inspect Identifiers

```bash
echo "$KEY_ID"

echo "$KEY_ARN"
```

### Step 5 — Create Alias

```bash
aws kms create-alias \
  --alias-name "$KEY_ALIAS" \
  --target-key-id "$KEY_ID" \
  --region "$AWS_REGION"
```

### Step 6 — Retrieve Key Metadata

```bash
aws kms describe-key \
  --key-id "$KEY_ARN" \
  --region "$AWS_REGION" \
  > evidence/key-baseline.json
```

### Step 7 — Verify Key State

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

### Step 8 — Save Original Key Policy

```bash
aws kms get-key-policy \
  --key-id "$KEY_ID" \
  --policy-name default \
  --query Policy \
  --output text \
  --region "$AWS_REGION" \
  > evidence/key-policy-baseline.json
```

### Result

A disposable customer-managed symmetric KMS key is ready for encryption-context testing.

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

This simplified trust policy is for the same-account sandbox.

The setup identity must also have permission to assume the role.

For production, restrict the trusted principal.

### Step 2 — Create IAM Role

```bash
aws iam create-role \
  --role-name "$ROLE_NAME" \
  --assume-role-policy-document file://role-trust.json \
  --tags "Key=Project,Value=$PROJECT_TAG" \
  > evidence/role-created.json
```

### Step 3 — Verify Role

```bash
aws iam get-role \
  --role-name "$ROLE_NAME" \
  > evidence/role-baseline.json
```

### Step 4 — Verify Role ARN

```bash
jq -e \
  --arg role "$ROLE_ARN" '
  .Role.Arn == $role
' evidence/role-baseline.json
```

Expected:

```text
true
```

---

## 15. Create Least-Privilege KMS IAM Policy

### Step 1 — Generate Policy

```bash
jq -n \
  --arg key "$KEY_ARN" \
  '{
    Version: "2012-10-17",
    Statement: [
      {
        Sid: "AllowLab10CryptographicOperations",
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

### Step 2 — Attach Policy

```bash
aws iam put-role-policy \
  --role-name "$ROLE_NAME" \
  --policy-name "$POLICY_NAME" \
  --policy-document file://app-policy.json
```

### Step 3 — Save Policy Baseline

```bash
aws iam get-role-policy \
  --role-name "$ROLE_NAME" \
  --policy-name "$POLICY_NAME" \
  > evidence/iam-policy-baseline.json
```

### Step 4 — Verify Permissions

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

### Permission Summary

| Permission | Purpose |
|---|---|
| `kms:Encrypt` | Encrypt order data |
| `kms:Decrypt` | Decrypt order data |
| `kms:DescribeKey` | Inspect KMS key metadata |

### Important

The application IAM permissions remain unchanged during every fault.

This isolates cryptographic context mismatch from IAM authorization failures.

---

## 16. Assume Application IAM Role

### Step 1 — Assume Role

```bash
aws sts assume-role \
  --role-arn "$ROLE_ARN" \
  --role-session-name KMSLab10Session \
  --duration-seconds 3600 \
  > evidence/assumed-role.json
```

### Step 2 — Define Application AWS Function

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

### Step 4 — Inspect ARN

```bash
jq -r '.Arn' \
  evidence/application-identity.json
```

Expected structure:

```text
arn:aws:sts::ACCOUNT_ID:assumed-role/kms-lab10-app-role/KMSLab10Session
```

### Security Note

Never publish `evidence/assumed-role.json`.

It contains temporary AWS credentials.

If the role session expires, assume the role again.

---

## 17. Establish Healthy Encryption Baseline — ORD-10001

### Step 1 — Create Order Plaintext

```bash
cat > plaintext.txt <<'EOF'
Order ID: ORD-10001
Application: OrderService
Environment: Production
OrderType: Customer
Status: BASELINE
EOF
```

### Step 2 — Encrypt With Correct Context

```bash
app_aws kms encrypt \
  --key-id "$KEY_ARN" \
  --plaintext fileb://plaintext.txt \
  --encryption-context "$HEALTHY_CONTEXT" \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  > evidence/baseline-encrypt.json
```

### Step 3 — Verify Encryption Response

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

### Step 4 — Decode Binary Ciphertext

```bash
jq -r '.CiphertextBlob' \
  evidence/baseline-encrypt.json |
base64 --decode > ciphertext.bin
```

### Step 5 — Save Ciphertext Checksum

```bash
sha256sum ciphertext.bin \
  > evidence/ciphertext.sha256
```

### Step 6 — Verify Ciphertext Integrity

```bash
sha256sum -c evidence/ciphertext.sha256
```

Expected:

```text
ciphertext.bin: OK
```

### Important

Do not overwrite `ciphertext.bin` during the fault injections.

All fault scenarios will use the same original ciphertext.

---

## 18. Establish Healthy Decryption Baseline

### Step 1 — Enable Pipeline Failure Detection

```bash
set -o pipefail
```

This ensures a failed KMS command in a shell pipeline does not silently appear successful because a later command exited successfully.

### Step 2 — Decrypt With Correct Context

```bash
app_aws kms decrypt \
  --ciphertext-blob fileb://ciphertext.bin \
  --key-id "$KEY_ARN" \
  --encryption-context "$HEALTHY_CONTEXT" \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  --query Plaintext \
  --output text |
base64 --decode > decrypted.txt
```

### Step 3 — Verify Plaintext

```bash
cmp -s plaintext.txt decrypted.txt \
  && echo "BASELINE PASSED"
```

Expected:

```text
BASELINE PASSED
```

### Healthy Baseline Matrix

| Component | Expected |
|---|---|
| KMS key | Enabled |
| Application role | Correct |
| KMS Encrypt | Allowed |
| KMS Decrypt | Allowed |
| Key policy | Unchanged |
| Encryption context | Correct |
| Ciphertext | Valid |
| Encryption | Successful |
| Decryption | Successful |
| Plaintext comparison | Matched |

**Do not inject the faults until this baseline succeeds.**

---

## 19. Fault Injection 1 — Incorrect Context Value

### Scenario

A deployment changes:

```text
OrderType=Customer
```

to:

```text
OrderType=Internal
```

### Step 1 — Compare Contexts

```bash
echo "Original: $HEALTHY_CONTEXT"

echo "Faulty:   $WRONG_VALUE_CONTEXT"
```

### Step 2 — Record Fault Timestamp

```bash
date -u '+%Y-%m-%dT%H:%M:%SZ' \
  > evidence/fault1-start.txt
```

### Step 3 — Attempt Decryption

```bash
app_aws kms decrypt \
  --ciphertext-blob fileb://ciphertext.bin \
  --key-id "$KEY_ARN" \
  --encryption-context "$WRONG_VALUE_CONTEXT" \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  > evidence/fault1-decrypt.json \
  2> evidence/fault1-error.txt
```

### Step 4 — Inspect Error

```bash
cat evidence/fault1-error.txt
```

Expected:

```text
InvalidCiphertextException
```

### Step 5 — Verify Fault

```bash
grep -q "InvalidCiphertextException" \
  evidence/fault1-error.txt \
  && echo "WRONG VALUE FAULT REPRODUCED"
```

### Root Cause

The application's supplied encryption context does not match the context used to authenticate the original ciphertext.

---

## 20. Fault Injection 2 — Missing Context Pair

### Scenario

The application omits:

```text
OrderType=Customer
```

### Step 1 — Inspect Faulty Context

```bash
echo "$MISSING_CONTEXT"
```

Expected:

```text
App=OrderService,Environment=Production
```

### Step 2 — Attempt Decryption

```bash
app_aws kms decrypt \
  --ciphertext-blob fileb://ciphertext.bin \
  --key-id "$KEY_ARN" \
  --encryption-context "$MISSING_CONTEXT" \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  > evidence/fault2-decrypt.json \
  2> evidence/fault2-error.txt
```

### Step 3 — Inspect Error

```bash
cat evidence/fault2-error.txt
```

Expected:

```text
InvalidCiphertextException
```

### Step 4 — Verify Fault

```bash
grep -q "InvalidCiphertextException" \
  evidence/fault2-error.txt \
  && echo "MISSING CONTEXT PAIR FAULT REPRODUCED"
```

### Root Cause

A missing context pair changes the authenticated data required for decryption.

Even if all supplied pairs are correct, the entire map must match the original.

---

## 21. Fault Injection 3 — Incorrect Capitalization

### Scenario

The application uses:

```text
app=OrderService
```

instead of:

```text
App=OrderService
```

### Step 1 — Inspect Faulty Context

```bash
echo "$CASE_CONTEXT"
```

### Step 2 — Attempt Decryption

```bash
app_aws kms decrypt \
  --ciphertext-blob fileb://ciphertext.bin \
  --key-id "$KEY_ARN" \
  --encryption-context "$CASE_CONTEXT" \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  > evidence/fault3-decrypt.json \
  2> evidence/fault3-error.txt
```

### Step 3 — Inspect Error

```bash
cat evidence/fault3-error.txt
```

### Step 4 — Verify Fault

```bash
grep -q "InvalidCiphertextException" \
  evidence/fault3-error.txt \
  && echo "CAPITALIZATION FAULT REPRODUCED"
```

### Root Cause

The context keys `App` and `app` are different strings.

Cryptographic context matching is case-sensitive.

### Additional Note

An IAM condition such as `kms:EncryptionContext:App` has its own condition-key matching rules.

Do not confuse IAM policy condition matching with the exact context required by KMS Decrypt.

---

## 22. Fault Injection 4 — Extra Context Pair

### Scenario

The application adds:

```text
Team=Security
```

during decryption.

### Step 1 — Inspect Context

```bash
echo "$EXTRA_CONTEXT"
```

### Step 2 — Attempt Decryption

```bash
app_aws kms decrypt \
  --ciphertext-blob fileb://ciphertext.bin \
  --key-id "$KEY_ARN" \
  --encryption-context "$EXTRA_CONTEXT" \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  > evidence/fault4-decrypt.json \
  2> evidence/fault4-error.txt
```

### Step 3 — Inspect Error

```bash
cat evidence/fault4-error.txt
```

### Step 4 — Verify Fault

```bash
grep -q "InvalidCiphertextException" \
  evidence/fault4-error.txt \
  && echo "EXTRA CONTEXT PAIR FAULT REPRODUCED"
```

### Root Cause

The decryption context contains an additional pair not present during encryption.

That means the authenticated context is different.

### Fault Comparison

| Fault | Context Change | Expected Error |
|---|---|---|
| 1 | Incorrect value | InvalidCiphertextException |
| 2 | Missing pair | InvalidCiphertextException |
| 3 | Incorrect capitalization | InvalidCiphertextException |
| 4 | Extra pair | InvalidCiphertextException |

---

## 23. Control Test — Reordered Context Pairs

### Objective

Prove that the ordering of identical encryption-context pairs does not matter.

### Step 1 — Inspect Reordered Context

```bash
echo "$REORDERED_CONTEXT"
```

Expected:

```text
OrderType=Customer,App=OrderService,Environment=Production
```

### Step 2 — Decrypt

```bash
app_aws kms decrypt \
  --ciphertext-blob fileb://ciphertext.bin \
  --key-id "$KEY_ARN" \
  --encryption-context "$REORDERED_CONTEXT" \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  --query Plaintext \
  --output text |
base64 --decode > decrypted.txt
```

### Step 3 — Verify Contents

```bash
cmp -s plaintext.txt decrypted.txt \
  && echo "REORDERED CONTEXT PASSED"
```

Expected:

```text
REORDERED CONTEXT PASSED
```

### Explanation

Encryption context is a map of key-value pairs.

The pairs may appear in any order as long as the complete collection of keys and values is identical.

### Final Context Behavior Matrix

| Scenario | Result |
|---|---|
| Original context | Success |
| Different ordering | Success |
| Different value | Failure |
| Missing pair | Failure |
| Extra pair | Failure |
| Different capitalization | Failure |

---

## 24. Investigate IAM, Key Policy, and Ciphertext Integrity

### Part A — Verify IAM Permissions

#### Step 1 — Retrieve IAM Policy

```bash
aws iam get-role-policy \
  --role-name "$ROLE_NAME" \
  --policy-name "$POLICY_NAME" \
  > evidence/iam-policy-during-fault.json
```

#### Step 2 — Compare With Baseline

```bash
diff -u \
  evidence/iam-policy-baseline.json \
  evidence/iam-policy-during-fault.json
```

Expected: no differences.

#### Step 3 — Verify Cryptographic Permissions

```bash
jq -e \
  --arg key "$KEY_ARN" '
  any(.PolicyDocument.Statement[];
    .Effect == "Allow"
    and .Resource == $key
    and (.Action | index("kms:Encrypt"))
    and (.Action | index("kms:Decrypt"))
  )
' evidence/iam-policy-during-fault.json
```

Expected:

```text
true
```

### Part B — Verify Application Identity

```bash
app_aws sts get-caller-identity \
  > evidence/application-identity-fault.json
```

Verify the expected application role.

### Part C — Verify KMS Key State

```bash
aws kms describe-key \
  --key-id "$KEY_ARN" \
  --region "$AWS_REGION" \
  > evidence/key-during-fault.json
```

```bash
jq -e \
  --arg key "$KEY_ARN" '
  .KeyMetadata.KeyState == "Enabled"
  and .KeyMetadata.Arn == $key
' evidence/key-during-fault.json
```

Expected:

```text
true
```

### Part D — Verify Key Policy

```bash
aws kms get-key-policy \
  --key-id "$KEY_ID" \
  --policy-name default \
  --query Policy \
  --output text \
  --region "$AWS_REGION" \
  > evidence/key-policy-during-fault.json
```

```bash
diff -u \
  evidence/key-policy-baseline.json \
  evidence/key-policy-during-fault.json
```

Expected: no differences.

### Part E — Verify Ciphertext Integrity

```bash
sha256sum -c evidence/ciphertext.sha256
```

Expected:

```text
ciphertext.bin: OK
```

### Part F — Retry Decryption With Correct Context

```bash
app_aws kms decrypt \
  --ciphertext-blob fileb://ciphertext.bin \
  --key-id "$KEY_ARN" \
  --encryption-context "$HEALTHY_CONTEXT" \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  --query Plaintext \
  --output text |
base64 --decode > decrypted.txt
```

```bash
cmp -s plaintext.txt decrypted.txt \
  && echo "CIPHERTEXT VALID — CONTEXT RESTORED"
```

Expected:

```text
CIPHERTEXT VALID — CONTEXT RESTORED
```

### Investigation Matrix

| Component | Finding |
|---|---|
| Application role | Correct |
| IAM permissions | Correct |
| Key policy | Unchanged |
| KMS key state | Enabled |
| Ciphertext checksum | Valid |
| Incorrect context | Decrypt fails |
| Original context | Decrypt succeeds |
| Root cause | Encryption-context mismatch |

### Investigation Conclusion

The evidence isolates the issue to cryptographic context matching.

Expanding IAM permissions would not resolve the root cause.

---

## 25. CloudTrail Investigation and Evidence Collection

### Objective

Use CloudTrail to inspect cryptographic API activity and identify context mismatches.

### Step 1 — Query Encrypt Events

```bash
aws cloudtrail lookup-events \
  --lookup-attributes \
    AttributeKey=EventName,AttributeValue=Encrypt \
  --region "$AWS_REGION" \
  --max-results 50 \
  > evidence/cloudtrail-encrypt.json
```

### Step 2 — Query Decrypt Events

```bash
aws cloudtrail lookup-events \
  --lookup-attributes \
    AttributeKey=EventName,AttributeValue=Decrypt \
  --region "$AWS_REGION" \
  --max-results 50 \
  > evidence/cloudtrail-decrypt.json
```

### Step 3 — Extract Relevant Fields

```bash
for FILE in \
  evidence/cloudtrail-encrypt.json \
  evidence/cloudtrail-decrypt.json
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
    requestParameters
  }'
done
```

### Step 4 — Inspect Encryption Context

Look for the available:

```text
requestParameters.encryptionContext
```

Example comparison:

```text
Encryption:
App=OrderService
Environment=Production
OrderType=Customer

Failed Decryption:
App=OrderService
Environment=Production
OrderType=Internal
```

### CloudTrail Investigation Matrix

| Event | Investigation |
|---|---|
| Encrypt | Original context |
| Decrypt | Submitted context |
| Failed Decrypt | Error classification |
| Caller identity | Application role |
| Key reference | Intended KMS key |
| Timestamp | Incident chronology |

### Important Limitations

- CloudTrail events may be delayed.
- Event history is Region-specific.
- Configured logging exclusions can affect event visibility.
- Some failed requests may lack expected details.
- CloudTrail does not replace direct cryptographic verification.
- Encryption-context values are nonsecret and may appear in plaintext.

### Recommended Evidence Files

```text
evidence/
├── key-created.json
├── key-baseline.json
├── key-policy-baseline.json
├── role-created.json
├── role-baseline.json
├── iam-policy-baseline.json
├── application-identity.json
├── assumed-role.json
├── baseline-encrypt.json
├── ciphertext.sha256
├── fault1-error.txt
├── fault2-error.txt
├── fault3-error.txt
├── fault4-error.txt
├── iam-policy-during-fault.json
├── application-identity-fault.json
├── key-during-fault.json
├── key-policy-during-fault.json
├── cloudtrail-encrypt.json
├── cloudtrail-decrypt.json
└── recovery-encrypt.json
```

### Incident Timeline

```text
Healthy KMS Key Created
          |
          v
Application Role Configured
          |
          v
ORD-10001 Encrypted
          |
          v
Healthy Decryption Verified
          |
          v
Incorrect Value Injected
          |
          v
InvalidCiphertextException
          |
          v
Missing Pair Tested
          |
          v
Capitalization Tested
          |
          v
Extra Pair Tested
          |
          v
Reordered Context Succeeds
          |
          v
IAM / Key / Ciphertext Investigated
          |
          v
Original Context Restored
          |
          v
Decryption Successful
```

---

## 26. Root Cause Analysis — Five Whys

### Why 1 — Why did decryption fail?

AWS KMS returned `InvalidCiphertextException`.

### Why 2 — Why was the ciphertext rejected?

The application supplied an encryption context that did not match the original authenticated context.

### Why 3 — Why was the context incorrect?

The simulated deployment changed, omitted, or added context pairs.

### Why 4 — Why did IAM permission not resolve the failure?

The IAM role was already authorized. The problem involved authenticated cryptographic data rather than authorization.

### Why 5 — How can the problem be prevented?

Use standardized encryption-context schemas, preserve context metadata, review deployment changes, and validate encryption/decryption compatibility.

### Root Cause Summary

| Component | Finding |
|---|---|
| Incident | INC-KMS-010 |
| Application | OrderService |
| Key state | Enabled |
| IAM permissions | Correct |
| Key policy | Unchanged |
| Ciphertext | Unchanged |
| Root cause | Incorrect encryption context |
| Error | InvalidCiphertextException |
| Remediation | Restore original context |

### Production Prevention

- Maintain encryption-context schema definitions.
- Validate context keys and values.
- Store nonsecret context metadata with application records.
- Use consistent capitalization.
- Test compatibility before deployment.
- Use CloudTrail for investigation.
- Monitor cryptographic failures.
- Avoid unnecessary IAM permission expansion.

---

## 27. Remediation and Final Recovery Verification

### Step 1 — Restore Correct Context

```bash
export APP_DECRYPT_CONTEXT="$HEALTHY_CONTEXT"
```

### Step 2 — Decrypt Original Ciphertext

```bash
app_aws kms decrypt \
  --ciphertext-blob fileb://ciphertext.bin \
  --key-id "$KEY_ARN" \
  --encryption-context "$APP_DECRYPT_CONTEXT" \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  --query Plaintext \
  --output text |
base64 --decode > decrypted.txt
```

### Step 3 — Verify Original Record

```bash
cmp -s plaintext.txt decrypted.txt \
  && echo "INCIDENT RECOVERY SUCCESSFUL"
```

Expected:

```text
INCIDENT RECOVERY SUCCESSFUL
```

### Step 4 — Create Recovery Order

```bash
cat > recovery-plaintext.txt <<'EOF'
Order ID: ORD-10002
Application: OrderService
Environment: Production
OrderType: Customer
Status: RECOVERY
EOF
```

### Step 5 — Encrypt Recovery Order

```bash
app_aws kms encrypt \
  --key-id "$KEY_ARN" \
  --plaintext fileb://recovery-plaintext.txt \
  --encryption-context "$HEALTHY_CONTEXT" \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  > evidence/recovery-encrypt.json
```

### Step 6 — Verify Encryption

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

### Step 7 — Decode Recovery Ciphertext

```bash
jq -r '.CiphertextBlob' \
  evidence/recovery-encrypt.json |
base64 --decode > recovery-ciphertext.bin
```

### Step 8 — Decrypt Recovery Order

```bash
app_aws kms decrypt \
  --ciphertext-blob fileb://recovery-ciphertext.bin \
  --key-id "$KEY_ARN" \
  --encryption-context "$HEALTHY_CONTEXT" \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  --query Plaintext \
  --output text |
base64 --decode > decrypted.txt
```

### Step 9 — Verify Recovery

```bash
cmp -s recovery-plaintext.txt decrypted.txt \
  && echo "LAB 10 RECOVERY SUCCESSFUL"
```

Expected:

```text
LAB 10 RECOVERY SUCCESSFUL
```

### Step 10 — Record Recovery Timestamp

```bash
date -u '+%Y-%m-%dT%H:%M:%SZ' \
  > evidence/recovery-completed.txt
```

### Final Verification Matrix

| Test | Expected Result |
|---|---|
| Original correct context | Success |
| Incorrect value | InvalidCiphertextException |
| Missing pair | InvalidCiphertextException |
| Capitalization mismatch | InvalidCiphertextException |
| Additional pair | InvalidCiphertextException |
| Reordered pairs | Success |
| Original ciphertext after remediation | Success |
| New recovery ciphertext | Success |
| IAM policy | Unchanged |
| KMS key state | Enabled |

### Recovery Conclusion

Correcting the application's encryption context restores decryption without modifying IAM or KMS key policies.

---

## 28. Cost Management and Comprehensive Cleanup

### Cost Considerations

| Resource | Potential Cost |
|---|---|
| Customer-managed KMS key | Key-related charges |
| KMS Encrypt operations | API request charges |
| KMS Decrypt operations | API request charges |
| CloudTrail | Applicable logging and storage charges |
| IAM role | No separate IAM role charge |

### Step 1 — Save Resource Identifiers

```bash
cat > lab10-resources.env <<EOF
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

chmod 600 lab10-resources.env
```

Restore the variables when needed:

```bash
source lab10-resources.env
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

Confirm:

```text
KMS-Troubleshooting-Lab10
```

### Step 4 — Delete IAM Inline Policy

```bash
aws iam delete-role-policy \
  --role-name "$ROLE_NAME" \
  --policy-name "$POLICY_NAME"
```

### Step 5 — Delete IAM Role

```bash
aws iam delete-role \
  --role-name "$ROLE_NAME"
```

### Step 6 — Delete KMS Alias

```bash
aws kms delete-alias \
  --alias-name "$KEY_ALIAS" \
  --region "$AWS_REGION"
```

### Step 7 — Schedule KMS Key Deletion

**Only execute after verifying the key is disposable and protects no data that must be retained.**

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

### Step 9 — Remove Local Test Data

```bash
rm -f plaintext.txt
rm -f recovery-plaintext.txt
rm -f decrypted.txt
rm -f ciphertext.bin
rm -f recovery-ciphertext.bin
rm -f evidence/assumed-role.json
```

### Step 10 — Verify Role Deletion

```bash
aws iam get-role \
  --role-name "$ROLE_NAME"
```

Expected: resource-not-found error.

### Cleanup Matrix

| Resource | Expected State |
|---|---|
| IAM inline policy | Deleted |
| IAM role | Deleted |
| KMS alias | Deleted |
| Customer-managed KMS key | PendingDeletion |
| Temporary credentials | Removed locally |
| Test plaintext | Removed |
| Test ciphertext | Removed |
| Private sanitized evidence | Retained only if needed |

### Important KMS Deletion Warning

AWS KMS enforces a mandatory waiting period before permanently deleting a customer-managed key.

Scheduling deletion is not immediate destruction.

Deleting a key used for required encrypted data can permanently prevent recovery.

Never schedule deletion of a production key as part of a troubleshooting lab.

---

## 29. Interview Preparation — Questions and Answers

### Q1. What is an AWS KMS encryption context?

A collection of nonsecret key-value pairs used as additional authenticated data during supported symmetric encryption operations.

### Q2. What does AAD mean?

Additional Authenticated Data.

### Q3. Why use an encryption context?

It cryptographically associates ciphertext with application metadata and can help enforce data integrity and support security controls.

### Q4. Is the encryption context secret?

No. It is not encrypted and can appear in CloudTrail.

### Q5. What happens if a context value is incorrect?

Decrypt can return `InvalidCiphertextException`.

### Q6. Does capitalization matter?

Yes. Cryptographic encryption-context matching is case-sensitive.

### Q7. Does the ordering of context pairs matter?

No. The same key-value pairs can appear in a different order.

### Q8. What happens if a pair is missing?

The full context no longer matches, so decryption fails.

### Q9. What happens if an extra pair is supplied?

The full context no longer matches, so decryption fails.

### Q10. What is the difference between an encryption context and a KMS key policy?

An encryption context is authenticated metadata used during cryptographic operations. A key policy controls authorization to use or administer a KMS key.

### Q11. What is InvalidCiphertextException?

An error indicating that ciphertext or its authenticated data is invalid, missing, corrupted, or incompatible with the decryption request.

### Q12. What is AccessDeniedException?

An authorization failure indicating that the caller lacks required permission.

### Q13. Can correct IAM permissions guarantee successful decryption?

No. The ciphertext and encryption context must also be valid.

### Q14. Can IAM policies restrict encryption-context values?

Yes. AWS KMS supports encryption-context condition keys.

### Q15. Can encryption context be used with asymmetric KMS encryption?

No. The encryption-context parameter is used with symmetric cryptographic operations.

### Q16. Can KMS grant constraints restrict encryption context?

Yes. Grants support EncryptionContextEquals and EncryptionContextSubset constraints.

### Q17. Is a grant constraint mismatch the same as an authenticated decryption mismatch?

No. A grant constraint affects authorization, while an authenticated context mismatch affects cryptographic validation.

### Q18. Can CloudTrail show encryption context?

Yes. Encryption context may appear in plaintext in KMS CloudTrail events.

### Q19. Why should you avoid sensitive values in encryption context?

Because encryption-context values are not secret and can appear in audit logs.

### Q20. What should you investigate when decryption fails?

Check the exact error, application identity, KMS key, IAM/key policies, ciphertext integrity, and encryption context.

### Q21. Can a ciphertext checksum help?

Yes. It can show whether stored ciphertext bytes changed compared with a previously recorded checksum.

### Q22. Does an unchanged checksum prove the encryption context is correct?

No. It only verifies ciphertext byte integrity relative to the recorded checksum.

### Q23. Can you recover the original context directly from a KMS ciphertext blob?

Not through a general KMS API that returns the original custom context map. Applications should preserve enough nonsecret metadata to reconstruct it.

### Q24. How can Terraform help prevent this issue?

Terraform can manage KMS keys and access policies, while application configuration and deployment tests can validate encryption-context compatibility.

### Q25. How would you explain this lab in a Cloud Security Engineering interview?

I created a customer-managed AWS KMS symmetric encryption key and a dedicated application IAM role with least-privilege cryptographic permissions.

I encrypted a fabricated customer order using an encryption context containing the application name, environment, and order type.

After verifying a successful encryption and decryption baseline, I deliberately changed the encryption-context value and reproduced `InvalidCiphertextException`.

I also tested missing context pairs, incorrect capitalization, and additional pairs.

Each of these caused decryption to fail.

Then I reordered the original context pairs and demonstrated that decryption still worked.

I investigated IAM permissions, KMS key state, key policy, and ciphertext integrity to isolate the actual root cause.

I restored the original encryption context and successfully decrypted the existing ciphertext.

Finally, I verified a new recovery order, reviewed CloudTrail evidence, and safely cleaned up the resources.

This lab demonstrated authenticated encryption, KMS encryption-context troubleshooting, IAM investigation, root cause analysis, and least-privilege incident remediation.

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
│   └── README.md
│
├── 08-kms-grant-misconfiguration/
│   └── README.md
│
├── 09-kms-key-rotation-investigation/
│   └── README.md
│
└── 10-kms-encryption-context-mismatch/
    ├── README.md
    ├── .gitignore
    ├── role-trust.json
    ├── app-policy.json
    ├── lab10-resources.env
    ├── plaintext.txt
    ├── recovery-plaintext.txt
    ├── decrypted.txt
    ├── ciphertext.bin
    ├── recovery-ciphertext.bin
    │
    └── evidence/
        ├── key-created.json
        ├── key-baseline.json
        ├── key-policy-baseline.json
        ├── role-created.json
        ├── role-baseline.json
        ├── iam-policy-baseline.json
        ├── assumed-role.json
        ├── application-identity.json
        ├── baseline-encrypt.json
        ├── ciphertext.sha256
        ├── fault1-start.txt
        ├── fault1-decrypt.json
        ├── fault1-error.txt
        ├── fault2-decrypt.json
        ├── fault2-error.txt
        ├── fault3-decrypt.json
        ├── fault3-error.txt
        ├── fault4-decrypt.json
        ├── fault4-error.txt
        ├── iam-policy-during-fault.json
        ├── application-identity-fault.json
        ├── key-during-fault.json
        ├── key-policy-during-fault.json
        ├── cloudtrail-encrypt.json
        ├── cloudtrail-decrypt.json
        ├── recovery-encrypt.json
        ├── recovery-completed.txt
        ├── key-deletion-scheduled.json
        └── key-pending-deletion.json
```

### Recommended Public GitHub Structure

```text
10-kms-encryption-context-mismatch/
├── README.md
└── .gitignore
```

Generated policies, resource identifiers, plaintext, ciphertext, temporary credentials, and private troubleshooting evidence are excluded from Git.

The README provides the commands needed to reproduce the incident.

### Skills Demonstrated

- AWS KMS.
- Customer-managed symmetric keys.
- Authenticated encryption.
- Additional Authenticated Data.
- KMS encryption contexts.
- Case-sensitive matching.
- IAM application roles.
- AWS STS.
- Least-privilege authorization.
- KMS Encrypt and Decrypt.
- InvalidCiphertextException investigation.
- AccessDeniedException differentiation.
- Ciphertext integrity verification.
- AWS CLI v2.
- WSL2 Ubuntu.
- Linux Bash.
- jq JSON analysis.
- CloudTrail auditing.
- Controlled fault injection.
- Root cause analysis.
- Cryptographic recovery.
- Secure resource cleanup.

### Lessons Learned

This lab demonstrates that correct IAM permissions do not guarantee successful KMS decryption.

An encryption context is cryptographically bound to ciphertext.

Any change to the required context pairs can prevent authenticated decryption.

We created a customer-managed KMS key and an application IAM role with encryption and decryption permissions.

We established a healthy encryption baseline using a specific encryption context.

Next, we reproduced four failures by changing a value, removing a pair, changing capitalization, and adding an extra pair.

We confirmed that rearranging the same context pairs did not cause a failure.

We investigated IAM permissions, KMS key state, key policy, ciphertext integrity, and available CloudTrail evidence.

Finally, we restored the original context and verified successful decryption of both the original record and a new recovery record.

### Final Outcome

| Item | Expected Result |
|---|---|
| Incident ID | INC-KMS-010 |
| Scenario | KMS Encryption Context Mismatch |
| AWS Region | us-east-1 |
| Application | OrderService |
| KMS key | Customer-managed symmetric |
| IAM role | kms-lab10-app-role |
| Baseline | Successful Encrypt/Decrypt |
| Fault 1 | Incorrect value |
| Fault 2 | Missing pair |
| Fault 3 | Capitalization mismatch |
| Fault 4 | Extra pair |
| Fault error | InvalidCiphertextException |
| Control test | Reordered context succeeds |
| Root cause | Authenticated encryption-context mismatch |
| Remediation | Restore original context |
| Recovery | Successful Encrypt/Decrypt |
| IAM changes during remediation | None |
| Cleanup | IAM role deleted; key deletion scheduled |
| Incident Status | Resolved after validation |

### Final Conclusion

AWS KMS encryption context is an important security feature that connects authenticated encryption with application metadata.

Cloud Engineers and Cloud Security Engineers must understand that cryptographic authentication failures are different from authorization failures.

Correcting an encryption-context mismatch does not require unnecessarily expanding IAM permissions or replacing a healthy KMS key.

**Key Takeaway: When AWS KMS returns `InvalidCiphertextException`, investigate ciphertext integrity and the exact encryption context used during encryption. The same key-value pairs must be supplied during decryption, regardless of their order.**

---

## Official AWS Documentation

- [AWS KMS Developer Guide](https://docs.aws.amazon.com/kms/latest/developerguide/overview.html)
- [AWS KMS Encryption Context](https://docs.aws.amazon.com/kms/latest/developerguide/encrypt_context.html)
- [AWS KMS Decrypt API](https://docs.aws.amazon.com/kms/latest/APIReference/API_Decrypt.html)
- [AWS KMS Encrypt API](https://docs.aws.amazon.com/kms/latest/APIReference/API_Encrypt.html)
- [AWS CLI — Encrypt](https://docs.aws.amazon.com/cli/latest/reference/kms/encrypt.html)
- [AWS CLI — Decrypt](https://docs.aws.amazon.com/cli/latest/reference/kms/decrypt.html)
- [AWS KMS Condition Keys](https://docs.aws.amazon.com/kms/latest/developerguide/conditions-kms.html)
- [AWS KMS Key Policies](https://docs.aws.amazon.com/kms/latest/developerguide/key-policies.html)
- [AWS KMS Grants](https://docs.aws.amazon.com/kms/latest/developerguide/grants.html)
- [AWS KMS CloudTrail Logging](https://docs.aws.amazon.com/kms/latest/developerguide/logging-using-cloudtrail.html)
- [AWS KMS Key Deletion](https://docs.aws.amazon.com/kms/latest/developerguide/deleting-keys.html)
- [AWS KMS Pricing](https://aws.amazon.com/kms/pricing/)