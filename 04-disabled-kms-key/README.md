# Lab 04 — AWS KMS Disabled Key

**Production-Style AWS Cloud Engineering & Cloud Security Engineering Troubleshooting**

## Overview

This lab demonstrates how to investigate and resolve an AWS Key Management Service (AWS KMS) encryption and decryption outage caused by a disabled customer-managed KMS key.

AWS KMS is a managed cryptographic service that enables organizations to protect sensitive information using controlled encryption keys.

Cloud applications commonly use AWS KMS to secure data stored in Amazon S3, Amazon EBS, Amazon RDS, AWS Secrets Manager, and other AWS services.

However, encryption and decryption depend on more than IAM permissions and KMS key policies.

The KMS key must also be in an operational state that supports the requested cryptographic operation.

A customer-managed KMS key can be disabled by an authorized administrator using the AWS Management Console, AWS CLI, or AWS API.

When a key is disabled, cryptographic operations requiring that key become unavailable.

This can interrupt applications that depend on the key for encryption, decryption, and data-key generation.

In this lab, we simulate a production outage caused by accidentally disabling a customer-managed KMS key.

We first create a healthy AWS KMS environment with a dedicated application IAM role.

We encrypt and decrypt fabricated order information to establish the healthy baseline.

Next, we intentionally disable the KMS key.

The application begins receiving `DisabledException` errors when attempting encryption and decryption.

We investigate the key state, IAM permissions, key policy, CloudTrail events, and application error messages.

Finally, we re-enable the original KMS key, verify recovery of previously encrypted data, test new encryption operations, and safely clean up the lab resources.

**Primary Learning Outcome:** Understand AWS KMS key lifecycle states and troubleshoot production encryption outages caused by disabled customer-managed KMS keys.

---

## 01. Incident Metadata

| Item | Configuration |
|---|---|
| Incident ID | `INC-KMS-004` |
| Lab | 04 — Disabled KMS Key |
| Difficulty | Intermediate |
| Incident Category | KMS Key Availability Failure |
| Primary Service | AWS Key Management Service |
| Supporting Services | IAM, STS, CloudTrail |
| AWS Accounts | One |
| AWS Region | `us-east-1` |
| Operating System | WSL2 Ubuntu |
| Tools | AWS CLI v2, Bash, jq |
| KMS Key Type | Customer-managed symmetric |
| Key Specification | `SYMMETRIC_DEFAULT` |
| Key Usage | `ENCRYPT_DECRYPT` |
| KMS Alias | `alias/kms-lab04-app-key` |
| IAM Application Role | `kms-lab04-app-role` |
| IAM Policy | `KMSLab04AppPolicy` |
| STS Session | `KMSLab04Session` |
| Project Tag | `KMS-Troubleshooting-Lab04` |
| Healthy Baseline | ORD-4001 |
| Fault Injection Event | ORD-4002 |
| Recovery Event | ORD-4003 |
| Injected Fault | `DisableKey` |
| Expected Error | `DisabledException` |
| Root Cause | KMS key state changed to Disabled |
| Remediation | `EnableKey` |
| Cleanup | Delete IAM resources and schedule KMS key deletion |

### Incident Severity

**Simulated Severity:** SEV-2

### Potential Business Impact

- New application encryption requests fail.
- Decryption of existing ciphertext fails.
- Applications may become unavailable.
- Encrypted business records may be temporarily inaccessible.
- AWS services relying on the key may encounter failures.
- Background processing and scheduled jobs may stop.
- Customer-facing requests may fail.
- Security and operations teams must investigate key-state changes.

### Expected Outcome

After re-enabling the same customer-managed KMS key, authorized encryption and decryption requests succeed again.

---

## 02. Learning Objectives

By completing this lab, we practice:

1. AWS KMS fundamentals.
2. Customer-managed encryption keys.
3. Symmetric KMS encryption.
4. KMS key IDs and ARNs.
5. KMS aliases.
6. KMS key lifecycle states.
7. Enabled versus Disabled states.
8. `kms:DisableKey`.
9. `kms:EnableKey`.
10. `kms:DescribeKey`.
11. `kms:Encrypt`.
12. `kms:Decrypt`.
13. IAM application roles.
14. IAM identity-based policies.
15. KMS key policies.
16. AWS STS temporary credentials.
17. Application role assumption.
18. Baseline encryption and decryption.
19. Controlled key-state fault injection.
20. `DisabledException` troubleshooting.
21. Existing ciphertext recovery.
22. Key policy verification.
23. IAM permission verification.
24. AWS CloudTrail auditing.
25. Key-state incident investigation.
26. Root cause analysis.
27. Least-privilege remediation.
28. Security monitoring.
29. KMS cost management.
30. Safe KMS cleanup.

---

## 03. Production Incident Scenario

### Business Context

An e-commerce company operates an application called `OrderService`.

The application encrypts sensitive customer order information using a customer-managed AWS KMS key.

The application uses an IAM role with the following permissions:

```text
kms:Encrypt
kms:Decrypt
kms:DescribeKey
```

The application can encrypt new order data and decrypt previously encrypted records.

### Normal Operation

```text
OrderService
     |
     v
Application IAM Role
     |
     v
AWS KMS Encrypt / Decrypt
     |
     v
Enabled KMS Key
     |
     v
Successful Operation
```

### Incident Trigger

A security administrator accidentally disables the KMS key during a maintenance operation.

The IAM application role is unchanged.

The KMS key policy is unchanged.

The encrypted data remains intact.

However, the KMS key can no longer perform cryptographic operations.

### Observed Errors

```text
DisabledException
```

### Operational Symptoms

- Application encryption fails.
- Application decryption fails.
- KMS key still exists.
- KMS key ARN is unchanged.
- KMS key policy remains correct.
- IAM permissions remain correct.
- KMS key state is `Disabled`.
- CloudTrail may show a successful `DisableKey` event.

### Troubleshooting Objective

Identify the key-state failure and restore cryptographic availability without unnecessarily modifying IAM policies or creating a replacement KMS key.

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
  |               STS Temporary Credentials        |
  |                       |                        |
  |                       v                        |
  |                  AWS KMS Request               |
  |                       |                        |
  |            +----------+----------+             |
  |            |                     |             |
  |            v                     v             |
  |        IAM Policy           KMS Key Policy     |
  |            |                     |             |
  |            +----------+----------+             |
  |                       |                        |
  |                       v                        |
  |              Authorization Allowed             |
  |                       |                        |
  |                       v                        |
  |               KMS Key: Enabled                 |
  |                       |                        |
  |                       v                        |
  |               Encrypt / Decrypt                |
  |                       |                        |
  |                       v                        |
  |                    Success                     |
  |                                                |
  +------------------------------------------------+
```

### Component Responsibilities

| Component | Responsibility |
|---|---|
| OrderService | Requests cryptographic operations |
| IAM Application Role | Provides application identity |
| STS | Issues temporary credentials |
| IAM Policy | Authorizes application operations |
| KMS Key Policy | Controls key access |
| Customer-Managed KMS Key | Performs cryptographic operations |
| KMS Alias | Provides a friendly key identifier |
| CloudTrail | Audits management and supported cryptographic events |
| AWS CLI | Performs setup, testing, and investigation |

### Healthy State

```text
KeyState = Enabled

kms:Encrypt = Allowed

kms:Decrypt = Allowed

KeyPolicy = Correct

Ciphertext = Valid
```

### Expected Result

Both encryption and decryption succeed.

---

## 05. Faulty Architecture

```text
                   OrderService
                        |
                        v
                  IAM Application Role
                        |
                        v
                  IAM Permissions
                  Encrypt = ALLOW
                  Decrypt = ALLOW
                        |
                        v
                    AWS KMS
                        |
                        v
                Customer-Managed Key
                        |
                        v
                  KeyState: Disabled
                        |
                        X
               Cryptographic Operation
                        |
                        v
                 DisabledException
                        |
                        v
                  Application Failure
```

### Failure Isolation

| Component | State |
|---|---|
| AWS account | Correct |
| AWS Region | Correct |
| Application IAM role | Exists |
| STS role assumption | Successful |
| IAM Encrypt permission | Allowed |
| IAM Decrypt permission | Allowed |
| KMS key policy | Unchanged |
| KMS key ARN | Correct |
| KMS key | Exists |
| KMS key state | Disabled |
| Original ciphertext | Intact |
| Encryption | Failed |
| Decryption | Failed |

### Important Lesson

An IAM allow permission cannot override a KMS key state that prevents cryptographic operations.

---

## 06. Understanding AWS KMS Key States

AWS KMS keys have lifecycle states that determine which operations are available.

### Common Key States

| Key State | Description |
|---|---|
| `Enabled` | Key is available for supported cryptographic operations |
| `Disabled` | Cryptographic operations using the key are unavailable |
| `PendingDeletion` | Key is scheduled for permanent deletion |
| `PendingImport` | Key is waiting for imported key material |
| `Unavailable` | External backing key material or key store is unavailable |
| `Creating` | Key creation is in progress |

Some states are relevant only to specific key types and configurations.

### Enabled State

```text
KeyState = Enabled
       |
       v
Authorized Cryptographic Operations
       |
       v
Success
```

### Disabled State

```text
KeyState = Disabled
       |
       X
Encrypt / Decrypt
       |
       v
DisabledException
```

### PendingDeletion State

```text
KeyState = PendingDeletion
       |
       v
Deletion Waiting Period
       |
       X
Cryptographic Operations Unavailable
```

### Important

A disabled KMS key is not deleted.

Its key identity and key material remain associated with the key.

The key can be re-enabled if the caller is authorized and the key is eligible.

---

## 07. Disabled Key vs. Deleted Key

Disabling and deleting a KMS key are different operations.

| Feature | Disabled Key | Deleted Key |
|---|---|---|
| Key still exists | Yes | No |
| Key ID preserved | Yes | No usable key remains |
| Key ARN preserved | Yes | No usable key remains |
| Cryptographic operations | Unavailable | Unavailable |
| Can be re-enabled directly | Yes | No |
| Requires deletion waiting period | No | Yes, before permanent deletion |
| Existing ciphertext recoverable | After re-enabling, if otherwise valid | Generally unrecoverable without another valid recovery mechanism |

### Disabled Key

An administrator can re-enable the key using:

```bash
aws kms enable-key \
  --key-id KEY_ID
```

### Scheduled Key Deletion

An administrator can schedule deletion using:

```bash
aws kms schedule-key-deletion \
  --key-id KEY_ID \
  --pending-window-in-days 7
```

### Production Security Lesson

Never confuse a temporarily disabled KMS key with a permanently deleted key.

Permanent deletion can make encrypted data unrecoverable.

---

## 08. Understanding KMS Authorization vs. Key Availability

Successful KMS encryption requires both authorization and a usable KMS key.

### Authorization Controls

- IAM identity-based policies.
- KMS key policies.
- KMS grants.
- Applicable organizational restrictions.
- Applicable policy conditions.

### Key Availability

- The key must exist.
- The key must be in a compatible state.
- The requested cryptographic operation must be supported.
- Required key material must be available.

### Healthy Request

```text
IAM Authorization = ALLOW

KMS Key Policy = ALLOW

KMS Key State = ENABLED

Result = SUCCESS
```

### Disabled-Key Request

```text
IAM Authorization = ALLOW

KMS Key Policy = ALLOW

KMS Key State = DISABLED

Result = FAILURE
```

### Troubleshooting Principle

Do not immediately modify IAM policies when AWS KMS returns a cryptographic error.

First identify the actual error and inspect the key state.

---

## 09. Prerequisites and Safety

### Required Environment

- AWS sandbox account.
- WSL2 Ubuntu.
- AWS CLI v2.
- Bash.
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
kms:DisableKey
kms:EnableKey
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

These are relevant API operations, not a complete IAM administrator policy.

### Safety Rules

1. Use a sandbox account.
2. Create a dedicated KMS lab key.
3. Never disable production KMS keys.
4. Never disable an unrelated key.
5. Verify key ARN and tags before fault injection.
6. Preserve baseline ciphertext.
7. Keep temporary credentials private.
8. Keep local plaintext and ciphertext out of Git.
9. Re-enable the key before recovery tests.
10. Schedule deletion only after verifying the key is disposable.

### Cost Warning

Customer-managed KMS keys can incur charges.

AWS requires a 7–30-day waiting period before permanent key deletion.

---

## 10. Prepare WSL2 Ubuntu

### Step 1 — Open Repository

```bash
cd ~/aws-kms-troubleshooting-labs
```

### Step 2 — Create Lab Directory

```bash
mkdir -p 04-disabled-kms-key

cd 04-disabled-kms-key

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

Install if needed:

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

export AWS_PAGER=""
```

### Step 7 — Retrieve AWS Account ID

```bash
export ACCOUNT_ID=$(aws sts get-caller-identity \
  --query Account \
  --output text)
```

### Step 8 — Verify Environment

```bash
echo "AWS Account: $ACCOUNT_ID"

echo "AWS Region: $AWS_REGION"
```

Confirm that this is the intended sandbox account.

---

## 11. Configure Lab Variables

### Step 1 — Define Resource Names

```bash
export KEY_ALIAS="alias/kms-lab04-app-key"

export ROLE_NAME="kms-lab04-app-role"

export POLICY_NAME="KMSLab04AppPolicy"

export PROJECT_TAG="KMS-Troubleshooting-Lab04"
```

### Step 2 — Define IAM Role ARN

```bash
export ROLE_ARN="arn:aws:iam::${ACCOUNT_ID}:role/${ROLE_NAME}"
```

### Step 3 — Verify Variables

```bash
echo "$KEY_ALIAS"

echo "$ROLE_NAME"

echo "$POLICY_NAME"

echo "$ROLE_ARN"
```

### Step 4 — Create `.gitignore`

```bash
cat > .gitignore <<'EOF'
# Private troubleshooting evidence
evidence/

# Generated configuration
role-trust.json
app-policy.json
lab04-resources.env

# Local test data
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

### Result

Temporary credentials, generated policies, private evidence, and local test data are excluded from Git.

---

## 12. Verify Resources Do Not Already Exist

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

For a fresh lab, these resources should not exist.

If they already exist, verify ownership before continuing.

Never overwrite unrelated resources.

---

## 13. Create Customer-Managed KMS Key

### Step 1 — Create Symmetric KMS Key

```bash
aws kms create-key \
  --description "Lab 04 - Disabled KMS Key Troubleshooting" \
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

### Step 4 — Verify Identifiers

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
  --key-id "$KEY_ID" \
  --region "$AWS_REGION" \
  > evidence/key-baseline.json
```

### Step 7 — Inspect Metadata

```bash
jq '{
  KeyId: .KeyMetadata.KeyId,
  Arn: .KeyMetadata.Arn,
  KeyState: .KeyMetadata.KeyState,
  Enabled: .KeyMetadata.Enabled,
  KeyUsage: .KeyMetadata.KeyUsage,
  KeySpec: .KeyMetadata.KeySpec
}' evidence/key-baseline.json
```

### Step 8 — Verify Key Is Enabled

```bash
jq -e '
  .KeyMetadata.KeyState == "Enabled"
  and .KeyMetadata.Enabled == true
  and .KeyMetadata.KeyUsage == "ENCRYPT_DECRYPT"
' evidence/key-baseline.json
```

Expected:

```text
true
```

### Result

A customer-managed symmetric KMS key is enabled and ready for application encryption.

---

## 14. Inspect KMS Key Policy

### Step 1 — Retrieve Original Key Policy

```bash
aws kms get-key-policy \
  --key-id "$KEY_ID" \
  --policy-name default \
  --query Policy \
  --output text \
  --region "$AWS_REGION" \
  > evidence/key-policy-baseline.json
```

### Step 2 — Validate JSON

```bash
jq empty evidence/key-policy-baseline.json
```

Expected: no output.

### Step 3 — Inspect Policy

```bash
jq . evidence/key-policy-baseline.json
```

### Expected Behavior

The default programmatic key policy enables the AWS account to delegate KMS permissions through IAM policies.

### Important

This lab does not modify the KMS key policy.

The key policy remains unchanged before, during, and after the outage.

This allows us to isolate the incident to the key state.

---

## 15. Create Application IAM Role

### Step 1 — Generate Role Trust Policy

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

This simplified trust relationship is for an isolated same-account lab.

The setup identity also needs `sts:AssumeRole` authorization.

Production roles should trust specific application principals.

### Step 2 — Create IAM Role

```bash
aws iam create-role \
  --role-name "$ROLE_NAME" \
  --assume-role-policy-document file://role-trust.json \
  --tags "Key=Project,Value=$PROJECT_TAG" \
  > evidence/role-created.json
```

### Step 3 — Generate IAM Permissions Policy

```bash
jq -n \
  --arg key "$KEY_ARN" \
  '{
    Version: "2012-10-17",
    Statement: [
      {
        Sid: "AllowApplicationKMSOperations",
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
    and (.Action | index("kms:DescribeKey"))
  )
' evidence/iam-policy-baseline.json
```

Expected:

```text
true
```

### Important Security Design

The application role does not receive:

```text
kms:DisableKey
kms:EnableKey
kms:ScheduleKeyDeletion
```

Those lifecycle-management operations are reserved for authorized administrators.

---

## 16. Assume Application Role

### Step 1 — Assume Role

```bash
aws sts assume-role \
  --role-arn "$ROLE_ARN" \
  --role-session-name KMSLab04Session \
  --duration-seconds 3600 \
  > evidence/assumed-role.json
```

Allow IAM propagation if the newly created role is not immediately assumable.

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

### Step 4 — Inspect Role ARN

```bash
jq -r '.Arn' \
  evidence/application-identity.json
```

Expected ARN format:

```text
arn:aws:sts::ACCOUNT_ID:assumed-role/kms-lab04-app-role/KMSLab04Session
```

### Security Note

Keep `evidence/assumed-role.json` private.

It contains temporary AWS credentials.

Do not commit or share it.

If the credentials expire, assume the role again and recreate the `app_aws` function if needed.

---

## 17. Establish Healthy Baseline — ORD-4001

### Step 1 — Create Plaintext

```bash
cat > plaintext.txt <<'EOF'
Order ID: ORD-4001
Customer: Test Customer
Amount: 150 USD
Application: OrderService
Status: BASELINE
EOF
```

### Step 2 — Preserve Baseline Plaintext

```bash
cp plaintext.txt baseline-plaintext.txt
```

This allows us to verify the original data after the key is re-enabled.

### Step 3 — Encrypt Using Application Role

```bash
app_aws kms encrypt \
  --key-id "$KEY_ARN" \
  --plaintext fileb://plaintext.txt \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  > evidence/baseline-encrypt.json
```

### Step 4 — Verify Encryption Response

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

### Step 8 — Save Ciphertext Checksum

```bash
sha256sum ciphertext.bin \
  > evidence/ciphertext.sha256
```

### Step 9 — Verify Checksum

```bash
sha256sum -c evidence/ciphertext.sha256
```

Expected:

```text
ciphertext.bin: OK
```

### Baseline Verification Matrix

| Component | Expected |
|---|---|
| KMS key | Enabled |
| IAM application role | Assumable |
| IAM Encrypt permission | Allowed |
| IAM Decrypt permission | Allowed |
| KMS key policy | Healthy |
| Baseline order | ORD-4001 |
| Encryption | Successful |
| Decryption | Successful |
| Plaintext verification | Matched |

**Do not inject the fault until the healthy baseline succeeds.**

---

## 18. Fault Injection — Disable KMS Key

### Objective

Disable the customer-managed KMS key while leaving the IAM policy, key policy, and ciphertext unchanged.

### Step 1 — Record Fault Timestamp

```bash
date -u '+%Y-%m-%dT%H:%M:%SZ' \
  > evidence/fault-start.txt
```

### Step 2 — Verify Key Ownership

```bash
aws kms list-resource-tags \
  --key-id "$KEY_ID" \
  --region "$AWS_REGION" \
  > evidence/key-tags-before-fault.json
```

### Step 3 — Inspect Tags

```bash
jq '.Tags' \
  evidence/key-tags-before-fault.json
```

Confirm:

```text
Project = KMS-Troubleshooting-Lab04
```

### Step 4 — Verify Key ARN

```bash
echo "$KEY_ARN"
```

### Step 5 — Disable the KMS Key

Run with the setup administrator identity, not the application role.

```bash
aws kms disable-key \
  --key-id "$KEY_ID" \
  --region "$AWS_REGION"
```

### Step 6 — Retrieve Key State

```bash
aws kms describe-key \
  --key-id "$KEY_ID" \
  --region "$AWS_REGION" \
  > evidence/key-disabled.json
```

### Step 7 — Verify Disabled State

```bash
jq -e '
  .KeyMetadata.KeyState == "Disabled"
  and .KeyMetadata.Enabled == false
' evidence/key-disabled.json
```

Expected:

```text
true
```

### Step 8 — Inspect Key State

```bash
jq '{
  KeyId: .KeyMetadata.KeyId,
  KeyState: .KeyMetadata.KeyState,
  Enabled: .KeyMetadata.Enabled
}' evidence/key-disabled.json
```

Expected relevant values:

```text
KeyState = Disabled
Enabled = false
```

### Fault Result

```text
Customer-Managed KMS Key
           |
           v
       DisableKey
           |
           v
     KeyState: Disabled
           |
           X
     Encrypt / Decrypt
```

---

## 19. Reproduce Encryption Failure — ORD-4002

### Step 1 — Create New Application Data

```bash
cat > plaintext.txt <<'EOF'
Order ID: ORD-4002
Application: OrderService
Status: NEW_ENCRYPTION_FAILURE
EOF
```

### Step 2 — Attempt Encryption

```bash
app_aws kms encrypt \
  --key-id "$KEY_ARN" \
  --plaintext fileb://plaintext.txt \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  > evidence/fault-encrypt-response.json \
  2> evidence/fault-encrypt-error.txt
```

The command is expected to fail.

### Step 3 — Inspect Error

```bash
cat evidence/fault-encrypt-error.txt
```

Expected error classification:

```text
DisabledException
```

### Step 4 — Verify Failure

```bash
grep -q "DisabledException" \
  evidence/fault-encrypt-error.txt \
  && echo "ENCRYPTION FAILURE REPRODUCED"
```

Expected:

```text
ENCRYPTION FAILURE REPRODUCED
```

### Step 5 — Verify Key Remains Disabled

```bash
aws kms describe-key \
  --key-id "$KEY_ID" \
  --query KeyMetadata.KeyState \
  --output text \
  --region "$AWS_REGION"
```

Expected:

```text
Disabled
```

### Failure Explanation

```text
Application Requests Encrypt
             |
             v
IAM Permission = Allowed
             |
             v
KMS Key State = Disabled
             |
             X
DisabledException
```

### Important

The application cannot encrypt new data because the key is disabled.

The failure is not caused by missing IAM permissions.

---

## 20. Reproduce Decryption Failure

### Scenario

The application attempts to decrypt ciphertext created before the KMS key was disabled.

### Step 1 — Verify Original Ciphertext Integrity

```bash
sha256sum -c evidence/ciphertext.sha256
```

Expected:

```text
ciphertext.bin: OK
```

### Step 2 — Attempt Decryption

```bash
app_aws kms decrypt \
  --ciphertext-blob fileb://ciphertext.bin \
  --key-id "$KEY_ARN" \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  > evidence/fault-decrypt-response.json \
  2> evidence/fault-decrypt-error.txt
```

### Step 3 — Inspect Error

```bash
cat evidence/fault-decrypt-error.txt
```

Expected:

```text
DisabledException
```

### Step 4 — Verify Decryption Failure

```bash
grep -q "DisabledException" \
  evidence/fault-decrypt-error.txt \
  && echo "DECRYPTION FAILURE REPRODUCED"
```

Expected:

```text
DECRYPTION FAILURE REPRODUCED
```

### Step 5 — Confirm Ciphertext Is Unchanged

```bash
sha256sum -c evidence/ciphertext.sha256
```

Expected:

```text
ciphertext.bin: OK
```

### Investigation Meaning

The ciphertext remains intact.

The application role remains authorized.

However, the disabled key cannot perform the requested decryption.

### Business Impact

Disabling a KMS key may prevent applications and integrated AWS services from decrypting data protected by that key.

The exact impact depends on the service, its encryption design, and whether it has cached data keys.

---

## 21. Investigate KMS Key State and IAM Permissions

### Part A — KMS Key Investigation

#### Step 1 — Retrieve Current Key Metadata

```bash
aws kms describe-key \
  --key-id "$KEY_ID" \
  --region "$AWS_REGION" \
  > evidence/key-investigation.json
```

#### Step 2 — Inspect Metadata

```bash
jq '{
  KeyId: .KeyMetadata.KeyId,
  Arn: .KeyMetadata.Arn,
  KeyState: .KeyMetadata.KeyState,
  Enabled: .KeyMetadata.Enabled,
  KeyUsage: .KeyMetadata.KeyUsage,
  KeySpec: .KeyMetadata.KeySpec
}' evidence/key-investigation.json
```

#### Step 3 — Compare Key States

```bash
jq -r '.KeyMetadata.KeyState' \
  evidence/key-baseline.json

jq -r '.KeyMetadata.KeyState' \
  evidence/key-investigation.json
```

Expected:

```text
Enabled
Disabled
```

#### Step 4 — Compare Key IDs

```bash
jq -r '.KeyMetadata.KeyId' \
  evidence/key-baseline.json

jq -r '.KeyMetadata.KeyId' \
  evidence/key-investigation.json
```

Expected: identical IDs.

### Part B — IAM Policy Investigation

#### Step 5 — Retrieve Current IAM Policy

```bash
aws iam get-role-policy \
  --role-name "$ROLE_NAME" \
  --policy-name "$POLICY_NAME" \
  > evidence/iam-policy-during-fault.json
```

#### Step 6 — Compare IAM Policies

```bash
diff -u \
  evidence/iam-policy-baseline.json \
  evidence/iam-policy-during-fault.json
```

Expected: no meaningful differences.

#### Step 7 — Verify Encrypt Permission Remains

```bash
jq -e '
  any(.PolicyDocument.Statement[];
    .Effect == "Allow"
    and (.Action | index("kms:Encrypt"))
  )
' evidence/iam-policy-during-fault.json
```

Expected:

```text
true
```

#### Step 8 — Verify Decrypt Permission Remains

```bash
jq -e '
  any(.PolicyDocument.Statement[];
    .Effect == "Allow"
    and (.Action | index("kms:Decrypt"))
  )
' evidence/iam-policy-during-fault.json
```

Expected:

```text
true
```

### Findings

| Component | Investigation Result |
|---|---|
| Application role | Correct |
| IAM Encrypt permission | Present |
| IAM Decrypt permission | Present |
| KMS key ID | Unchanged |
| KMS key ARN | Unchanged |
| KMS key state | Disabled |
| Original ciphertext | Valid |
| Root cause indicator | Disabled key |

---

## 22. Investigate Key Policy and CloudTrail

### Part A — Key Policy Verification

#### Step 1 — Retrieve Current Key Policy

```bash
aws kms get-key-policy \
  --key-id "$KEY_ID" \
  --policy-name default \
  --query Policy \
  --output text \
  --region "$AWS_REGION" \
  > evidence/key-policy-during-fault.json
```

#### Step 2 — Compare Original and Current Policies

```bash
diff -u \
  evidence/key-policy-baseline.json \
  evidence/key-policy-during-fault.json
```

Expected: no differences.

### Key Policy Conclusion

The key policy has not changed.

The disabled key state is responsible for the failure.

### Part B — CloudTrail Investigation

#### Step 3 — Query DisableKey Events

```bash
aws cloudtrail lookup-events \
  --lookup-attributes \
    AttributeKey=EventName,AttributeValue=DisableKey \
  --max-results 50 \
  --region "$AWS_REGION" \
  > evidence/cloudtrail-disable-key.json
```

#### Step 4 — Inspect DisableKey Events

```bash
jq -r '.Events[]?.CloudTrailEvent' \
  evidence/cloudtrail-disable-key.json |
jq -c '{
  eventTime,
  eventSource,
  eventName,
  userIdentity,
  requestParameters,
  errorCode
}'
```

Look for:

```text
eventSource = kms.amazonaws.com
eventName = DisableKey
```

Verify that the event references the Lab 04 KMS key.

#### Step 5 — Query Decrypt Events

```bash
aws cloudtrail lookup-events \
  --lookup-attributes \
    AttributeKey=EventName,AttributeValue=Decrypt \
  --max-results 50 \
  --region "$AWS_REGION" \
  > evidence/cloudtrail-decrypt.json
```

#### Step 6 — Inspect Decrypt Errors

```bash
jq -r '.Events[]?.CloudTrailEvent' \
  evidence/cloudtrail-decrypt.json |
jq -c '
  select(.eventSource == "kms.amazonaws.com")
  | {
      eventTime,
      eventName,
      errorCode,
      errorMessage,
      requestParameters
    }
'
```

Look for failed Decrypt operations associated with the affected key.

### CloudTrail Considerations

- CloudTrail records may be delayed.
- Some events may be excluded by logging configuration.
- The lookup may return unrelated account events.
- Verify the key ID and caller identity.
- Do not assume an empty lookup proves an event did not occur.

### Incident Timeline

```text
ORD-4001 Encryption Successful
              |
              v
       DisableKey Called
              |
              v
      KeyState = Disabled
              |
              v
ORD-4002 Encryption Failed
              |
              v
Existing Decryption Failed
              |
              v
     CloudTrail Investigation
```

---

## 23. Root Cause Analysis — Five Whys

### Root Cause Summary

| Item | Finding |
|---|---|
| Incident | INC-KMS-004 |
| Affected service | AWS KMS |
| Failed operations | Encrypt and Decrypt |
| Application IAM role | Correct |
| IAM authorization | Correct |
| Key policy | Unchanged |
| Ciphertext | Intact |
| Key state | Disabled |
| Responsible API | DisableKey |
| Root cause | Administrative key-state change |
| Remediation | EnableKey |

### Five Whys

**Why 1 — Why did encryption and decryption fail?**

The KMS key was disabled.

**Why 2 — Why did AWS KMS reject the operations?**

AWS KMS does not permit these cryptographic operations using a key in the Disabled state.

**Why 3 — Why was the key disabled?**

The authorized lab administrator executed `DisableKey`.

**Why 4 — Why didn't valid IAM permissions solve the failure?**

IAM permissions authorize actions, but they cannot make a disabled key operational.

**Why 5 — How can a company prevent this incident?**

Restrict key lifecycle permissions, monitor key-state changes, use change approval, document key dependencies, and implement recovery procedures.

### Root Cause Diagram

```text
Administrative Key-State Change
              |
              v
          DisableKey
              |
              v
      KMS Key Disabled
              |
              v
Application Encryption Request
              |
              X
      DisabledException
              |
              v
    Application Encryption Outage
```

### Root Cause Conclusion

The application failed because its KMS key was disabled, not because of incorrect IAM permissions, key policy statements, or ciphertext.

---

## 24. Remediation — Re-enable KMS Key

### Important Production Safety

Before enabling a disabled production key, confirm whether the key was intentionally disabled as part of security containment.

Re-enabling a key without authorization could undermine an active incident response.

For this isolated lab, the disable operation was intentional fault injection.

### Step 1 — Verify Key ID

```bash
echo "$KEY_ID"

echo "$KEY_ARN"
```

### Step 2 — Enable Key

Run with the setup administrator identity.

```bash
aws kms enable-key \
  --key-id "$KEY_ID" \
  --region "$AWS_REGION"
```

### Step 3 — Retrieve Key Metadata

```bash
aws kms describe-key \
  --key-id "$KEY_ID" \
  --region "$AWS_REGION" \
  > evidence/key-reenabled.json
```

### Step 4 — Verify Enabled State

```bash
jq -e '
  .KeyMetadata.KeyState == "Enabled"
  and .KeyMetadata.Enabled == true
' evidence/key-reenabled.json
```

Expected:

```text
true
```

### Step 5 — Verify Key ID Is Unchanged

```bash
jq -r '.KeyMetadata.KeyId' \
  evidence/key-baseline.json

jq -r '.KeyMetadata.KeyId' \
  evidence/key-reenabled.json
```

Expected: identical IDs.

### Remediation Result

```text
Disabled KMS Key
       |
       v
     EnableKey
       |
       v
KeyState = Enabled
       |
       v
Cryptographic Operations Available
```

### Important

Re-enabling the key does not create a replacement key.

The original key ID and ARN remain the same.

---

## 25. Recovery Verification — Existing Data and ORD-4003

### Part A — Verify Existing ORD-4001 Data

#### Step 1 — Verify Ciphertext Checksum

```bash
sha256sum -c evidence/ciphertext.sha256
```

Expected:

```text
ciphertext.bin: OK
```

#### Step 2 — Decrypt Original Ciphertext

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

#### Step 3 — Compare Against Preserved Baseline

```bash
cmp -s baseline-plaintext.txt decrypted.txt \
  && echo "EXISTING DATA RECOVERED"
```

Expected:

```text
EXISTING DATA RECOVERED
```

### Part B — Verify New ORD-4003 Encryption

#### Step 4 — Create Recovery Plaintext

```bash
cat > plaintext.txt <<'EOF'
Order ID: ORD-4003
Customer: Test Customer
Application: OrderService
Status: RECOVERY
EOF
```

#### Step 5 — Encrypt New Data

```bash
app_aws kms encrypt \
  --key-id "$KEY_ARN" \
  --plaintext fileb://plaintext.txt \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  > evidence/recovery-encrypt.json
```

#### Step 6 — Verify Encryption

```bash
jq -e '
  .CiphertextBlob != null
  and .KeyId != null
' evidence/recovery-encrypt.json
```

Expected:

```text
true
```

#### Step 7 — Decode New Ciphertext

```bash
jq -r '.CiphertextBlob' \
  evidence/recovery-encrypt.json |
base64 --decode > ciphertext.bin
```

#### Step 8 — Decrypt New Ciphertext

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

#### Step 9 — Verify Plaintext

```bash
cmp -s plaintext.txt decrypted.txt \
  && echo "RECOVERY SUCCESSFUL"
```

Expected:

```text
RECOVERY SUCCESSFUL
```

#### Step 10 — Save Recovery Timestamp

```bash
date -u '+%Y-%m-%dT%H:%M:%SZ' \
  > evidence/recovery-completed.txt
```

### Final Verification Matrix

| Component | Baseline | Fault | Recovery |
|---|---|---|---|
| Key state | Enabled | Disabled | Enabled |
| IAM policy | Correct | Correct | Correct |
| Key policy | Correct | Correct | Correct |
| Key ID | Original | Unchanged | Unchanged |
| Encryption | Successful | Failed | Successful |
| Decryption | Successful | Failed | Successful |
| Existing ciphertext | Usable | Unusable through KMS | Usable again |
| Application order | ORD-4001 | ORD-4002 | ORD-4003 |

### Recovery Conclusion

Re-enabling the original KMS key restored authorized encryption and decryption.

Existing ciphertext remained valid and did not require re-encryption.

---

## 26. Additional Production Failure Scenarios

### Scenario A — Disabled Key Used by Amazon S3

An application may fail to upload or retrieve objects encrypted using SSE-KMS.

**Investigation:** Check the bucket encryption configuration, the relevant KMS key, and the exact S3/KMS error.

### Scenario B — Disabled Key Used by EBS

An encrypted Amazon EBS volume or snapshot workflow may fail when AWS must use the disabled KMS key.

**Investigation:** Check volume or snapshot encryption configuration, key state, and relevant EC2/EBS errors.

### Scenario C — Disabled Key Used by RDS

A database encrypted with a customer-managed KMS key may experience availability or recovery problems when the key becomes inaccessible.

**Investigation:** Check the database status, encryption key ARN, and KMS key state.

### Scenario D — Key Pending Deletion

A key may be unavailable because deletion was scheduled.

**Investigation:**

```bash
aws kms describe-key \
  --key-id "$KEY_ID" \
  --query 'KeyMetadata.[KeyState,DeletionDate]' \
  --output table
```

### Scenario E — Key Policy AccessDenied

The key is enabled but an application lacks authorization.

**Investigation:** Inspect IAM permissions and the KMS key policy.

### Scenario F — Incorrect KMS Key ARN

An application references the wrong key.

**Investigation:** Verify key ARN, Region, and account.

### General Troubleshooting Workflow

```text
KMS Operation Failed
          |
          v
Identify Error Code
          |
          v
Verify Caller Identity
          |
          v
Verify Key ARN and Region
          |
          v
Describe KMS Key
          |
          v
Check KeyState
          |
          v
Inspect IAM and Key Policy
          |
          v
Review CloudTrail
          |
          v
Confirm Root Cause
          |
          v
Apply Approved Remediation
          |
          v
Verify Recovery
```

---

## 27. Cloud Security Engineering and Prevention

### Least-Privilege Key Administration

Only authorized administrators should have `kms:DisableKey` and `kms:EnableKey`.

Applications generally require only cryptographic permissions.

### Separation of Duties

Separate KMS key administrators from application identities.

### CloudTrail Monitoring

Monitor:

```text
DisableKey
EnableKey
ScheduleKeyDeletion
CancelKeyDeletion
PutKeyPolicy
```

### EventBridge Security Alerts

Consider creating EventBridge rules that match CloudTrail key-state management events.

Targets may include SNS, Lambda, or incident management systems.

### Change Management

Require review and approval before disabling keys used by production workloads.

### Infrastructure as Code

Use Terraform or CloudFormation to manage approved KMS configurations and related monitoring.

### Key Dependency Tracking

Maintain documentation showing which workloads depend on each KMS key.

### Recovery Procedures

Document how to safely re-enable keys after approved investigation.

### Monitoring Matrix

| Control | Purpose |
|---|---|
| IAM least privilege | Restrict key lifecycle operations |
| CloudTrail | Audit key changes |
| EventBridge alerts | Detect DisableKey events |
| Change approval | Prevent accidental disabling |
| KMS key inventory | Track application dependencies |
| Recovery runbooks | Reduce incident recovery time |
| Encryption smoke tests | Validate application functionality |
| Key deletion monitoring | Prevent accidental data loss |

### Security Lesson

KMS key availability is an important part of cloud security and reliability.

A key-state change can affect multiple applications without changing their IAM permissions.

---

## 28. Cost Management and Comprehensive Cleanup

### Cost Considerations

| Resource | Potential Cost |
|---|---|
| Customer-managed KMS key | Key-related charges |
| KMS Encrypt | API request charges |
| KMS Decrypt | API request charges |
| CloudTrail | Applicable logging and storage charges |
| IAM role | No separate IAM role charge |
| STS role assumption | No separate charge for this lab |

### Step 1 — Save Resource Variables

```bash
cat > lab04-resources.env <<EOF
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

chmod 600 lab04-resources.env
```

Restore variables later:

```bash
source lab04-resources.env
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
KMS-Troubleshooting-Lab04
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

### Step 7 — Schedule Deletion of Disposable Key

**Only perform this step after confirming that the key protects no data that must be retained.**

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

### Important Key Deletion Warning

AWS KMS requires a 7–30-day waiting period before permanent key deletion.

Scheduling deletion does not immediately remove the key.

A key in `PendingDeletion` is unavailable for cryptographic operations.

If deletion must be canceled, an authorized administrator can call `CancelKeyDeletion` before the deletion date and then enable the key as appropriate.

### Step 9 — Remove Local Test Data

```bash
rm -f plaintext.txt

rm -f baseline-plaintext.txt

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

### Cleanup Matrix

| Resource | Expected State |
|---|---|
| IAM Application Role | Deleted |
| IAM Inline Policy | Deleted |
| KMS Alias | Deleted |
| Customer-Managed KMS Key | PendingDeletion |
| Temporary Credentials File | Deleted |
| Local Plaintext | Deleted |
| Baseline Plaintext | Deleted |
| Local Ciphertext | Deleted |
| Decrypted Data | Deleted |
| Sanitized Evidence | Retained privately |

---

## 29. Interview Preparation — Questions and Answers

### Q1. What happens when a KMS key is disabled?

AWS KMS prevents cryptographic operations that require the disabled key.

### Q2. What causes DisabledException?

A cryptographic operation attempts to use a KMS key that is disabled.

### Q3. Does disabling a KMS key delete its key material?

No. Disabling and deleting are different lifecycle operations.

### Q4. Can an application encrypt data using a disabled KMS key?

No. Encryption requiring the disabled key fails.

### Q5. Can an application decrypt existing ciphertext using a disabled key?

No. Decryption requiring that key is unavailable until the key is re-enabled.

### Q6. How do you check KMS key state?

Use `aws kms describe-key`.

### Q7. Which field shows the state?

`KeyMetadata.KeyState`.

### Q8. How do you disable a customer-managed KMS key?

Use `aws kms disable-key --key-id KEY_ID`.

### Q9. How do you re-enable a disabled key?

Use `aws kms enable-key --key-id KEY_ID`.

### Q10. Does re-enabling a key create a new key?

No. It restores the existing key's operational state.

### Q11. Does enabling a key change its ARN?

No. The key ARN remains unchanged.

### Q12. Why didn't the application IAM permissions fix the problem?

A key must be in a compatible operational state, even when the caller is authorized.

### Q13. What is the difference between Disabled and PendingDeletion?

A disabled key can be re-enabled directly. A key pending deletion is scheduled for destruction and requires cancellation of deletion before normal use can resume.

### Q14. Can a disabled KMS key impact Amazon S3?

Yes. Requests requiring the disabled key for SSE-KMS operations may fail.

### Q15. Can a disabled KMS key impact Amazon EBS?

Yes. EBS workflows requiring the unavailable key may fail.

### Q16. Can a disabled KMS key impact Amazon RDS?

Yes. Databases and workflows depending on the key can experience availability problems.

### Q17. How does CloudTrail help?

It can record `DisableKey`, `EnableKey`, and related KMS operations.

### Q18. Which IAM permissions should be restricted?

Key lifecycle permissions such as `kms:DisableKey`, `kms:EnableKey`, and `kms:ScheduleKeyDeletion`.

### Q19. Should an ordinary application role have DisableKey permission?

Usually no. Application roles should normally receive only the cryptographic permissions they require.

### Q20. What happens to existing ciphertext when a key is disabled?

The ciphertext remains unchanged, but KMS decryption requiring the disabled key becomes unavailable.

### Q21. Can ciphertext become usable again after re-enabling the key?

Yes, when the ciphertext is valid and the caller remains authorized.

### Q22. How would you detect accidental key disabling?

Monitor CloudTrail management events and consider EventBridge alerts.

### Q23. How does infrastructure as code help?

It supports reviewed, repeatable configurations and can help detect unwanted changes.

### Q24. What should you check before re-enabling a key in production?

Confirm that the key was disabled unintentionally and that restoring access is approved.

### Q25. How would you explain this lab in a Cloud Security Engineering interview?

I created a customer-managed AWS KMS key and an application IAM role with encryption and decryption permissions.

First, I established a healthy baseline by encrypting and decrypting fabricated order data.

Next, I deliberately disabled the KMS key using AWS CLI.

The application began receiving `DisabledException` errors for both encryption and decryption.

I investigated the KMS key metadata and confirmed the state changed from `Enabled` to `Disabled`.

I also verified that the application IAM permissions and KMS key policy remained unchanged.

I reviewed available CloudTrail events to identify the key-state modification.

After identifying the disabled key as the root cause, I re-enabled the original KMS key.

I then successfully decrypted the previously encrypted ciphertext and verified new encryption and decryption operations.

Finally, I cleaned up the IAM resources and scheduled deletion of the disposable KMS key.

This demonstrated AWS KMS lifecycle management, encryption availability troubleshooting, IAM authorization analysis, CloudTrail auditing, root cause analysis, and secure incident remediation.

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
│   ├── README.md
│   ├── .gitignore
│   ├── role-trust.json
│   ├── app-policy.json
│   ├── lab04-resources.env
│   ├── plaintext.txt
│   ├── baseline-plaintext.txt
│   ├── decrypted.txt
│   ├── ciphertext.bin
│   │
│   └── evidence/
│       ├── key-created.json
│       ├── key-baseline.json
│       ├── key-policy-baseline.json
│       ├── role-created.json
│       ├── iam-policy-baseline.json
│       ├── assumed-role.json
│       ├── application-identity.json
│       ├── baseline-encrypt.json
│       ├── ciphertext.sha256
│       ├── fault-start.txt
│       ├── key-tags-before-fault.json
│       ├── key-disabled.json
│       ├── fault-encrypt-response.json
│       ├── fault-encrypt-error.txt
│       ├── fault-decrypt-response.json
│       ├── fault-decrypt-error.txt
│       ├── key-investigation.json
│       ├── iam-policy-during-fault.json
│       ├── key-policy-during-fault.json
│       ├── cloudtrail-disable-key.json
│       ├── cloudtrail-decrypt.json
│       ├── key-reenabled.json
│       ├── recovery-encrypt.json
│       ├── recovery-completed.txt
│       ├── key-deletion-scheduled.json
│       └── key-pending-deletion.json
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
    └── README.md
```

### Recommended Public GitHub Folder

```text
04-disabled-kms-key/
├── README.md
└── .gitignore
```

Generated policies, temporary credentials, plaintext, ciphertext, and private troubleshooting evidence are excluded from Git.

The README contains all commands needed to recreate the incident.

### Skills Demonstrated

- AWS Key Management Service.
- Customer-managed symmetric KMS keys.
- KMS key lifecycle management.
- KMS key states.
- KMS key IDs and ARNs.
- KMS aliases.
- IAM application roles.
- AWS STS temporary credentials.
- IAM identity-based policies.
- KMS key policies.
- `kms:Encrypt`.
- `kms:Decrypt`.
- `kms:DescribeKey`.
- `kms:DisableKey`.
- `kms:EnableKey`.
- AWS CLI v2.
- WSL2 Ubuntu.
- Bash scripting.
- jq JSON analysis.
- CloudTrail investigation.
- SHA-256 ciphertext integrity verification.
- Controlled fault injection.
- Root cause analysis.
- Least-privilege remediation.
- Incident recovery.
- Secure KMS cleanup.

### Lessons Learned

This lab demonstrates that AWS KMS encryption and decryption require both correct authorization and an operational KMS key.

We created a customer-managed symmetric key and a dedicated application IAM role.

We verified healthy encryption and decryption.

Then we deliberately disabled the KMS key.

The application began receiving `DisabledException` for encryption and decryption requests.

The key ID and ARN remained unchanged.

The IAM policy and KMS key policy remained correct.

However, the key state prevented cryptographic operations.

We investigated the key metadata, verified unchanged permissions, and examined CloudTrail evidence.

We restored the key using `EnableKey` and successfully recovered previously encrypted data.

We also verified that new application encryption and decryption operations succeeded again.

### Final Outcome

| Item | Expected Result |
|---|---|
| Incident ID | INC-KMS-004 |
| Scenario | Disabled KMS Key |
| AWS Region | us-east-1 |
| Key Alias | alias/kms-lab04-app-key |
| Application Role | kms-lab04-app-role |
| Baseline Event | ORD-4001 |
| Baseline Result | Successful encryption and decryption |
| Fault Injection | DisableKey |
| Fault Event | ORD-4002 |
| Fault Result | DisabledException |
| Root Cause | KMS key state Disabled |
| IAM Policy | Correct throughout |
| Key Policy | Correct throughout |
| Remediation | EnableKey |
| Recovery Event | ORD-4003 |
| Existing Data Recovery | Successful |
| New Encryption Recovery | Successful |
| Security | Lifecycle permissions separated |
| Cleanup | IAM deleted, KMS deletion scheduled |
| Incident Status | Resolved after recovery verification |

### Final Conclusion

AWS KMS is a critical component of cloud security, but its keys must remain operational for applications to perform encryption and decryption.

A customer-managed KMS key can become unavailable without any change to the application IAM role or key policy.

Disabling a key can interrupt both new encryption operations and access to previously encrypted data.

Cloud Engineers and Cloud Security Engineers must understand KMS key lifecycle states, authorization, CloudTrail auditing, and safe recovery procedures.

**Key Takeaway: When AWS KMS returns DisabledException, inspect the KMS key state first. Do not modify healthy IAM permissions or key policies to fix a disabled-key incident.**

---

## Official AWS Documentation

- [AWS KMS Developer Guide](https://docs.aws.amazon.com/kms/latest/developerguide/overview.html)
- [AWS KMS Key States](https://docs.aws.amazon.com/kms/latest/developerguide/key-state.html)
- [Enable and Disable AWS KMS Keys](https://docs.aws.amazon.com/kms/latest/developerguide/enabling-keys.html)
- [AWS CLI — DisableKey](https://docs.aws.amazon.com/cli/latest/reference/kms/disable-key.html)
- [AWS CLI — EnableKey](https://docs.aws.amazon.com/cli/latest/reference/kms/enable-key.html)
- [AWS CLI — DescribeKey](https://docs.aws.amazon.com/cli/latest/reference/kms/describe-key.html)
- [AWS KMS Key Policies](https://docs.aws.amazon.com/kms/latest/developerguide/key-policies.html)
- [AWS KMS CloudTrail Logging](https://docs.aws.amazon.com/kms/latest/developerguide/logging-using-cloudtrail.html)
- [AWS KMS Troubleshooting](https://docs.aws.amazon.com/kms/latest/developerguide/troubleshooting.html)
- [AWS KMS Key Deletion](https://docs.aws.amazon.com/kms/latest/developerguide/deleting-keys.html)
- [AWS KMS Pricing](https://aws.amazon.com/kms/pricing/)