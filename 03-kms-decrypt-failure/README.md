# Lab 03 — AWS KMS Decrypt Failure

**Production-Style AWS Cloud Engineering & Cloud Security Engineering Troubleshooting**

## Overview

This lab demonstrates how to investigate and resolve AWS Key Management Service (AWS KMS) decryption failures caused by incorrect KMS key selection and corrupted ciphertext.

AWS KMS is a managed service that allows organizations to create and control cryptographic keys used to protect sensitive information.

Cloud applications use AWS KMS to encrypt and decrypt data, manage encryption keys, and protect information stored across AWS services.

However, successful decryption requires more than IAM authorization.

The application must use the correct KMS key, provide valid ciphertext, and satisfy the cryptographic requirements of the encryption operation.

Common causes of decryption failures include:

- Missing `kms:Decrypt` permission.
- Incorrect KMS key ID or ARN.
- Corrupted ciphertext.
- Incorrect encryption context.
- Disabled KMS keys.
- Deleted or unavailable keys.
- Incorrect AWS Region.
- Wrong AWS account.
- Invalid ciphertext encoding.
- Incompatible encryption parameters.
- KMS key policy restrictions.
- KMS grant restrictions.

This lab focuses on two production-style failures:

**Scenario 1 — Incorrect KMS Key**

An application encrypts information using KMS Key A but attempts to decrypt the ciphertext using KMS Key B.

The operation fails because Key B is not the key that originally encrypted the data.

**Scenario 2 — Corrupted Ciphertext**

An application uses the correct KMS key, but the stored ciphertext has been modified.

AWS KMS rejects the invalid ciphertext.

We create two customer-managed symmetric KMS keys and a dedicated application IAM role.

We first establish a healthy encryption and decryption baseline.

Next, we intentionally reproduce both failures, investigate the evidence, identify their root causes, restore the correct configuration and ciphertext, and verify recovery.

Finally, we securely remove the temporary IAM resources and schedule deletion of the disposable KMS keys.

**Primary Learning Outcome:** Understand how to distinguish AWS KMS authorization failures from cryptographic input failures and troubleshoot decryption incidents using AWS CLI, IAM analysis, ciphertext validation, CloudTrail, and root cause analysis.

---

## 01. Incident Metadata

| Item | Configuration |
|---|---|
| Incident ID | `INC-KMS-003` |
| Lab | 03 — KMS Decrypt Failure |
| Difficulty | Intermediate |
| Incident Category | Cryptographic Decryption Failure |
| Primary Service | AWS Key Management Service |
| Supporting Services | IAM, STS, CloudTrail |
| AWS Region | `us-east-1` |
| AWS Accounts | One |
| Operating System | WSL2 Ubuntu |
| Tools | AWS CLI v2, Bash, jq, Python 3 |
| KMS Key Type | Customer-managed symmetric |
| Key Specification | `SYMMETRIC_DEFAULT` |
| Key Usage | `ENCRYPT_DECRYPT` |
| Primary Key Alias | `alias/kms-lab03-primary-key` |
| Incorrect Key Alias | `alias/kms-lab03-wrong-key` |
| IAM Application Role | `kms-lab03-app-role` |
| IAM Policy | `KMSLab03AppPolicy` |
| Role Session | `KMSLab03Session` |
| Baseline Event | `ORD-3001` |
| Wrong-Key Incident | `ORD-3002` |
| Corrupted-Ciphertext Incident | `ORD-3003` |
| Recovery Event | `ORD-3004` |
| Fault Injection 1 | Wrong KMS key selected |
| Fault Injection 2 | Ciphertext modified |
| Expected Error 1 | `IncorrectKeyException` |
| Expected Error 2 | `InvalidCiphertextException` |
| Root Cause 1 | Incorrect application key configuration |
| Root Cause 2 | Ciphertext integrity failure |
| Remediation | Restore correct key and valid ciphertext |
| Cleanup | Delete IAM resources; schedule deletion of both keys |

### Incident Severity

**Simulated Severity:** SEV-2

### Business Impact

A production application cannot decrypt previously encrypted customer or business information.

Potential consequences include:

- Application request failures.
- Interrupted order processing.
- Unavailable encrypted records.
- Failed backend workflows.
- Increased application error rates.
- Failed scheduled jobs.
- Data recovery incidents.
- Operational downtime.

### Expected Outcome

The application successfully decrypts the original ciphertext after the correct KMS key configuration and intact ciphertext are restored.

---

## 02. Learning Objectives

This lab covers:

1. AWS KMS fundamentals.
2. Customer-managed KMS keys.
3. Symmetric encryption.
4. KMS key IDs.
5. KMS key ARNs.
6. KMS aliases.
7. Encryption and decryption workflows.
8. `kms:Encrypt`.
9. `kms:Decrypt`.
10. `kms:DescribeKey`.
11. IAM application roles.
12. IAM identity-based policies.
13. KMS key policies.
14. STS temporary credentials.
15. Application identity verification.
16. AWS CLI binary parameters.
17. Ciphertext blobs.
18. Ciphertext metadata.
19. Incorrect key selection.
20. `IncorrectKeyException`.
21. Corrupted ciphertext.
22. `InvalidCiphertextException`.
23. SHA-256 checksums.
24. Data integrity verification.
25. CloudTrail investigation.
26. Production fault injection.
27. Root cause analysis.
28. Recovery verification.
29. Least-privilege security.
30. Secure KMS resource cleanup.

---

## 03. Production Incident Scenario

### Business Context

An e-commerce company operates an application called `OrderService`.

The application uses AWS KMS to encrypt sensitive order information before storing the resulting ciphertext.

The application uses a dedicated IAM role to access a customer-managed symmetric KMS key.

### Expected Workflow

```text
OrderService
     |
     v
Plaintext Order Information
     |
     v
AWS KMS Encrypt
     |
     v
Primary KMS Key
     |
     v
Encrypted Ciphertext
     |
     v
Application Storage
```

When the application needs the original information:

```text
Stored Ciphertext
     |
     v
AWS KMS Decrypt
     |
     v
Original KMS Key
     |
     v
Recovered Plaintext
```

### Incident 1 — Incorrect Key Selection

During a deployment, an application configuration variable is changed.

The application begins referencing another KMS key when decrypting existing ciphertext.

The new key exists and is enabled.

The application is authorized to perform `kms:Decrypt` using that key.

However, the ciphertext was encrypted using a different KMS key.

### Incident 2 — Corrupted Ciphertext

A separate storage or data-processing problem modifies a ciphertext blob.

The application uses the correct KMS key but supplies invalid ciphertext.

AWS KMS rejects the decryption request.

### Investigation Objective

Determine whether the failure is caused by:

- Incorrect authorization.
- Incorrect KMS key.
- Incorrect ciphertext.
- Incorrect key state.
- Incorrect application configuration.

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
  |                  AWS KMS Encrypt               |
  |                       |                        |
  |                       v                        |
  |                 Primary KMS Key A              |
  |                       |                        |
  |                       v                        |
  |                 Ciphertext Blob                |
  |                       |                        |
  |                       v                        |
  |                  AWS KMS Decrypt               |
  |                       |                        |
  |                       v                        |
  |                 Primary KMS Key A              |
  |                       |                        |
  |                       v                        |
  |                 Original Plaintext             |
  |                                                |
  +------------------------------------------------+
```

### Component Responsibilities

| Component | Responsibility |
|---|---|
| OrderService | Requests encryption and decryption |
| IAM Application Role | Provides application identity |
| STS | Issues temporary credentials |
| IAM Policy | Controls application KMS permissions |
| KMS Key Policy | Controls key authorization |
| Primary KMS Key | Encrypts and decrypts test data |
| Ciphertext Blob | Contains encrypted data |
| CloudTrail | Provides KMS API audit evidence |
| AWS CLI | Performs cryptographic operations |

### Healthy Conditions

```text
Primary Key A = Enabled

kms:Encrypt = Allowed

kms:Decrypt = Allowed

Ciphertext = Valid

Decrypt Key = Primary Key A
```

### Expected Result

Encryption and decryption succeed.

---

## 05. Faulty Architecture — Incorrect KMS Key

```text
                   OrderService
                        |
                        v
                 Ciphertext Blob
                        |
                        v
                  AWS KMS Decrypt
                        |
                        v
                Application Config
                        |
                        v
                   Wrong Key B
                        |
                        X
                Key Does Not Match
                        |
                        v
               IncorrectKeyException
                        |
                        v
                Decryption Failed
```

### Incident Characteristics

| Component | State |
|---|---|
| Application IAM role | Correct |
| Primary Key A | Enabled |
| Wrong Key B | Enabled |
| IAM Decrypt permission | Allowed for both lab keys |
| Original ciphertext | Valid |
| Encryption key | Key A |
| Requested decryption key | Key B |
| Decryption result | IncorrectKeyException |

### Important Concept

Permission to use a KMS key does not mean that the key can decrypt ciphertext encrypted under a different KMS key.

---

## 06. Faulty Architecture — Corrupted Ciphertext

```text
                OrderService
                     |
                     v
                Stored Ciphertext
                     |
                     v
              Ciphertext Modified
                     |
                     v
                 AWS KMS Decrypt
                     |
                     v
                 Correct Key A
                     |
                     X
             Ciphertext Authentication
                     |
                     v
            InvalidCiphertextException
                     |
                     v
                Decryption Failed
```

### Incident Characteristics

| Component | State |
|---|---|
| Application IAM role | Correct |
| Primary Key A | Enabled |
| IAM Decrypt permission | Allowed |
| Requested key | Correct |
| Original ciphertext | Valid |
| Modified ciphertext | Invalid |
| Cryptographic verification | Failed |
| Decryption result | InvalidCiphertextException or another validation error |

### Security Lesson

Cryptographic integrity verification protects encrypted data from unauthorized or accidental modification.

Additional IAM permissions cannot repair damaged ciphertext.

---

## 07. Understanding AWS KMS Encryption

AWS KMS supports encryption using different types of cryptographic keys.

This lab uses a symmetric KMS key with AWS KMS-generated key material.

### Encryption Workflow

```text
Plaintext
    |
    v
KMS Encrypt API
    |
    v
Symmetric KMS Key
    |
    v
Ciphertext Blob
```

### Decryption Workflow

```text
Ciphertext Blob
    |
    v
KMS Decrypt API
    |
    v
KMS Key and Cryptographic Validation
    |
    v
Plaintext
```

### Relevant Operations

| Operation | Purpose |
|---|---|
| `kms:Encrypt` | Encrypt plaintext |
| `kms:Decrypt` | Decrypt valid ciphertext |
| `kms:DescribeKey` | Inspect key metadata |
| `kms:CreateKey` | Create a customer-managed key |
| `kms:CreateAlias` | Create a key alias |
| `kms:ListResourceTags` | Verify key ownership |
| `kms:ScheduleKeyDeletion` | Schedule permanent key deletion |

### Important

For supported symmetric KMS ciphertext, the ciphertext blob contains metadata that allows AWS KMS to identify the key originally used for encryption.

This is why the `KeyId` parameter is optional in supported symmetric decryption requests.

---

## 08. Understanding IncorrectKeyException

`IncorrectKeyException` occurs when a KMS operation specifies a key that does not match the key required for the ciphertext.

### Example

```text
Encryption:
Key A
  |
  v
Ciphertext A
```

Incorrect request:

```text
Ciphertext A
    |
    v
Decrypt Using Key B
    |
    X
IncorrectKeyException
```

### Common Production Causes

- Incorrect application environment variable.
- Wrong KMS key ARN.
- Configuration deployment error.
- Incorrect key alias.
- Wrong key selected after migration.
- Key configuration drift.
- Application referencing an outdated key.

### Troubleshooting Questions

- Which key encrypted the ciphertext?
- Which key is the application currently requesting?
- Are the key IDs identical?
- Is the application using the correct Region?
- Are both keys enabled?
- Does the application have `kms:Decrypt` authorization?
- Has the application configuration recently changed?

### Expected Remediation

Restore the correct key identifier or use the appropriate symmetric ciphertext decryption behavior.

---

## 09. Understanding InvalidCiphertextException

`InvalidCiphertextException` indicates that AWS KMS cannot validate the supplied ciphertext or associated authenticated data.

### Common Causes

- Corrupted ciphertext.
- Modified binary data.
- Incorrect encryption context.
- Incorrect ciphertext encoding.
- Invalid cryptographic input.
- Missing required authenticated data.

### Example

```text
Original Ciphertext
       |
       v
Binary Data Modified
       |
       v
KMS Decrypt
       |
       X
InvalidCiphertextException
```

### Important Difference

| Error | Typical Meaning |
|---|---|
| `AccessDeniedException` | Caller is not authorized |
| `IncorrectKeyException` | Requested key does not match |
| `InvalidCiphertextException` | Ciphertext or authenticated data is invalid |
| `DisabledException` | KMS key is disabled |
| `NotFoundException` | Requested key cannot be found |

### Security Lesson

A valid ciphertext blob must remain intact throughout its storage and transport lifecycle.

---

## 10. Prerequisites and Safety

### Required Environment

- AWS sandbox account.
- WSL2 Ubuntu.
- AWS CLI v2.
- Bash.
- jq.
- Python 3.
- Authorized AWS credentials.

### Relevant Permissions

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

These are relevant API operations, not a complete IAM policy.

### Safety Requirements

1. Use a sandbox AWS account.
2. Create new dedicated lab keys.
3. Never reuse production keys.
4. Use fabricated application data.
5. Keep private evidence out of Git.
6. Never commit temporary credentials.
7. Never modify unrelated keys.
8. Do not delete a key protecting required data.
9. Verify key identifiers before cleanup.
10. Track both keys until their deletion is complete.

### Cost Warning

This lab creates two customer-managed KMS keys.

Both may incur charges.

AWS KMS requires a waiting period of 7–30 days for scheduled permanent deletion.

---

## 11. Prepare WSL2 Ubuntu

### Step 1 — Create Lab Directory

```bash
cd ~/aws-kms-troubleshooting-labs

mkdir -p 03-kms-decrypt-failure

cd 03-kms-decrypt-failure

mkdir -p evidence
```

### Step 2 — Verify AWS CLI

```bash
aws --version
```

### Step 3 — Verify jq

```bash
jq --version
```

### Step 4 — Verify Python

```bash
python3 --version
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

### Step 7 — Retrieve Account ID

```bash
export ACCOUNT_ID=$(aws sts get-caller-identity \
  --query Account \
  --output text)
```

### Step 8 — Confirm Environment

```bash
echo "Account: $ACCOUNT_ID"

echo "Region: $AWS_REGION"
```

Confirm that this is an authorized sandbox account.

---

## 12. Configure Resource Variables

### Step 1 — Define KMS Aliases

```bash
export PRIMARY_ALIAS="alias/kms-lab03-primary-key"

export WRONG_ALIAS="alias/kms-lab03-wrong-key"
```

### Step 2 — Define IAM Resources

```bash
export ROLE_NAME="kms-lab03-app-role"

export POLICY_NAME="KMSLab03AppPolicy"

export ROLE_ARN="arn:aws:iam::$ACCOUNT_ID:role/$ROLE_NAME"
```

### Step 3 — Define Project Tag

```bash
export PROJECT_TAG="KMS-Troubleshooting-Lab03"
```

### Step 4 — Verify Variables

```bash
echo "$PRIMARY_ALIAS"

echo "$WRONG_ALIAS"

echo "$ROLE_NAME"

echo "$ROLE_ARN"
```

### Step 5 — Create `.gitignore`

```bash
cat > .gitignore <<'EOF'
# Private evidence
evidence/

# Generated configuration
*.env
role-trust.json
app-policy.json

# Local encryption test data
plaintext.txt
decrypted.txt
ciphertext*.bin

# Secrets
.env
.env.*
*.pem
*.key
*.log
EOF
```

### Result

Generated credentials, ciphertext, plaintext, configuration, and private troubleshooting evidence are excluded from Git.

---

## 13. Verify Existing Resources

### Step 1 — Check Primary Key Alias

```bash
aws kms describe-key \
  --key-id "$PRIMARY_ALIAS" \
  --region "$AWS_REGION"
```

### Step 2 — Check Wrong Key Alias

```bash
aws kms describe-key \
  --key-id "$WRONG_ALIAS" \
  --region "$AWS_REGION"
```

### Step 3 — Check IAM Role

```bash
aws iam get-role \
  --role-name "$ROLE_NAME"
```

### Expected

In a fresh environment, the resources should not exist.

If any resource exists, verify ownership before continuing.

Do not overwrite unrelated AWS resources.

---

## 14. Create Primary KMS Key — Key A

### Step 1 — Create Symmetric Key

```bash
aws kms create-key \
  --description "Lab03 Primary Encryption Key" \
  --key-spec SYMMETRIC_DEFAULT \
  --key-usage ENCRYPT_DECRYPT \
  --tags "TagKey=Project,TagValue=$PROJECT_TAG" \
  --region "$AWS_REGION" \
  > evidence/primary-key-created.json
```

### Step 2 — Extract Key ID

```bash
export PRIMARY_KEY_ID=$(jq -r \
  '.KeyMetadata.KeyId' \
  evidence/primary-key-created.json)
```

### Step 3 — Extract Key ARN

```bash
export PRIMARY_KEY_ARN=$(jq -r \
  '.KeyMetadata.Arn' \
  evidence/primary-key-created.json)
```

### Step 4 — Create Alias

```bash
aws kms create-alias \
  --alias-name "$PRIMARY_ALIAS" \
  --target-key-id "$PRIMARY_KEY_ID" \
  --region "$AWS_REGION"
```

### Step 5 — Describe Key

```bash
aws kms describe-key \
  --key-id "$PRIMARY_KEY_ID" \
  --region "$AWS_REGION" \
  > evidence/primary-key-baseline.json
```

### Step 6 — Verify Key State

```bash
jq -e '
  .KeyMetadata.KeyState == "Enabled"
  and .KeyMetadata.KeyUsage == "ENCRYPT_DECRYPT"
  and .KeyMetadata.KeySpec == "SYMMETRIC_DEFAULT"
' evidence/primary-key-baseline.json
```

Expected:

```text
true
```

### Step 7 — Display Key ARN

```bash
echo "$PRIMARY_KEY_ARN"
```

### Result

Key A is the legitimate encryption key for the application.

---

## 15. Create Incorrect KMS Key — Key B

### Step 1 — Create Second Key

```bash
aws kms create-key \
  --description "Lab03 Wrong Decryption Key" \
  --key-spec SYMMETRIC_DEFAULT \
  --key-usage ENCRYPT_DECRYPT \
  --tags "TagKey=Project,TagValue=$PROJECT_TAG" \
  --region "$AWS_REGION" \
  > evidence/wrong-key-created.json
```

### Step 2 — Extract Key ID

```bash
export WRONG_KEY_ID=$(jq -r \
  '.KeyMetadata.KeyId' \
  evidence/wrong-key-created.json)
```

### Step 3 — Extract Key ARN

```bash
export WRONG_KEY_ARN=$(jq -r \
  '.KeyMetadata.Arn' \
  evidence/wrong-key-created.json)
```

### Step 4 — Create Alias

```bash
aws kms create-alias \
  --alias-name "$WRONG_ALIAS" \
  --target-key-id "$WRONG_KEY_ID" \
  --region "$AWS_REGION"
```

### Step 5 — Verify Distinct Keys

```bash
test "$PRIMARY_KEY_ID" != "$WRONG_KEY_ID" \
  && echo "TWO DISTINCT KEYS VERIFIED"
```

Expected:

```text
TWO DISTINCT KEYS VERIFIED
```

### Step 6 — Verify Key B State

```bash
aws kms describe-key \
  --key-id "$WRONG_KEY_ID" \
  --region "$AWS_REGION" \
  > evidence/wrong-key-baseline.json
```

```bash
jq -e '
  .KeyMetadata.KeyState == "Enabled"
' evidence/wrong-key-baseline.json
```

Expected:

```text
true
```

### Result

Two independent customer-managed symmetric KMS keys exist.

Key A will encrypt the data.

Key B will simulate an incorrect application decryption configuration.

---

## 16. Create Application IAM Role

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

This is a simplified same-account lab trust policy. The setup identity must be authorized to assume the role.

Production deployments should restrict role trust to specific principals.

### Step 2 — Create Role

```bash
aws iam create-role \
  --role-name "$ROLE_NAME" \
  --assume-role-policy-document file://role-trust.json \
  --tags "Key=Project,Value=$PROJECT_TAG" \
  > evidence/role-created.json
```

### Step 3 — Generate IAM Policy

```bash
jq -n \
  --arg primary "$PRIMARY_KEY_ARN" \
  --arg wrong "$WRONG_KEY_ARN" \
  '{
    Version: "2012-10-17",
    Statement: [
      {
        Sid: "EncryptUsingPrimaryKey",
        Effect: "Allow",
        Action: [
          "kms:Encrypt",
          "kms:DescribeKey"
        ],
        Resource: $primary
      },
      {
        Sid: "DecryptUsingEitherLabKey",
        Effect: "Allow",
        Action: [
          "kms:Decrypt",
          "kms:DescribeKey"
        ],
        Resource: [$primary, $wrong]
      }
    ]
  }' > app-policy.json
```

### Why Permit Decryption with Both Keys?

This is intentional fault isolation.

If the application had no permission to decrypt using Key B, an AccessDenied error could hide the incorrect-key behavior we want to study.

The IAM role therefore has `kms:Decrypt` permission on both disposable keys.

This broadening is only for the isolated lab.

### Step 4 — Attach Policy

```bash
aws iam put-role-policy \
  --role-name "$ROLE_NAME" \
  --policy-name "$POLICY_NAME" \
  --policy-document file://app-policy.json
```

### Step 5 — Retrieve Policy

```bash
aws iam get-role-policy \
  --role-name "$ROLE_NAME" \
  --policy-name "$POLICY_NAME" \
  > evidence/iam-policy-baseline.json
```

### Step 6 — Inspect Permissions

```bash
jq '.PolicyDocument.Statement' \
  evidence/iam-policy-baseline.json
```

### Result

The application can encrypt using Key A and is authorized to request decryption using either test key.

---

## 17. Assume Application IAM Role

### Step 1 — Assume Role

```bash
aws sts assume-role \
  --role-arn "$ROLE_ARN" \
  --role-session-name KMSLab03Session \
  --duration-seconds 3600 \
  > evidence/assumed-role.json
```

Allow IAM changes to propagate if the role cannot immediately be assumed.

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

### Step 3 — Verify Role Session

```bash
app_aws sts get-caller-identity \
  > evidence/application-identity.json
```

### Step 4 — Inspect ARN

```bash
jq -r '.Arn' evidence/application-identity.json
```

Expected structure:

```text
arn:aws:sts::ACCOUNT_ID:assumed-role/kms-lab03-app-role/KMSLab03Session
```

### Security Note

Do not commit `evidence/assumed-role.json`.

Temporary credentials expire. If the lab takes longer than the session lifetime, assume the role again.

---

## 18. Establish Healthy Baseline — ORD-3001

### Step 1 — Create Plaintext

```bash
cat > plaintext.txt <<'EOF'
Order ID: ORD-3001
Customer: Test Customer
Amount: 250 USD
Application: OrderService
Status: BASELINE
EOF
```

### Step 2 — Encrypt with Key A

```bash
app_aws kms encrypt \
  --key-id "$PRIMARY_KEY_ARN" \
  --plaintext fileb://plaintext.txt \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  > evidence/baseline-encrypt.json
```

### Step 3 — Verify Encryption Response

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

### Step 4 — Verify Encryption Key

```bash
jq -r '.KeyId' evidence/baseline-encrypt.json
```

Expected: Key A ARN.

### Step 5 — Convert Ciphertext to Binary

```bash
jq -r '.CiphertextBlob' \
  evidence/baseline-encrypt.json |
base64 --decode > ciphertext-original.bin
```

### Step 6 — Decrypt Using Key A

```bash
app_aws kms decrypt \
  --ciphertext-blob fileb://ciphertext-original.bin \
  --key-id "$PRIMARY_KEY_ARN" \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  --query Plaintext \
  --output text |
base64 --decode > decrypted.txt
```

### Step 7 — Verify Recovered Plaintext

```bash
cmp -s plaintext.txt decrypted.txt \
  && echo "BASELINE PASSED"
```

Expected:

```text
BASELINE PASSED
```

### Step 8 — Save Original Ciphertext Checksum

```bash
sha256sum ciphertext-original.bin \
  > evidence/ciphertext-original.sha256
```

### Step 9 — Verify Checksum

```bash
sha256sum -c \
  evidence/ciphertext-original.sha256
```

Expected:

```text
ciphertext-original.bin: OK
```

### Healthy Baseline Matrix

| Component | Result |
|---|---|
| Primary Key A | Enabled |
| Wrong Key B | Enabled |
| Application role | Assumable |
| IAM permissions | Correct |
| Baseline encryption | Successful |
| Baseline decryption | Successful |
| Plaintext comparison | Matched |
| Ciphertext checksum | Recorded |

**Do not inject the faults until the baseline is successful.**

---

## 19. Fault Injection 1 — Incorrect KMS Key

### Objective

Simulate an application deployment that changes the decryption key from Key A to Key B.

### Step 1 — Modify Application Configuration

```bash
export APP_DECRYPT_KEY_ARN="$WRONG_KEY_ARN"
```

### Step 2 — Verify Current Configuration

```bash
echo "$APP_DECRYPT_KEY_ARN"
```

Expected: Key B ARN.

### Step 3 — Record Incident Timestamp

```bash
date -u '+%Y-%m-%dT%H:%M:%SZ' \
  > evidence/wrong-key-fault-start.txt
```

### Step 4 — Attempt Decryption

```bash
app_aws kms decrypt \
  --ciphertext-blob fileb://ciphertext-original.bin \
  --key-id "$APP_DECRYPT_KEY_ARN" \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  > evidence/wrong-key-response.json \
  2> evidence/wrong-key-error.txt
```

The command is expected to fail.

### Step 5 — Inspect Error

```bash
cat evidence/wrong-key-error.txt
```

Expected error classification:

```text
IncorrectKeyException
```

### Step 6 — Confirm Fault

```bash
grep -q "IncorrectKeyException" \
  evidence/wrong-key-error.txt \
  && echo "WRONG KEY FAILURE REPRODUCED"
```

Expected:

```text
WRONG KEY FAILURE REPRODUCED
```

### Fault Explanation

The original ciphertext was encrypted with Key A.

The application requested decryption with Key B.

Key B cannot decrypt ciphertext created using Key A.

---

## 20. Investigate IncorrectKeyException

### Step 1 — Describe Key A

```bash
aws kms describe-key \
  --key-id "$PRIMARY_KEY_ARN" \
  --region "$AWS_REGION" \
  > evidence/primary-key-during-fault.json
```

### Step 2 — Describe Key B

```bash
aws kms describe-key \
  --key-id "$WRONG_KEY_ARN" \
  --region "$AWS_REGION" \
  > evidence/wrong-key-during-fault.json
```

### Step 3 — Compare Key ARNs

```bash
jq -r '.KeyMetadata.Arn' \
  evidence/primary-key-during-fault.json
```

```bash
jq -r '.KeyMetadata.Arn' \
  evidence/wrong-key-during-fault.json
```

The ARNs should differ.

### Step 4 — Verify Key States

```bash
jq -r '.KeyMetadata.KeyState' \
  evidence/primary-key-during-fault.json
```

```bash
jq -r '.KeyMetadata.KeyState' \
  evidence/wrong-key-during-fault.json
```

Expected:

```text
Enabled
Enabled
```

### Step 5 — Inspect Original Encryption Response

```bash
jq -r '.KeyId' \
  evidence/baseline-encrypt.json
```

### Step 6 — Inspect Current Application Configuration

```bash
echo "$APP_DECRYPT_KEY_ARN"
```

### Step 7 — Compare Configured Key with Encryption Key

```bash
ENCRYPTION_KEY_ARN=$(jq -r \
  '.KeyId' evidence/baseline-encrypt.json)

if [ "$APP_DECRYPT_KEY_ARN" != "$ENCRYPTION_KEY_ARN" ]; then
  echo "ROOT CAUSE IDENTIFIED: WRONG KMS KEY"
fi
```

Expected:

```text
ROOT CAUSE IDENTIFIED: WRONG KMS KEY
```

### Step 8 — Inspect IAM Policy

```bash
aws iam get-role-policy \
  --role-name "$ROLE_NAME" \
  --policy-name "$POLICY_NAME" \
  > evidence/iam-during-fault.json
```

```bash
jq '.PolicyDocument.Statement' \
  evidence/iam-during-fault.json
```

### Investigation Matrix

| Check | Finding |
|---|---|
| Application identity | Correct |
| IAM policy | Correct |
| Primary Key A | Enabled |
| Wrong Key B | Enabled |
| Original ciphertext | Valid |
| Encryption key | Key A |
| Configured decrypt key | Key B |
| Root cause | Incorrect key selection |

### Conclusion

The problem is application configuration, not missing IAM permissions.

---

## 21. Remediate Wrong-Key Failure

### Step 1 — Restore Correct Key ARN

```bash
export APP_DECRYPT_KEY_ARN="$PRIMARY_KEY_ARN"
```

### Step 2 — Retry Decryption

```bash
app_aws kms decrypt \
  --ciphertext-blob fileb://ciphertext-original.bin \
  --key-id "$APP_DECRYPT_KEY_ARN" \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  --query Plaintext \
  --output text |
base64 --decode > decrypted.txt
```

### Step 3 — Verify Plaintext

```bash
cmp -s plaintext.txt decrypted.txt \
  && echo "WRONG KEY INCIDENT RESOLVED"
```

Expected:

```text
WRONG KEY INCIDENT RESOLVED
```

### Important Concept

For supported symmetric ciphertext, AWS KMS stores information identifying the encryption key in the ciphertext blob.

Therefore, the `KeyId` parameter can be omitted when decrypting supported symmetric KMS ciphertext.

However, explicitly supplying the expected key can help detect an application configuration error.

### Recovery Result

Restoring the correct KMS key ARN resolves the incorrect-key failure.

---

## 22. Fault Injection 2 — Corrupted Ciphertext

### Objective

Simulate ciphertext corruption while leaving the KMS key and IAM authorization unchanged.

### Step 1 — Preserve Original Ciphertext

```bash
cp ciphertext-original.bin \
  ciphertext-corrupted.bin
```

### Step 2 — Modify One Byte

```bash
python3 - <<'PY'
from pathlib import Path

path = Path("ciphertext-corrupted.bin")
data = bytearray(path.read_bytes())

assert len(data) > 32, "Ciphertext unexpectedly short"

position = len(data) // 2
data[position] ^= 0x01

path.write_bytes(data)

print("Ciphertext corrupted at byte:", position)
PY
```

### Step 3 — Compare SHA-256 Hashes

```bash
sha256sum \
  ciphertext-original.bin \
  ciphertext-corrupted.bin
```

Expected: different hashes.

### Step 4 — Compare File Sizes

```bash
wc -c \
  ciphertext-original.bin \
  ciphertext-corrupted.bin
```

Expected: equal file sizes.

### Step 5 — Record Incident Timestamp

```bash
date -u '+%Y-%m-%dT%H:%M:%SZ' \
  > evidence/corruption-fault-start.txt
```

### Interpretation

The files have the same size but different binary contents.

This proves that the corruption is not simply a file-length change.

---

## 23. Reproduce and Investigate InvalidCiphertextException

### Step 1 — Attempt Decryption

```bash
app_aws kms decrypt \
  --ciphertext-blob fileb://ciphertext-corrupted.bin \
  --key-id "$PRIMARY_KEY_ARN" \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  > evidence/corrupt-decrypt-response.json \
  2> evidence/corrupt-decrypt-error.txt
```

### Step 2 — Inspect Error

```bash
cat evidence/corrupt-decrypt-error.txt
```

Expected error classification:

```text
InvalidCiphertextException
```

Depending on which ciphertext bytes were modified, AWS KMS may return another error. The actual error must be investigated rather than assumed.

### Step 3 — Verify Failure

```bash
grep -q "InvalidCiphertextException" \
  evidence/corrupt-decrypt-error.txt \
  && echo "CIPHERTEXT CORRUPTION REPRODUCED"
```

### Step 4 — Verify Correct Key

```bash
aws kms describe-key \
  --key-id "$PRIMARY_KEY_ARN" \
  --query KeyMetadata.KeyState \
  --output text \
  --region "$AWS_REGION"
```

Expected:

```text
Enabled
```

### Step 5 — Compare Checksums

```bash
sha256sum \
  ciphertext-original.bin \
  ciphertext-corrupted.bin \
  > evidence/ciphertext-comparison.txt
```

```bash
cat evidence/ciphertext-comparison.txt
```

### Step 6 — Verify Original Ciphertext Checksum

```bash
sha256sum -c \
  evidence/ciphertext-original.sha256
```

Expected:

```text
ciphertext-original.bin: OK
```

### Step 7 — Test Original Ciphertext

```bash
app_aws kms decrypt \
  --ciphertext-blob fileb://ciphertext-original.bin \
  --key-id "$PRIMARY_KEY_ARN" \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  --query Plaintext \
  --output text |
base64 --decode > decrypted.txt
```

### Step 8 — Verify Original Plaintext

```bash
cmp -s plaintext.txt decrypted.txt \
  && echo "ORIGINAL CIPHERTEXT IS VALID"
```

Expected:

```text
ORIGINAL CIPHERTEXT IS VALID
```

### Investigation Matrix

| Check | Finding |
|---|---|
| IAM role | Correct |
| KMS key | Correct |
| KMS key state | Enabled |
| Original ciphertext | Valid |
| Modified ciphertext | Invalid |
| Original checksum | Matches |
| Modified checksum | Differs |
| Original decryption | Successful |
| Modified decryption | Failed |

### Root Cause

The modified ciphertext cannot be authenticated or interpreted as the original valid ciphertext.

---

## 24. CloudTrail Investigation and Evidence Collection

### Step 1 — Query Decrypt Events

```bash
aws cloudtrail lookup-events \
  --lookup-attributes \
    AttributeKey=EventName,AttributeValue=Decrypt \
  --max-results 50 \
  --region "$AWS_REGION" \
  > evidence/cloudtrail-decrypt.json
```

### Step 2 — Inspect Events

```bash
jq -r '.Events[]?.CloudTrailEvent' \
  evidence/cloudtrail-decrypt.json |
jq -c '{
  eventTime,
  eventSource,
  eventName,
  errorCode,
  errorMessage,
  userIdentity,
  requestParameters
}'
```

### Step 3 — Filter Failed KMS Operations

```bash
jq -r '.Events[]?.CloudTrailEvent' \
  evidence/cloudtrail-decrypt.json |
jq -c '
  select(.eventSource == "kms.amazonaws.com")
  | select(.errorCode != null)
  | {
      eventTime,
      errorCode,
      errorMessage,
      requestParameters
    }
'
```

### Step 4 — Review Error Types

Look for evidence of:

```text
IncorrectKeyException
InvalidCiphertextException
```

CloudTrail event availability depends on the logging configuration, event exclusions, and delivery timing.

### Step 5 — Review Incident Timeline

```text
ORD-3001
Healthy Encryption
       |
       v
Correct Decryption
       |
       v
Application Key Configuration Changed
       |
       v
Wrong-Key Decrypt Failure
       |
       v
Correct Key Restored
       |
       v
Ciphertext Copy Modified
       |
       v
Ciphertext Validation Failure
       |
       v
Original Ciphertext Restored
```

### Evidence Checklist

| Evidence | Purpose |
|---|---|
| `primary-key-created.json` | Primary key identity |
| `wrong-key-created.json` | Incorrect key identity |
| `iam-policy-baseline.json` | Application permissions |
| `application-identity.json` | Application role |
| `baseline-encrypt.json` | Successful encryption |
| `ciphertext-original.sha256` | Original ciphertext integrity |
| `wrong-key-error.txt` | Wrong-key failure |
| `primary-key-during-fault.json` | Primary key state |
| `wrong-key-during-fault.json` | Secondary key state |
| `corrupt-decrypt-error.txt` | Ciphertext failure |
| `ciphertext-comparison.txt` | Corruption evidence |
| `cloudtrail-decrypt.json` | KMS audit investigation |

### Evidence Security

Do not publish raw ciphertext, plaintext, decrypted business data, or temporary credentials.

Keep operational evidence private or sanitize it before publication.

---

## 25. Root Cause Analysis — Five Whys

### Incident 1 — Incorrect KMS Key

**Why 1 — Why did decryption fail?**

The application requested decryption using Key B.

**Why 2 — Why was Key B incorrect?**

The ciphertext had originally been encrypted using Key A.

**Why 3 — Why did the application request Key B?**

The simulated application configuration had been changed.

**Why 4 — Why didn't IAM permissions fix the problem?**

Authorization to use Key B does not mean that Key B contains the cryptographic key material required to decrypt ciphertext created using Key A.

**Why 5 — How can the incident be prevented?**

Validate application key configuration, use controlled deployments, and perform encryption/decryption smoke tests.

### Incident 2 — Corrupted Ciphertext

**Why 1 — Why did decryption fail?**

AWS KMS rejected the modified ciphertext.

**Why 2 — Why was the ciphertext invalid?**

Its binary contents had been altered.

**Why 3 — Why did the alteration matter?**

The ciphertext no longer passed the required cryptographic validation.

**Why 4 — Why couldn't additional IAM permissions solve the problem?**

The failure concerned ciphertext integrity, not authorization.

**Why 5 — How can the incident be prevented?**

Use binary-safe storage, integrity validation, controlled application data handling, and approved recovery mechanisms.

### Root Cause Comparison

| Field | Wrong-Key Incident | Corrupted-Ciphertext Incident |
|---|---|---|
| Failed operation | Decrypt | Decrypt |
| KMS key state | Enabled | Enabled |
| IAM permissions | Correct | Correct |
| Requested key | Wrong | Correct |
| Ciphertext | Original | Modified |
| Expected error | IncorrectKeyException | InvalidCiphertextException |
| Root cause | Incorrect key ARN | Ciphertext integrity failure |
| Remediation | Restore Key A | Restore intact ciphertext |

### Root Cause Conclusion

Both failures occur even when the application has valid IAM permissions.

The investigation must examine cryptographic input and configuration, not only authorization.

---

## 26. Remediation and Recovery Verification — ORD-3004

### Step 1 — Restore Correct Key Configuration

```bash
export APP_DECRYPT_KEY_ARN="$PRIMARY_KEY_ARN"
```

### Step 2 — Restore Original Ciphertext Reference

```bash
export APP_CIPHERTEXT_FILE="ciphertext-original.bin"
```

### Step 3 — Verify Original Ciphertext Integrity

```bash
sha256sum -c \
  evidence/ciphertext-original.sha256
```

Expected:

```text
ciphertext-original.bin: OK
```

### Step 4 — Decrypt Using Correct Configuration

```bash
app_aws kms decrypt \
  --ciphertext-blob "fileb://$APP_CIPHERTEXT_FILE" \
  --key-id "$APP_DECRYPT_KEY_ARN" \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  --query Plaintext \
  --output text |
base64 --decode > decrypted.txt
```

### Step 5 — Verify Plaintext

```bash
cmp -s plaintext.txt decrypted.txt \
  && echo "RECOVERY SUCCESSFUL"
```

Expected:

```text
RECOVERY SUCCESSFUL
```

### Step 6 — Save Recovery Timestamp

```bash
date -u '+%Y-%m-%dT%H:%M:%SZ' \
  > evidence/recovery-completed.txt
```

### Step 7 — Verify Final Key State

```bash
aws kms describe-key \
  --key-id "$PRIMARY_KEY_ARN" \
  --region "$AWS_REGION" \
  > evidence/primary-key-recovery.json
```

```bash
jq -e '
  .KeyMetadata.KeyState == "Enabled"
' evidence/primary-key-recovery.json
```

Expected:

```text
true
```

### Final Verification Matrix

| Test | Baseline | Fault | Recovery |
|---|---|---|---|
| Primary KMS key | Enabled | Enabled | Enabled |
| Application IAM | Correct | Correct | Correct |
| Original ciphertext | Valid | Valid | Valid |
| Wrong-key request | Not used | IncorrectKeyException | Corrected |
| Corrupted ciphertext | Not used | Invalid ciphertext | Original restored |
| Decryption | Successful | Failed for injected faults | Successful |
| Plaintext comparison | Matched | Not applicable | Matched |

### Recovery Conclusion

The application successfully decrypts data again after the correct key configuration and original ciphertext are restored.

---

## 27. Security, Monitoring, and Prevention

### Least-Privilege KMS Permissions

In production, an application should only have `kms:Decrypt` permission on the keys required for its workload.

This lab temporarily allows decryption using both test keys to isolate the incorrect-key failure.

### Application Configuration Management

Store the intended key ARN in controlled application configuration.

Review changes before deployment.

### Ciphertext Integrity

Preserve ciphertext blobs without unexpected conversion, truncation, or modification.

### Binary-Safe Storage

Avoid accidentally treating arbitrary ciphertext bytes as plain text.

### Application Smoke Tests

Test encryption and decryption during deployment validation.

### CloudTrail Monitoring

Review failed KMS operations and investigate unusual decryption patterns.

### Recovery Planning

Maintain approved backups or recovery copies of critical encrypted data.

### Key Lifecycle Management

Do not disable or delete keys that protect data still needed by applications.

### Security Monitoring Matrix

| Control | Purpose |
|---|---|
| IAM least privilege | Limit cryptographic access |
| Key ARN validation | Prevent wrong-key configuration |
| Application configuration review | Detect deployment mistakes |
| SHA-256 verification | Detect ciphertext changes |
| CloudTrail | Audit KMS operations |
| Smoke tests | Validate encryption workflows |
| Backup and recovery | Restore required ciphertext |
| Key lifecycle monitoring | Prevent accidental key unavailability |

### Important Security Lesson

Decryption can fail because of incorrect cryptographic inputs even when AWS authorization is correct.

Cloud Security Engineers must understand both access control and cryptographic validation.

---

## 28. Cost Management and Comprehensive Cleanup

### Cost Considerations

| Resource | Potential Cost |
|---|---|
| Primary customer-managed KMS key | Key-related charges |
| Secondary customer-managed KMS key | Key-related charges |
| KMS Encrypt operations | API request charges |
| KMS Decrypt operations | API request charges |
| CloudTrail | Applicable logging and storage |
| IAM role | No separate IAM role charge |

### Step 1 — Save Resource Variables

```bash
cat > lab03-resources.env <<EOF
export AWS_REGION="$AWS_REGION"
export AWS_DEFAULT_REGION="$AWS_REGION"
export ACCOUNT_ID="$ACCOUNT_ID"
export PRIMARY_KEY_ID="$PRIMARY_KEY_ID"
export PRIMARY_KEY_ARN="$PRIMARY_KEY_ARN"
export WRONG_KEY_ID="$WRONG_KEY_ID"
export WRONG_KEY_ARN="$WRONG_KEY_ARN"
export PRIMARY_ALIAS="$PRIMARY_ALIAS"
export WRONG_ALIAS="$WRONG_ALIAS"
export ROLE_NAME="$ROLE_NAME"
export ROLE_ARN="$ROLE_ARN"
export POLICY_NAME="$POLICY_NAME"
export PROJECT_TAG="$PROJECT_TAG"
EOF

chmod 600 lab03-resources.env
```

Restore variables in a new shell:

```bash
source lab03-resources.env
```

### Step 2 — Verify Primary Key Tags

```bash
aws kms list-resource-tags \
  --key-id "$PRIMARY_KEY_ID" \
  --region "$AWS_REGION"
```

### Step 3 — Verify Secondary Key Tags

```bash
aws kms list-resource-tags \
  --key-id "$WRONG_KEY_ID" \
  --region "$AWS_REGION"
```

### Step 4 — Verify IAM Role Tags

```bash
aws iam list-role-tags \
  --role-name "$ROLE_NAME"
```

Confirm all resources belong to:

```text
KMS-Troubleshooting-Lab03
```

### Step 5 — Delete IAM Inline Policy

```bash
aws iam delete-role-policy \
  --role-name "$ROLE_NAME" \
  --policy-name "$POLICY_NAME"
```

### Step 6 — Delete IAM Role

```bash
aws iam delete-role \
  --role-name "$ROLE_NAME"
```

### Step 7 — Delete Primary Key Alias

```bash
aws kms delete-alias \
  --alias-name "$PRIMARY_ALIAS" \
  --region "$AWS_REGION"
```

### Step 8 — Delete Wrong Key Alias

```bash
aws kms delete-alias \
  --alias-name "$WRONG_ALIAS" \
  --region "$AWS_REGION"
```

### Step 9 — Schedule Primary Key Deletion

**Only proceed after confirming that the disposable key protects no data that must be retained.**

```bash
aws kms schedule-key-deletion \
  --key-id "$PRIMARY_KEY_ID" \
  --pending-window-in-days 7 \
  --region "$AWS_REGION" \
  > evidence/primary-key-deletion.json
```

### Step 10 — Schedule Secondary Key Deletion

```bash
aws kms schedule-key-deletion \
  --key-id "$WRONG_KEY_ID" \
  --pending-window-in-days 7 \
  --region "$AWS_REGION" \
  > evidence/wrong-key-deletion.json
```

### Step 11 — Verify Both Keys

```bash
for KEY in "$PRIMARY_KEY_ID" "$WRONG_KEY_ID"; do
  aws kms describe-key \
    --key-id "$KEY" \
    --region "$AWS_REGION" \
    --query 'KeyMetadata.[KeyId,KeyState,DeletionDate]' \
    --output table
done
```

Expected for both keys:

```text
PendingDeletion
```

### Important

KMS key deletion is not immediate.

AWS requires a waiting period between 7 and 30 days before permanent deletion.

Never schedule deletion for a production key or a key protecting data that must remain recoverable.

### Step 12 — Remove Local Sensitive Files

```bash
rm -f plaintext.txt

rm -f decrypted.txt

rm -f ciphertext-original.bin

rm -f ciphertext-corrupted.bin

rm -f evidence/assumed-role.json
```

### Step 13 — Verify IAM Role Deletion

```bash
aws iam get-role \
  --role-name "$ROLE_NAME"
```

Expected: resource-not-found response.

### Step 14 — Verify Alias Deletion

```bash
aws kms list-aliases \
  --region "$AWS_REGION" \
  --query "Aliases[?AliasName=='$PRIMARY_ALIAS' || AliasName=='$WRONG_ALIAS']"
```

Expected:

```json
[]
```

### Cleanup Matrix

| Resource | Expected State |
|---|---|
| Application IAM role | Deleted |
| Application IAM policy | Deleted |
| Primary KMS alias | Deleted |
| Secondary KMS alias | Deleted |
| Primary KMS key | PendingDeletion |
| Secondary KMS key | PendingDeletion |
| Temporary credentials | Deleted |
| Plaintext | Deleted |
| Original ciphertext | Deleted locally |
| Corrupted ciphertext | Deleted locally |
| Sanitized incident evidence | Retained privately |

---

## 29. Interview Preparation — Questions and Answers

### Q1. What is AWS KMS Decrypt?

An AWS KMS operation that decrypts supported ciphertext using the appropriate KMS key and cryptographic parameters.

### Q2. What causes IncorrectKeyException?

The supplied key identifier does not match the KMS key used to encrypt the ciphertext.

### Q3. What causes InvalidCiphertextException?

AWS KMS cannot validate the supplied ciphertext or associated authenticated data.

### Q4. Can a user have kms:Decrypt permission and still fail decryption?

Yes. Authorization may be correct while the KMS key selection or ciphertext is invalid.

### Q5. Does permission to decrypt with Key B mean Key B can decrypt ciphertext from Key A?

No. Different KMS keys do not share interchangeable cryptographic key material.

### Q6. Why did we create two KMS keys?

To reproduce a wrong-key decryption failure in a controlled environment.

### Q7. Why did the application role have Decrypt permission on both test keys?

To isolate the incorrect-key error from an IAM authorization error.

### Q8. What is a ciphertext blob?

An encrypted binary object returned by a cryptographic operation such as AWS KMS Encrypt.

### Q9. Does symmetric KMS ciphertext contain metadata identifying the original key?

Yes. AWS KMS can use metadata in supported symmetric ciphertext to determine the encryption key.

### Q10. Is KeyId required when decrypting symmetric KMS ciphertext?

No. It is optional for supported symmetric ciphertext, but specifying the expected key can help validate configuration.

### Q11. How do you determine which key encrypted data in this lab?

Inspect the `KeyId` returned by the original successful Encrypt operation.

### Q12. Why did the wrong-key decryption fail?

The requested KMS key was different from the key used to encrypt the ciphertext.

### Q13. What is ciphertext corruption?

An unintended or unauthorized change to encrypted data.

### Q14. Why did corrupted ciphertext fail decryption?

The modified ciphertext no longer satisfied the cryptographic validation requirements.

### Q15. What is SHA-256?

A cryptographic hash algorithm that produces a fixed-length digest useful for detecting changes to files.

### Q16. Does SHA-256 decrypt ciphertext?

No. It calculates a digest for integrity comparison.

### Q17. Can additional IAM permissions repair corrupted ciphertext?

No. The application needs valid ciphertext or another legitimate recovery method.

### Q18. What is the difference between AccessDeniedException and IncorrectKeyException?

AccessDenied indicates an authorization failure. IncorrectKey indicates the wrong KMS key was specified.

### Q19. What is the difference between IncorrectKeyException and InvalidCiphertextException?

IncorrectKey indicates a mismatch between the specified key and ciphertext. InvalidCiphertext indicates failure to validate the ciphertext or authenticated data.

### Q20. What does DescribeKey help investigate?

Key state, key ARN, key usage, specification, and other metadata.

### Q21. Why is CloudTrail useful?

It can provide evidence of KMS decryption attempts, errors, request parameters, and caller identity.

### Q22. How could a deployment cause this incident?

A deployment could change the application key ARN or modify how encrypted data is stored or processed.

### Q23. How can Terraform help prevent wrong-key incidents?

Terraform can manage KMS keys and application infrastructure configurations through reviewed, version-controlled code.

### Q24. How would you prevent ciphertext corruption?

Use binary-safe storage, correct encoding, controlled data processing, integrity checks, and reliable recovery mechanisms.

### Q25. How would you explain this lab in an interview?

I created an AWS KMS troubleshooting environment using two customer-managed symmetric keys and a dedicated application IAM role.

I configured encryption and decryption permissions, assumed the application role using AWS STS, and established a successful encryption and decryption baseline.

Next, I deliberately changed the application's decryption key from Key A to Key B. Even though both keys were enabled and the role had permission to decrypt using them, the operation failed because the ciphertext was originally encrypted using Key A.

I investigated the key ARNs, IAM permissions, key states, original encryption response, and error details.

After restoring the correct key configuration, I verified successful decryption.

I then modified one byte of a copy of the ciphertext to reproduce a cryptographic validation failure.

I compared SHA-256 checksums, confirmed that the original ciphertext remained valid, and restored the intact ciphertext.

Finally, I reviewed CloudTrail evidence, verified recovery, removed temporary IAM resources, and scheduled deletion of both disposable KMS keys.

This demonstrated experience with AWS KMS decryption, cryptographic integrity, IAM authorization, application configuration troubleshooting, incident investigation, and recovery.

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
│   ├── README.md
│   ├── .gitignore
│   ├── role-trust.json
│   ├── app-policy.json
│   ├── lab03-resources.env
│   ├── plaintext.txt
│   ├── decrypted.txt
│   ├── ciphertext-original.bin
│   ├── ciphertext-corrupted.bin
│   │
│   └── evidence/
│       ├── primary-key-created.json
│       ├── primary-key-baseline.json
│       ├── wrong-key-created.json
│       ├── wrong-key-baseline.json
│       ├── role-created.json
│       ├── iam-policy-baseline.json
│       ├── assumed-role.json
│       ├── application-identity.json
│       ├── baseline-encrypt.json
│       ├── ciphertext-original.sha256
│       ├── wrong-key-fault-start.txt
│       ├── wrong-key-response.json
│       ├── wrong-key-error.txt
│       ├── primary-key-during-fault.json
│       ├── wrong-key-during-fault.json
│       ├── iam-during-fault.json
│       ├── corruption-fault-start.txt
│       ├── corrupt-decrypt-response.json
│       ├── corrupt-decrypt-error.txt
│       ├── ciphertext-comparison.txt
│       ├── cloudtrail-decrypt.json
│       ├── recovery-completed.txt
│       ├── primary-key-recovery.json
│       ├── primary-key-deletion.json
│       └── wrong-key-deletion.json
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
    └── README.md
```

### Recommended Public GitHub Structure

```text
03-kms-decrypt-failure/
├── README.md
└── .gitignore
```

Generated policies, temporary credentials, plaintext, ciphertext, and private evidence are excluded from Git.

The README provides all AWS CLI commands required to recreate the scenarios.

### Skills Demonstrated

- AWS Key Management Service.
- Customer-managed KMS keys.
- Symmetric encryption.
- KMS key IDs and ARNs.
- KMS aliases.
- IAM application roles.
- AWS STS.
- IAM identity-based policies.
- KMS key policies.
- Encryption and decryption.
- `IncorrectKeyException`.
- `InvalidCiphertextException`.
- AWS CLI binary handling.
- Ciphertext metadata.
- SHA-256 integrity verification.
- Linux Bash.
- Python file manipulation.
- jq JSON analysis.
- CloudTrail investigation.
- Application configuration troubleshooting.
- Production fault injection.
- Root cause analysis.
- Least-privilege remediation.
- Cryptographic recovery.
- Secure resource cleanup.

### Lessons Learned

This lab demonstrates that AWS KMS decryption failures are not always caused by missing permissions.

We established a healthy encryption environment using a customer-managed symmetric KMS key.

We then reproduced two independent decryption failures.

The first failure occurred because the application requested decryption using a different KMS key from the key originally used for encryption.

The second failure occurred because the ciphertext was modified.

Both failures happened while the IAM role had the necessary decryption permissions and the relevant KMS keys remained enabled.

We investigated key identifiers, key states, ciphertext checksums, IAM permissions, actual error messages, and available CloudTrail evidence.

Finally, we restored the original key configuration and intact ciphertext, verifying successful decryption.

### Final Outcome

| Item | Expected Result |
|---|---|
| Incident ID | INC-KMS-003 |
| Scenario | KMS Decrypt Failure |
| AWS Region | us-east-1 |
| Application Role | kms-lab03-app-role |
| Primary Key | Key A |
| Incorrect Key | Key B |
| Baseline Event | ORD-3001 |
| Baseline Result | Successful encryption/decryption |
| Fault 1 | Wrong KMS key |
| Fault 1 Error | IncorrectKeyException |
| Fault 2 | Corrupted ciphertext |
| Fault 2 Error | InvalidCiphertextException, or another validation error |
| Root Cause 1 | Incorrect application key configuration |
| Root Cause 2 | Ciphertext integrity failure |
| Remediation | Restore correct key and ciphertext |
| Recovery Event | ORD-3004 |
| Recovery Result | Successful decryption |
| Audit | CloudTrail investigated |
| Cleanup | IAM deleted; two KMS keys scheduled for deletion |
| Incident Status | Resolved upon successful verification |

### Final Conclusion

Successful AWS KMS decryption requires correct authorization, the appropriate cryptographic key, valid ciphertext, and correct cryptographic parameters.

An application can have valid `kms:Decrypt` permissions while decryption still fails because of incorrect key selection or corrupted ciphertext.

Cloud Engineers and Cloud Security Engineers must distinguish authorization failures from cryptographic input failures before applying remediation.

**Key Takeaway: When AWS KMS decryption fails, verify the calling identity, key ARN, key state, ciphertext integrity, encryption metadata, and cryptographic parameters before changing IAM permissions.**

---

## Official AWS Documentation

- [AWS KMS Developer Guide](https://docs.aws.amazon.com/kms/latest/developerguide/overview.html)
- [AWS KMS Encrypt API](https://docs.aws.amazon.com/kms/latest/APIReference/API_Encrypt.html)
- [AWS KMS Decrypt API](https://docs.aws.amazon.com/kms/latest/APIReference/API_Decrypt.html)
- [AWS CLI — Encrypt](https://docs.aws.amazon.com/cli/latest/reference/kms/encrypt.html)
- [AWS CLI — Decrypt](https://docs.aws.amazon.com/cli/latest/reference/kms/decrypt.html)
- [AWS KMS Key Policies](https://docs.aws.amazon.com/kms/latest/developerguide/key-policies.html)
- [AWS KMS IAM Policies](https://docs.aws.amazon.com/kms/latest/developerguide/iam-policies.html)
- [AWS KMS Troubleshooting](https://docs.aws.amazon.com/kms/latest/developerguide/troubleshooting.html)
- [AWS KMS CloudTrail Logging](https://docs.aws.amazon.com/kms/latest/developerguide/logging-using-cloudtrail.html)
- [AWS CLI — ScheduleKeyDeletion](https://docs.aws.amazon.com/cli/latest/reference/kms/schedule-key-deletion.html)
- [AWS KMS Key Deletion](https://docs.aws.amazon.com/kms/latest/developerguide/deleting-keys.html)
- [AWS KMS Pricing](https://aws.amazon.com/kms/pricing/)