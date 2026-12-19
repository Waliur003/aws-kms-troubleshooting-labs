# Lab 09 — AWS KMS Key Rotation Investigation

**Production-Style AWS Cloud Engineering & Cloud Security Engineering Troubleshooting**

## Overview

This lab demonstrates how to investigate AWS Key Management Service (AWS KMS) key rotation, verify key-material rotation history, and confirm that previously encrypted data remains decryptable after rotation.

AWS KMS protects sensitive application data using cryptographic keys.

Organizations configure KMS key rotation to follow security policies, improve cryptographic key management, and meet applicable compliance requirements.

However, application teams sometimes misunderstand how AWS KMS rotation works.

A common misconception is that rotating a KMS key creates an entirely new key identity and destroys the material needed to decrypt old ciphertext.

For supported AWS KMS automatic and on-demand key-material rotation, this is incorrect.

AWS KMS maintains the existing logical KMS key, preserves its key ID and ARN, and retains previous AWS-generated key material to support decryption of previously encrypted ciphertext.

New encryption operations use the latest key material.

In this lab, we create a customer-managed symmetric KMS key, encrypt a transaction before rotation, configure automatic rotation, and perform one on-demand rotation.

We investigate rotation status, completed rotation history, key metadata, key identity, and CloudTrail audit records.

After rotation, we decrypt the original ciphertext and verify that its plaintext matches the original transaction.

We also encrypt and decrypt new data using the same KMS key.

Finally, we disable scheduled rotation on the disposable lab key, remove its alias, schedule key deletion, and clean up local data.

**Primary Learning Outcome:** Understand the difference between KMS key-material rotation and logical key replacement, investigate rotation history, and verify cryptographic compatibility before and after rotation.

---

## 01. Incident Metadata

| Item | Configuration |
|---|---|
| Incident ID | `INC-KMS-009` |
| Lab | 09 — KMS Key Rotation Investigation |
| Difficulty | Advanced |
| Incident Category | Key Lifecycle and Rotation Investigation |
| Primary Service | AWS Key Management Service |
| Supporting Services | IAM, CloudTrail, EventBridge |
| AWS Region | `us-east-1` |
| AWS Accounts | One |
| Operating System | WSL2 Ubuntu |
| Tools | AWS CLI v2, Bash, jq |
| Application | `PaymentService` |
| KMS Key Type | Customer-managed symmetric |
| Key Specification | `SYMMETRIC_DEFAULT` |
| Key Usage | `ENCRYPT_DECRYPT` |
| Key Material Origin | `AWS_KMS` |
| KMS Alias | `alias/kms-lab09-rotation-key` |
| Automatic Rotation Interval | 180 days |
| On-Demand Rotation | One |
| Project Tag | `KMS-Troubleshooting-Lab09` |
| Baseline Transaction | `TXN-9001` |
| Post-Rotation Transaction | `TXN-9002` |
| Primary Investigation | Rotation status and history |
| Recovery Validation | Decrypt original ciphertext |
| Expected Result | Both transactions decrypt successfully |
| Cleanup | Disable rotation, delete alias, schedule key deletion |

### Incident Classification

**Simulated Severity:** SEV-3 — Security investigation / suspected service impact.

This exercise does not deliberately create a cryptographic outage.

It reproduces the situation where an application team suspects that KMS key rotation has made existing encrypted data inaccessible.

### Potential Business Impact

- Payment processing concerns.
- Unnecessary incident escalation.
- Risk of incorrect key replacement.
- Accidental re-encryption or data migration.
- Unexpected changes to aliases.
- Compliance concerns about rotation status.
- Production failures if old keys are deleted prematurely.
- Increased operational risk from misunderstood key lifecycle behavior.

### Expected Outcome

The security engineer confirms that the logical KMS key remains unchanged and that old and new ciphertext can be decrypted successfully.

---

## 02. Learning Objectives

This lab covers:

1. AWS KMS fundamentals.
2. Customer-managed KMS keys.
3. Symmetric encryption.
4. Key material versus logical key identity.
5. Automatic key rotation.
6. On-demand key rotation.
7. Manual key rotation.
8. KMS key IDs.
9. KMS key ARNs.
10. KMS key aliases.
11. Rotation eligibility.
12. KMS key origin.
13. Rotation periods.
14. Rotation schedules.
15. Rotation history.
16. Key material identifiers.
17. `kms:DescribeKey`.
18. `kms:GetKeyRotationStatus`.
19. `kms:EnableKeyRotation`.
20. `kms:RotateKeyOnDemand`.
21. `kms:ListKeyRotations`.
22. `kms:Encrypt`.
23. `kms:Decrypt`.
24. CloudTrail rotation events.
25. Cryptographic compatibility.
26. Existing ciphertext recovery.
27. Key lifecycle security.
28. Rotation-related troubleshooting.
29. Cost management.
30. Safe cleanup and interview preparation.

---

## 03. Production Incident Scenario

### Business Context

A financial technology company operates an application called `PaymentService`.

The application uses AWS KMS to encrypt payment transaction records.

The company's security team configures automatic key rotation to meet internal security requirements.

Following a key rotation, application engineers raise a concern:

> The KMS key has rotated. Does this mean transactions encrypted before rotation can no longer be decrypted?

The application team considers creating a replacement KMS key and re-encrypting existing data.

Before taking any action, the Cloud Security Engineer must investigate the actual key rotation behavior.

### Investigation Questions

- Is automatic rotation enabled?
- What rotation period is configured?
- Has an on-demand rotation completed?
- Did the key ID change?
- Did the key ARN change?
- Was the original key material retained?
- Can old ciphertext still be decrypted?
- Can new ciphertext be encrypted and decrypted?
- Did the rotation change authorization policies?
- Is the application using the original key or a replacement key?

### Incident Goal

Provide evidence that distinguishes normal KMS key-material rotation from an actual cryptographic failure or manual key replacement.

---

## 04. Healthy Architecture Before Rotation

```text
                    AWS ACCOUNT
 +--------------------------------------------------+
 |                                                  |
 |                  PaymentService                  |
 |                        |                         |
 |                        v                         |
 |                  AWS KMS Encrypt                 |
 |                        |                         |
 |                        v                         |
 |                Customer-Managed Key              |
 |                        |                         |
 |                        v                         |
 |                 Original Key Material            |
 |                        |                         |
 |                        v                         |
 |                  Encrypted TXN-9001              |
 |                        |                         |
 |                        v                         |
 |                   Ciphertext                     |
 |                                                  |
 +--------------------------------------------------+
```

### Initial Configuration

| Component | Value |
|---|---|
| Logical KMS key | Created |
| Key state | Enabled |
| Key material | Original |
| Key ARN | Original ARN |
| Key ID | Original ID |
| Automatic rotation | Initially disabled |
| Application encryption | Successful |
| Application decryption | Successful |

### Expected Baseline

The original transaction, `TXN-9001`, can be encrypted and decrypted before rotation.

---

## 05. Architecture After Key-Material Rotation

```text
                    AWS ACCOUNT
 +---------------------------------------------------+
 |                                                   |
 |                   PaymentService                  |
 |                         |                         |
 |                         v                         |
 |                  Same KMS Key ARN                 |
 |                         |                         |
 |                         v                         |
 |                 Logical AWS KMS Key               |
 |                         |                         |
 |              +----------+----------+              |
 |              |                     |              |
 |              v                     v              |
 |       Original Material      Rotated Material     |
 |              |                     |              |
 |              v                     v              |
 |         Old Ciphertext         New Ciphertext     |
 |              |                     |              |
 |              v                     v              |
 |       TXN-9001 Decrypts      TXN-9002 Decrypts    |
 |                                                   |
 +---------------------------------------------------+
```

### Expected Post-Rotation State

| Component | State |
|---|---|
| Logical KMS key | Unchanged |
| Key ID | Unchanged |
| Key ARN | Unchanged |
| Key policy | Unchanged |
| Key alias | Unchanged |
| Original AWS-generated material | Retained |
| New material | Used for new encryption |
| Old ciphertext | Decryptable |
| New ciphertext | Decryptable |

### Important Principle

AWS KMS automatically selects the required material version when decrypting ciphertext created with the same logical KMS key.

Applications do not choose the underlying key-material version.

---

## 06. Understanding KMS Keys and Key Material

### Logical KMS Key

A logical KMS key is the AWS resource identified by a KMS key ID and ARN.

It has metadata, policies, operational state, and cryptographic key material.

### Key Material

Key material is the cryptographic material used to perform encryption and decryption.

A KMS key may have multiple historical material versions when supported rotation occurs.

### Key Identity

Example key ARN:

```text
arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab
```

### Key-Material Lifecycle

```text
Logical KMS Key
      |
      +-- Original key material
      |
      +-- Rotated key material
      |
      +-- Future rotated material
```

### Important Distinction

Rotation of supported key material does not mean the KMS key resource itself has been deleted or replaced.

---

## 07. Automatic vs. On-Demand vs. Manual Rotation

| Feature | Automatic | On-Demand | Manual |
|---|---|---|---|
| Trigger | Scheduled | Authorized API request | Administrator workflow |
| Existing logical KMS key | Preserved | Preserved | Usually replaced |
| Key ID changes | No | No | Yes, when a new key is created |
| Key ARN changes | No | No | Yes, when a new key is created |
| Old AWS-generated material retained | Yes | Yes | Old key must be retained |
| Scheduled rotation interval | Yes | No | Not automatically |
| Application key reference update | Not required | Not required | May be required |

### Automatic Rotation

AWS KMS rotates supported key material according to a configured schedule.

### On-Demand Rotation

An authorized principal initiates rotation without waiting for the automatic schedule.

### Manual Rotation

An administrator creates a different KMS key and moves applications to the replacement key, sometimes by updating a KMS alias.

### Production Lesson

Changing the target of a KMS alias is not the same operation as rotating material inside an existing KMS key.

---

## 08. Rotation Eligibility and Limitations

### Supported Lab Configuration

```text
KeySpec = SYMMETRIC_DEFAULT
KeyUsage = ENCRYPT_DECRYPT
Origin = AWS_KMS
KeyState = Enabled
```

This customer-managed key supports automatic and on-demand rotation.

### Automatic Rotation Period

AWS KMS supports configurable automatic rotation intervals of:

```text
Minimum: 90 days
Maximum: 2560 days
Default when enabled without an interval: 365 days
```

This lab uses:

```text
180 days
```

### Unsupported or Different Cases

Automatic rotation is not available for all KMS key types.

Examples requiring different rotation strategies include:

- Asymmetric KMS keys.
- HMAC KMS keys.
- Keys in custom key stores.
- Keys with imported key material.

On-demand rotation has different support rules from automatic rotation. For some eligible keys with imported material, on-demand rotation can be performed using prepared replacement material.

### On-Demand Rotation Limit

AWS KMS limits the number of on-demand rotations per key.

For eligible keys, the documented limit is 25 on-demand rotations per KMS key.

### Important

Never repeatedly initiate rotation merely to confirm that it succeeded.

Use rotation status and rotation history instead.

---

## 09. Prerequisites and Safety

### Required Environment

- AWS sandbox account.
- WSL2 Ubuntu.
- AWS CLI v2.
- Bash.
- jq.
- Authorized AWS credentials.

### Relevant KMS Permissions

```text
kms:CreateKey
kms:CreateAlias
kms:DescribeKey
kms:GetKeyRotationStatus
kms:EnableKeyRotation
kms:DisableKeyRotation
kms:RotateKeyOnDemand
kms:ListKeyRotations
kms:Encrypt
kms:Decrypt
kms:ListResourceTags
kms:DeleteAlias
kms:ScheduleKeyDeletion
```

### Additional Permissions

```text
sts:GetCallerIdentity
cloudtrail:LookupEvents
```

These are relevant IAM actions, not a complete policy.

### Safety Rules

1. Use a sandbox AWS account.
2. Create a disposable KMS key.
3. Never rotate a production key solely for this lab.
4. Never schedule deletion of a production key.
5. Use fabricated payment information.
6. Preserve original ciphertext.
7. Record the original key ID and ARN.
8. Perform only one on-demand rotation.
9. Confirm rotation completion before evaluating the final results.
10. Verify ownership tags before cleanup.

### Cost Warning

Customer-managed KMS keys, key-material rotations, and KMS requests may incur AWS charges.

---

## 10. Prepare WSL2 Ubuntu

### Step 1 — Open Repository

```bash
cd ~/aws-kms-troubleshooting-labs
```

### Step 2 — Create Lab Folder

```bash
mkdir -p 09-kms-key-rotation-investigation

cd 09-kms-key-rotation-investigation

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

### Step 8 — Configure Lab Variables

```bash
export KEY_ALIAS="alias/kms-lab09-rotation-key"

export PROJECT_TAG="KMS-Troubleshooting-Lab09"

export ROTATION_DAYS=180
```

### Step 9 — Verify Configuration

```bash
echo "Account: $ACCOUNT_ID"

echo "Region: $AWS_REGION"

echo "Alias: $KEY_ALIAS"

echo "Rotation interval: $ROTATION_DAYS days"
```

### Step 10 — Create .gitignore

```bash
cat > .gitignore <<'EOF'
# Private troubleshooting evidence
evidence/

# Local plaintext
plaintext-before.txt
plaintext-after.txt
decrypted-before.txt
decrypted-after.txt

# Local ciphertext
ciphertext-before.bin
ciphertext-after.bin

# Generated resource references
lab09-resources.env

# Credentials and sensitive files
.env
.env.*
*.pem
*.key
*.log
EOF
```

---

## 11. Verify Resource Names Are Available

### Step 1 — Check KMS Alias

```bash
aws kms describe-key \
  --key-id "$KEY_ALIAS" \
  --region "$AWS_REGION"
```

### Expected

In a fresh sandbox:

```text
NotFoundException
```

If the alias already exists, inspect its ownership and do not overwrite an unrelated KMS resource.

### Step 2 — Verify Intended Account

```bash
aws sts get-caller-identity \
  --query Account \
  --output text
```

Confirm that it matches `$ACCOUNT_ID`.

---

## 12. Create Customer-Managed Symmetric KMS Key

### Step 1 — Create Key

```bash
aws kms create-key \
  --description "Lab 09 - KMS Key Rotation Investigation" \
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

### Step 4 — Inspect Key Identifiers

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

### Step 7 — Inspect Key Metadata

```bash
jq '{
  KeyId: .KeyMetadata.KeyId,
  Arn: .KeyMetadata.Arn,
  KeyState: .KeyMetadata.KeyState,
  KeySpec: .KeyMetadata.KeySpec,
  KeyUsage: .KeyMetadata.KeyUsage,
  Origin: .KeyMetadata.Origin
}' evidence/key-baseline.json
```

### Step 8 — Verify Rotation Eligibility

```bash
jq -e '
  .KeyMetadata.KeyState == "Enabled"
  and .KeyMetadata.KeySpec == "SYMMETRIC_DEFAULT"
  and .KeyMetadata.KeyUsage == "ENCRYPT_DECRYPT"
  and .KeyMetadata.Origin == "AWS_KMS"
' evidence/key-baseline.json
```

Expected:

```text
true
```

### Result

A customer-managed symmetric KMS key is available for rotation testing.

---

## 13. Investigate Initial Rotation Status

### Step 1 — Retrieve Rotation Status

```bash
aws kms get-key-rotation-status \
  --key-id "$KEY_ID" \
  --region "$AWS_REGION" \
  > evidence/rotation-status-initial.json
```

### Step 2 — Inspect Fields

```bash
jq '{
  KeyRotationEnabled,
  RotationPeriodInDays,
  NextRotationDate,
  OnDemandRotationStartDate
}' evidence/rotation-status-initial.json
```

### Field Explanations

| Field | Description |
|---|---|
| `KeyRotationEnabled` | Automatic rotation enabled or disabled |
| `RotationPeriodInDays` | Automatic rotation interval |
| `NextRotationDate` | Next planned automatic rotation |
| `OnDemandRotationStartDate` | Start time of an in-progress on-demand rotation |

### Step 3 — Verify Initial State

```bash
jq -e '
  .KeyRotationEnabled == false
' evidence/rotation-status-initial.json
```

Expected:

```text
true
```

### Interpretation

A newly created customer-managed KMS key normally has automatic rotation disabled unless specifically configured.

---

## 14. Establish Pre-Rotation Encryption Baseline — TXN-9001

### Step 1 — Create Test Transaction

```bash
cat > plaintext-before.txt <<'EOF'
Transaction ID: TXN-9001
Application: PaymentService
Environment: Lab09
Status: BEFORE_ROTATION
EOF
```

### Step 2 — Encrypt the Transaction

```bash
aws kms encrypt \
  --key-id "$KEY_ARN" \
  --plaintext fileb://plaintext-before.txt \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  > evidence/encrypt-before.json
```

### Step 3 — Verify Encryption

```bash
jq -e \
  --arg key "$KEY_ARN" '
  .KeyId == $key
  and .CiphertextBlob != null
' evidence/encrypt-before.json
```

Expected:

```text
true
```

### Step 4 — Decode Ciphertext

```bash
jq -r '.CiphertextBlob' \
  evidence/encrypt-before.json |
base64 --decode > ciphertext-before.bin
```

### Step 5 — Decrypt

```bash
aws kms decrypt \
  --ciphertext-blob fileb://ciphertext-before.bin \
  --key-id "$KEY_ARN" \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  --query Plaintext \
  --output text |
base64 --decode > decrypted-before.txt
```

### Step 6 — Verify Plaintext

```bash
cmp -s plaintext-before.txt decrypted-before.txt \
  && echo "PRE-ROTATION BASELINE PASSED"
```

Expected:

```text
PRE-ROTATION BASELINE PASSED
```

### Step 7 — Save Ciphertext Checksum

```bash
sha256sum ciphertext-before.bin \
  > evidence/ciphertext-before.sha256
```

### Step 8 — Save Logical Key Identity

```bash
jq '{
  KeyId: .KeyMetadata.KeyId,
  Arn: .KeyMetadata.Arn,
  CreationDate: .KeyMetadata.CreationDate
}' evidence/key-baseline.json \
  > evidence/key-identity-before.json
```

### Important

Keep `ciphertext-before.bin` unchanged until after rotation.

It is the evidence used to validate historical ciphertext recovery.

---

## 15. Enable Automatic Key Rotation

### Step 1 — Configure 180-Day Rotation

```bash
aws kms enable-key-rotation \
  --key-id "$KEY_ID" \
  --rotation-period-in-days "$ROTATION_DAYS" \
  --region "$AWS_REGION"
```

### Step 2 — Retrieve Updated Status

```bash
aws kms get-key-rotation-status \
  --key-id "$KEY_ID" \
  --region "$AWS_REGION" \
  > evidence/rotation-status-enabled.json
```

### Step 3 — Inspect Rotation Settings

```bash
jq '{
  KeyRotationEnabled,
  RotationPeriodInDays,
  NextRotationDate
}' evidence/rotation-status-enabled.json
```

### Step 4 — Verify Configuration

```bash
jq -e \
  --argjson days "$ROTATION_DAYS" '
  .KeyRotationEnabled == true
  and .RotationPeriodInDays == $days
' evidence/rotation-status-enabled.json
```

Expected:

```text
true
```

### Important

Enabling automatic rotation does not immediately rotate the key.

It configures the rotation schedule.

### Expected Configuration

| Parameter | Value |
|---|---|
| Automatic rotation | Enabled |
| Rotation period | 180 days |
| KMS key state | Enabled |
| Key ID | Unchanged |
| Key ARN | Unchanged |

---

## 16. Investigate Initial Rotation History

### Step 1 — Retrieve History

```bash
aws kms list-key-rotations \
  --key-id "$KEY_ID" \
  --region "$AWS_REGION" \
  > evidence/rotation-history-before.json
```

### Step 2 — Inspect History

```bash
jq . evidence/rotation-history-before.json
```

### Step 3 — Inspect Completed Rotation Records

```bash
jq '.Rotations // []' \
  evidence/rotation-history-before.json
```

### Important

The default `ListKeyRotations` result may be empty for a new key that has not rotated.

To inspect the initial key material as well, use:

```bash
aws kms list-key-rotations \
  --key-id "$KEY_ID" \
  --include-key-material ALL_KEY_MATERIAL \
  --region "$AWS_REGION" \
  > evidence/key-material-before.json
```

### Step 4 — Inspect Key Material Records

```bash
jq '.Rotations // []' \
  evidence/key-material-before.json
```

### Result

We now have a rotation-history baseline to compare against the completed on-demand rotation.

---

## 17. Initiate On-Demand Rotation

### Step 1 — Verify Lab Ownership Tag

```bash
aws kms list-resource-tags \
  --key-id "$KEY_ID" \
  --region "$AWS_REGION" \
  > evidence/key-tags-before-rotation.json
```

### Step 2 — Inspect Tag

```bash
jq '.Tags' \
  evidence/key-tags-before-rotation.json
```

Expected project tag:

```text
KMS-Troubleshooting-Lab09
```

### Step 3 — Record Rotation Start Time

```bash
date -u '+%Y-%m-%dT%H:%M:%SZ' \
  > evidence/rotation-start.txt
```

### Step 4 — Initiate Rotation

```bash
aws kms rotate-key-on-demand \
  --key-id "$KEY_ID" \
  --region "$AWS_REGION" \
  > evidence/on-demand-rotation-response.json
```

### Step 5 — Inspect Response

```bash
jq . evidence/on-demand-rotation-response.json
```

### Expected Behavior

The request initiates an on-demand rotation operation.

The response does not necessarily mean the rotation has already completed.

### Important Safety Rule

Perform this command only once.

Do not repeatedly initiate on-demand rotation while waiting for the first rotation to finish.

---

## 18. Monitor On-Demand Rotation Progress

### Step 1 — Retrieve Status

```bash
aws kms get-key-rotation-status \
  --key-id "$KEY_ID" \
  --region "$AWS_REGION" \
  > evidence/rotation-status-after-request.json
```

### Step 2 — Inspect On-Demand Status

```bash
jq '{
  KeyRotationEnabled,
  RotationPeriodInDays,
  NextRotationDate,
  OnDemandRotationStartDate
}' evidence/rotation-status-after-request.json
```

### Status Interpretation

| Observation | Meaning |
|---|---|
| `OnDemandRotationStartDate` present | On-demand rotation is in progress |
| Field absent | No in-progress rotation is currently reported |
| `RotationType=ON_DEMAND` in history | Completed on-demand rotation |
| Automatic rotation enabled | Scheduled rotation remains configured |

### Step 3 — Retrieve Updated Rotation History

```bash
aws kms list-key-rotations \
  --key-id "$KEY_ID" \
  --region "$AWS_REGION" \
  > evidence/rotation-history-after.json
```

### Step 4 — Inspect Rotation Records

```bash
jq '.Rotations // []' \
  evidence/rotation-history-after.json
```

### Step 5 — Find On-Demand Rotation

```bash
jq '
  [.Rotations[]?
   | select(.RotationType == "ON_DEMAND")]
' evidence/rotation-history-after.json
```

### Step 6 — Verify Completed Rotation

```bash
jq -e '
  [.Rotations[]?
   | select(.RotationType == "ON_DEMAND")]
  | length >= 1
' evidence/rotation-history-after.json
```

Expected after completion:

```text
true
```

### Step 7 — Verify No Rotation Remains in Progress

```bash
aws kms get-key-rotation-status \
  --key-id "$KEY_ID" \
  --region "$AWS_REGION" \
  > evidence/rotation-status-completed.json
```

```bash
jq -e '
  .OnDemandRotationStartDate == null
' evidence/rotation-status-completed.json
```

Expected after completion:

```text
true
```

### Step 8 — Record Verification Timestamp

```bash
date -u '+%Y-%m-%dT%H:%M:%SZ' \
  > evidence/rotation-verified.txt
```

### Important

If no completed rotation record exists yet, inspect the status again later.

Do not start a second rotation.

---

## 19. Inspect Rotated Key Material

### Step 1 — Retrieve Full Material History

```bash
aws kms list-key-rotations \
  --key-id "$KEY_ID" \
  --include-key-material ALL_KEY_MATERIAL \
  --region "$AWS_REGION" \
  > evidence/key-material-after.json
```

### Step 2 — Inspect Key Material Metadata

```bash
jq '.Rotations[]? | {
  KeyId,
  KeyMaterialId,
  RotationDate,
  RotationType,
  KeyMaterialDescription
}' evidence/key-material-after.json
```

### Step 3 — Count Material Records

```bash
jq '
  [.Rotations[]?]
  | length
' evidence/key-material-after.json
```

### Step 4 — Compare Historical Records

```bash
echo "Before rotation:"

jq '.Rotations // []' evidence/key-material-before.json

echo "After rotation:"

jq '.Rotations // []' evidence/key-material-after.json
```

### Important

`KeyMaterialId` is metadata identifying a particular material version.

It does not expose the cryptographic key material.

Do not confuse the key material identifier with the logical KMS key ID.

### Expected Result

The history shows a completed on-demand rotation and associated key-material metadata.

---

## 20. Verify KMS Key ID and ARN Remain Unchanged

### Step 1 — Describe the Key

```bash
aws kms describe-key \
  --key-id "$KEY_ID" \
  --region "$AWS_REGION" \
  > evidence/key-after-rotation.json
```

### Step 2 — Compare Key IDs

```bash
jq -n \
  --slurpfile before evidence/key-baseline.json \
  --slurpfile after evidence/key-after-rotation.json \
  '$before[0].KeyMetadata.KeyId == $after[0].KeyMetadata.KeyId'
```

Expected:

```text
true
```

### Step 3 — Compare Key ARNs

```bash
jq -n \
  --slurpfile before evidence/key-baseline.json \
  --slurpfile after evidence/key-after-rotation.json \
  '$before[0].KeyMetadata.Arn == $after[0].KeyMetadata.Arn'
```

Expected:

```text
true
```

### Step 4 — Verify Key State

```bash
jq -e '
  .KeyMetadata.KeyState == "Enabled"
' evidence/key-after-rotation.json
```

Expected:

```text
true
```

### Step 5 — Verify Alias Target

```bash
aws kms list-aliases \
  --region "$AWS_REGION" \
  > evidence/aliases-after-rotation.json
```

```bash
jq -e \
  --arg alias "$KEY_ALIAS" \
  --arg key "$KEY_ID" '
  any(.Aliases[];
    .AliasName == $alias
    and .TargetKeyId == $key
  )
' evidence/aliases-after-rotation.json
```

Expected:

```text
true
```

### Verification Matrix

| Attribute | Before | After |
|---|---|---|
| Key ID | Original | Same |
| Key ARN | Original | Same |
| Key state | Enabled | Enabled |
| Alias | Original | Same |
| Alias target | Original key | Same key |
| Active material | Original | Rotated |
| Historical material | Original | Retained |

### Conclusion

AWS KMS rotated the underlying key material without replacing the logical KMS key.

---

## 21. Critical Recovery Test — Decrypt Old Ciphertext

### Objective

Prove that data encrypted before rotation can still be decrypted after the rotation.

### Step 1 — Verify Original Ciphertext Integrity

```bash
sha256sum -c evidence/ciphertext-before.sha256
```

Expected:

```text
ciphertext-before.bin: OK
```

### Step 2 — Decrypt TXN-9001

```bash
aws kms decrypt \
  --ciphertext-blob fileb://ciphertext-before.bin \
  --key-id "$KEY_ARN" \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  --query Plaintext \
  --output text |
base64 --decode > decrypted-before.txt
```

### Step 3 — Verify Plaintext

```bash
cmp -s plaintext-before.txt decrypted-before.txt \
  && echo "OLD CIPHERTEXT RECOVERY SUCCESSFUL"
```

Expected:

```text
OLD CIPHERTEXT RECOVERY SUCCESSFUL
```

### Why Decryption Works

AWS KMS retains the earlier AWS-generated key material for the same logical KMS key.

For supported KMS ciphertext, AWS KMS identifies the appropriate material version and uses it during decryption.

### Recovery Architecture

```text
TXN-9001 Original Ciphertext
             |
             v
       Same KMS Key ARN
             |
             v
     Historical Key Material
             |
             v
       AWS KMS Decrypt
             |
             v
     Original Plaintext
```

### Production Lesson

Existing KMS ciphertext does not need to be re-encrypted solely because supported automatic or on-demand key-material rotation occurred.

---

## 22. Encrypt and Decrypt New Data — TXN-9002

### Step 1 — Create New Transaction

```bash
cat > plaintext-after.txt <<'EOF'
Transaction ID: TXN-9002
Application: PaymentService
Environment: Lab09
Status: AFTER_ROTATION
EOF
```

### Step 2 — Encrypt Using Same Key ARN

```bash
aws kms encrypt \
  --key-id "$KEY_ARN" \
  --plaintext fileb://plaintext-after.txt \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  > evidence/encrypt-after.json
```

### Step 3 — Verify Returned Key ARN

```bash
jq -e \
  --arg key "$KEY_ARN" '
  .KeyId == $key
  and .CiphertextBlob != null
' evidence/encrypt-after.json
```

Expected:

```text
true
```

### Step 4 — Decode Ciphertext

```bash
jq -r '.CiphertextBlob' \
  evidence/encrypt-after.json |
base64 --decode > ciphertext-after.bin
```

### Step 5 — Decrypt New Ciphertext

```bash
aws kms decrypt \
  --ciphertext-blob fileb://ciphertext-after.bin \
  --key-id "$KEY_ARN" \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  --query Plaintext \
  --output text |
base64 --decode > decrypted-after.txt
```

### Step 6 — Compare Plaintext

```bash
cmp -s plaintext-after.txt decrypted-after.txt \
  && echo "POST-ROTATION ENCRYPTION SUCCESSFUL"
```

Expected:

```text
POST-ROTATION ENCRYPTION SUCCESSFUL
```

### Result

New encryption and decryption continue working using the original logical KMS key identity.

---

## 23. Verify Automatic Rotation Schedule Remains Active

### Step 1 — Retrieve Final Rotation Status

```bash
aws kms get-key-rotation-status \
  --key-id "$KEY_ID" \
  --region "$AWS_REGION" \
  > evidence/rotation-status-final.json
```

### Step 2 — Verify Automatic Rotation

```bash
jq -e \
  --argjson days "$ROTATION_DAYS" '
  .KeyRotationEnabled == true
  and .RotationPeriodInDays == $days
' evidence/rotation-status-final.json
```

Expected:

```text
true
```

### Step 3 — Inspect Next Rotation

```bash
jq '{
  KeyRotationEnabled,
  RotationPeriodInDays,
  NextRotationDate
}' evidence/rotation-status-final.json
```

### Important

On-demand rotation does not replace or reset the existing automatic rotation schedule.

### Verification Summary

| Component | Expected |
|---|---|
| Automatic rotation | Enabled |
| Rotation interval | 180 days |
| On-demand rotation | Completed |
| Key ID | Unchanged |
| Key ARN | Unchanged |
| TXN-9001 decryption | Successful |
| TXN-9002 encryption | Successful |
| TXN-9002 decryption | Successful |

---

## 24. Production Rotation Troubleshooting Scenarios

### Scenario A — Automatic Rotation Disabled

**Symptom:** An auditor expects automatic rotation, but it is disabled.

**Investigation:**

```bash
aws kms get-key-rotation-status \
  --key-id "$KEY_ID" \
  --region "$AWS_REGION"
```

**Root Cause:** Rotation was never enabled or was disabled.

**Remediation:** Apply the organization-approved rotation schedule to an eligible key.

### Scenario B — Incorrect Rotation Interval

**Symptom:** Internal policy requires rotation every 180 days, but the configured interval differs.

**Investigation:** Check `RotationPeriodInDays`.

**Remediation:** Update the configuration through an approved change.

### Scenario C — Rotation Still in Progress

**Symptom:** The on-demand API returned successfully, but the rotation history does not show completion.

**Investigation:** Inspect `OnDemandRotationStartDate` and completed history.

**Remediation:** Monitor the current operation instead of repeatedly initiating rotation.

### Scenario D — Application Reports a Different Key ARN

**Symptom:** The key ARN changed after an alleged rotation.

**Likely Explanation:** A replacement key was created or an alias was redirected.

**Investigation:** Compare key IDs, ARNs, and alias targets.

### Scenario E — Old Ciphertext Cannot Be Decrypted

**Symptom:** An application reports decryption errors following rotation.

**Investigation:**

- Caller identity.
- Actual error code.
- IAM permissions.
- KMS key policy.
- KMS key state.
- Correct key ARN and Region.
- Encryption context.
- Manual replacement or alias changes.
- Whether the ciphertext was altered.

**Important:** Do not automatically blame normal key-material rotation.

### Scenario F — Unsupported Key Type

**Symptom:** AWS rejects an automatic rotation configuration.

**Investigation:** Inspect `KeySpec`, `KeyUsage`, `Origin`, and key-store configuration.

**Remediation:** Use a supported rotation mechanism for the key type.

### Scenario G — Unexpected Rotation Cost

**Symptom:** KMS-related charges differ after a change to the rotation configuration.

**Investigation:** Review the current AWS KMS pricing model and key-material history.

**Remediation:** Evaluate the approved rotation cadence and associated cost.

---

## 25. CloudTrail Investigation

### Objective

Identify who configured rotation, who initiated on-demand rotation, and whether the cryptographic test requests completed.

### Step 1 — Query EnableKeyRotation

```bash
aws cloudtrail lookup-events \
  --lookup-attributes \
    AttributeKey=EventName,AttributeValue=EnableKeyRotation \
  --region "$AWS_REGION" \
  --max-results 50 \
  > evidence/cloudtrail-enable-rotation.json
```

### Step 2 — Query RotateKeyOnDemand

```bash
aws cloudtrail lookup-events \
  --lookup-attributes \
    AttributeKey=EventName,AttributeValue=RotateKeyOnDemand \
  --region "$AWS_REGION" \
  --max-results 50 \
  > evidence/cloudtrail-on-demand.json
```

### Step 3 — Query Encrypt

```bash
aws cloudtrail lookup-events \
  --lookup-attributes \
    AttributeKey=EventName,AttributeValue=Encrypt \
  --region "$AWS_REGION" \
  --max-results 50 \
  > evidence/cloudtrail-encrypt.json
```

### Step 4 — Query Decrypt

```bash
aws cloudtrail lookup-events \
  --lookup-attributes \
    AttributeKey=EventName,AttributeValue=Decrypt \
  --region "$AWS_REGION" \
  --max-results 50 \
  > evidence/cloudtrail-decrypt.json
```

### Step 5 — Inspect Recorded Events

```bash
for FILE in \
  evidence/cloudtrail-enable-rotation.json \
  evidence/cloudtrail-on-demand.json \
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
    userIdentity,
    requestParameters
  }'
done
```

### Step 6 — Verify Key References in Events

Inspect relevant KMS key identifiers, caller identities, and timestamps.

### Event Types

| Event | Investigation Purpose |
|---|---|
| `EnableKeyRotation` | Identify who enabled rotation |
| `RotateKeyOnDemand` | Identify who initiated rotation |
| `Encrypt` | Review pre- and post-rotation encryption |
| `Decrypt` | Review cryptographic recovery |
| `DisableKeyRotation` | Audit cleanup or schedule changes |
| `RotateKey` | Automatic rotation history when recorded |

### CloudTrail Limitations

- Events can be delayed.
- Event history is Region-specific.
- Some events may be excluded by logging configuration.
- An API initiation event alone does not prove rotation completion.
- Use `ListKeyRotations` to verify completed on-demand rotation.

### Incident Timeline

```text
Customer-Managed KMS Key Created
              |
              v
TXN-9001 Encrypted
              |
              v
Automatic Rotation Enabled
              |
              v
On-Demand Rotation Initiated
              |
              v
Rotation Status Investigated
              |
              v
Completed ON_DEMAND Rotation Verified
              |
              v
Key ID and ARN Compared
              |
              v
TXN-9001 Decrypted Successfully
              |
              v
TXN-9002 Encrypted and Decrypted
              |
              v
Suspected Rotation Incident Resolved
```

---

## 26. Root Cause Analysis — Five Whys

### Incident Description

The application team suspects that KMS rotation may prevent decryption of previously encrypted payment transactions.

### Why 1 — Why was an incident raised?

The team was concerned that rotated key material could make previous ciphertext inaccessible.

### Why 2 — Why did the team expect decryption to fail?

They assumed key rotation removes the original key material.

### Why 3 — Why is that assumption incorrect?

For supported rotation of AWS-generated KMS key material, AWS retains earlier material for decryption.

### Why 4 — Why was the misunderstanding not detected sooner?

The team had not performed pre- and post-rotation recovery verification.

### Why 5 — How can the issue be prevented?

Maintain documented key lifecycle procedures and verify rotation status, historical key-material availability, and ciphertext recovery during approved key-management testing.

### Root Cause Summary

| Component | Finding |
|---|---|
| KMS key | Enabled |
| Key identity | Unchanged |
| On-demand rotation | Completed |
| Automatic schedule | Still enabled |
| Historical AWS-generated material | Retained |
| Original ciphertext | Valid |
| Old-data decryption | Successful |
| New-data encryption | Successful |
| Root concern | Misunderstanding of rotation behavior |

### Conclusion

This simulated incident is resolved by technical verification.

A normal completed rotation of eligible AWS-generated KMS key material should not break historical decryption solely because the material rotated.

---

## 27. Security Engineering and Prevention

### Rotation Governance

Maintain an approved rotation schedule for eligible customer-managed KMS keys.

### Key Inventory

Track key IDs, ARNs, ownership, Regions, rotation status, and application dependencies.

### Least-Privilege Authorization

Restrict these management actions to authorized principals:

```text
kms:EnableKeyRotation
kms:DisableKeyRotation
kms:RotateKeyOnDemand
kms:ScheduleKeyDeletion
```

### Key-Material Lifecycle

Understand the distinction between AWS-generated material and imported key material.

### Safe Manual Rotation

When migrating to a different KMS key, retain access to the old key until all encrypted dependencies have been addressed.

### Monitoring

Use CloudTrail and suitable alerts to identify unexpected key-management activity.

### Production Recovery Validation

Periodically test application decryption of representative encrypted test records, using a supported and authorized test procedure.

### Security Controls Matrix

| Control | Purpose |
|---|---|
| Key rotation policy | Enforce approved cadence |
| Rotation status auditing | Detect disabled rotation |
| Key inventory | Track key dependencies |
| CloudTrail | Audit administrative actions |
| IAM least privilege | Restrict rotation management |
| Encryption recovery tests | Validate historical compatibility |
| Change approval | Prevent unplanned key lifecycle changes |
| Key deletion safeguards | Avoid permanent data loss |

### Production Lesson

Rotation, key replacement, disabling a key, and deleting a key are different lifecycle operations with different effects on encrypted data.

---

## 28. Cost Management and Comprehensive Cleanup

### Cost Considerations

| Resource | Potential Cost |
|---|---|
| Customer-managed KMS key | Key-related charges |
| Rotated key material | Charges under applicable pricing model |
| KMS Encrypt | Request charges |
| KMS Decrypt | Request charges |
| CloudTrail | Applicable logging/storage charges |

### Step 1 — Save Resource Identifiers

```bash
cat > lab09-resources.env <<EOF
export AWS_REGION="$AWS_REGION"
export AWS_DEFAULT_REGION="$AWS_REGION"
export ACCOUNT_ID="$ACCOUNT_ID"
export KEY_ID="$KEY_ID"
export KEY_ARN="$KEY_ARN"
export KEY_ALIAS="$KEY_ALIAS"
export PROJECT_TAG="$PROJECT_TAG"
export ROTATION_DAYS="$ROTATION_DAYS"
EOF

chmod 600 lab09-resources.env
```

### Step 2 — Verify Resource Ownership

```bash
aws kms list-resource-tags \
  --key-id "$KEY_ID" \
  --region "$AWS_REGION"
```

Confirm the project tag:

```text
KMS-Troubleshooting-Lab09
```

### Step 3 — Save Final Rotation History

```bash
aws kms list-key-rotations \
  --key-id "$KEY_ID" \
  --region "$AWS_REGION" \
  > evidence/rotation-history-final.json
```

### Step 4 — Disable Automatic Rotation

```bash
aws kms disable-key-rotation \
  --key-id "$KEY_ID" \
  --region "$AWS_REGION"
```

### Step 5 — Verify Rotation Is Disabled

```bash
aws kms get-key-rotation-status \
  --key-id "$KEY_ID" \
  --region "$AWS_REGION" \
  --query KeyRotationEnabled \
  --output text
```

Expected:

```text
False
```

Disabling automatic rotation does not remove historical key material or undo completed rotations.

### Step 6 — Delete Alias

```bash
aws kms delete-alias \
  --alias-name "$KEY_ALIAS" \
  --region "$AWS_REGION"
```

### Step 7 — Schedule Key Deletion

**Only perform this operation after verifying that the key is disposable and protects no required data.**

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
rm -f plaintext-before.txt
rm -f plaintext-after.txt

rm -f decrypted-before.txt
rm -f decrypted-after.txt

rm -f ciphertext-before.bin
rm -f ciphertext-after.bin
```

### Step 10 — Verify Alias Removal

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
| Automatic rotation | Disabled |
| On-demand rotation | Completed historical record |
| KMS alias | Deleted |
| Customer-managed KMS key | PendingDeletion |
| Original plaintext | Removed |
| New plaintext | Removed |
| Original ciphertext | Removed |
| New ciphertext | Removed |
| Private sanitized evidence | Retained if needed |

### Important Key Deletion Warning

AWS KMS requires a mandatory waiting period before permanent deletion.

Scheduling key deletion makes the key unavailable for normal cryptographic operations.

Once the key is permanently deleted, ciphertext that depends on it may become unrecoverable.

Never delete a production key solely because it has been rotated.

---

## 29. Interview Preparation — Questions and Answers

### Q1. What is AWS KMS key rotation?

A process that replaces the active cryptographic key material for supported KMS keys.

### Q2. Does KMS rotation change the key ID?

No, not for supported automatic or on-demand key-material rotation.

### Q3. Does KMS rotation change the key ARN?

No. The logical KMS key ARN remains the same.

### Q4. Can old ciphertext be decrypted after rotation?

Yes. AWS KMS retains earlier AWS-generated key material for authorized decryption.

### Q5. Is re-encryption required after automatic rotation?

No, not solely because the rotation occurred.

### Q6. What is automatic key rotation?

AWS KMS rotates supported key material according to a configured schedule.

### Q7. What is on-demand rotation?

An authorized request that initiates key-material rotation without waiting for the scheduled rotation date.

### Q8. What is the default automatic rotation period?

365 days when automatic rotation is enabled without specifying a custom interval.

### Q9. What rotation intervals are supported?

90–2,560 days for eligible keys.

### Q10. Does on-demand rotation reset the automatic schedule?

No.

### Q11. What does GetKeyRotationStatus show?

Whether automatic rotation is enabled, the rotation period, the next scheduled date, and applicable on-demand rotation progress.

### Q12. What does ListKeyRotations show?

Information about completed key-material rotations and, with the appropriate option, additional key-material history.

### Q13. What does ON_DEMAND mean in rotation history?

The key material was rotated through an on-demand rotation operation.

### Q14. What is the difference between key ID and KeyMaterialId?

The key ID identifies the logical KMS key. KeyMaterialId identifies a particular underlying material version.

### Q15. What happens to previous key material after rotation?

AWS KMS retains older AWS-generated material for decrypting existing ciphertext.

### Q16. Does rotating key material change the key policy?

No. The logical KMS key and its key policy remain the same.

### Q17. Can an asymmetric KMS key use automatic rotation?

No. It requires an appropriate alternative rotation procedure.

### Q18. What is manual KMS key rotation?

An administrator creates a different key and updates encryption workflows to use it.

### Q19. Can an alias be updated during manual rotation?

Yes. An alias can be redirected to another compatible KMS key.

### Q20. Why must the old key be retained during manual rotation?

Previously encrypted data may still require the old key for decryption.

### Q21. How do you verify a completed on-demand rotation?

Use ListKeyRotations to find a completed ON_DEMAND record and confirm there is no in-progress rotation reported.

### Q22. How can CloudTrail help investigate rotation?

It can record who enabled rotation and who initiated an on-demand rotation.

### Q23. What is the biggest risk of deleting a rotated key?

Permanent deletion can make all ciphertext dependent on that key unrecoverable.

### Q24. How would you troubleshoot decryption failure after rotation?

Check the actual error, key ID, ARN, Region, caller permissions, key state, encryption context, and whether a replacement key was introduced.

### Q25. How would you explain this lab in a Cloud Security Engineering interview?

I created a customer-managed AWS KMS symmetric key and established a successful encryption and decryption baseline.

I encrypted test transaction data and preserved the original ciphertext and key identity.

Next, I enabled automatic key rotation with a 180-day interval and initiated one on-demand rotation.

I investigated its progress and verified completion using GetKeyRotationStatus and ListKeyRotations.

After rotation, I confirmed that the logical KMS key ID and ARN remained unchanged.

I successfully decrypted ciphertext created before rotation, proving that AWS KMS retained the original key material for historical decryption.

I also encrypted and decrypted a new transaction using the same KMS key.

Finally, I inspected CloudTrail events, disabled scheduled rotation on the disposable lab key, removed its alias, and scheduled key deletion.

This demonstrated AWS KMS key lifecycle management, rotation investigation, cryptographic recovery testing, audit analysis, and safe key administration.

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
│   ├── README.md
│   ├── .gitignore
│   ├── plaintext-before.txt
│   ├── plaintext-after.txt
│   ├── decrypted-before.txt
│   ├── decrypted-after.txt
│   ├── ciphertext-before.bin
│   ├── ciphertext-after.bin
│   ├── lab09-resources.env
│   │
│   └── evidence/
│       ├── key-created.json
│       ├── key-baseline.json
│       ├── key-identity-before.json
│       ├── rotation-status-initial.json
│       ├── encrypt-before.json
│       ├── ciphertext-before.sha256
│       ├── rotation-status-enabled.json
│       ├── rotation-history-before.json
│       ├── key-material-before.json
│       ├── key-tags-before-rotation.json
│       ├── rotation-start.txt
│       ├── on-demand-rotation-response.json
│       ├── rotation-status-after-request.json
│       ├── rotation-history-after.json
│       ├── rotation-status-completed.json
│       ├── rotation-verified.txt
│       ├── key-material-after.json
│       ├── key-after-rotation.json
│       ├── aliases-after-rotation.json
│       ├── encrypt-after.json
│       ├── rotation-status-final.json
│       ├── cloudtrail-enable-rotation.json
│       ├── cloudtrail-on-demand.json
│       ├── cloudtrail-encrypt.json
│       ├── cloudtrail-decrypt.json
│       ├── rotation-history-final.json
│       ├── key-deletion-scheduled.json
│       └── key-pending-deletion.json
│
└── 10-kms-encryption-context-mismatch/
    └── README.md
```

### Recommended Public GitHub Structure

```text
09-kms-key-rotation-investigation/
├── README.md
└── .gitignore
```

Generated JSON evidence, local transaction records, ciphertext, and resource identifiers are excluded from Git.

The README documents all required AWS CLI procedures.

### Skills Demonstrated

- AWS KMS key lifecycle management.
- Customer-managed symmetric KMS keys.
- Automatic key rotation.
- On-demand key rotation.
- Manual rotation concepts.
- Key-material version investigation.
- Rotation status verification.
- Rotation-history analysis.
- KMS key identity validation.
- Existing ciphertext recovery.
- AWS CLI v2.
- WSL2 Ubuntu.
- Bash scripting.
- jq JSON analysis.
- CloudTrail auditing.
- Cryptographic compatibility testing.
- Production incident investigation.
- Root cause analysis.
- KMS cost awareness.
- Safe cleanup.

### Lessons Learned

This lab demonstrates that AWS KMS key-material rotation does not replace the logical KMS key.

We created a customer-managed symmetric key and encrypted transaction data before rotation.

We enabled automatic rotation with a 180-day schedule and initiated an on-demand rotation.

After verifying rotation completion, we compared the KMS key ID and ARN with their original values.

Both identifiers remained unchanged.

We successfully decrypted the original transaction and encrypted and decrypted new transaction data.

This demonstrated that supported AWS-generated key-material rotation preserves historical decryption capability.

We also learned the importance of distinguishing normal rotation from manually replacing a KMS key, changing an alias target, disabling a key, or deleting it.

### Final Outcome

| Item | Expected Result |
|---|---|
| Incident ID | INC-KMS-009 |
| Scenario | KMS Key Rotation Investigation |
| AWS Region | us-east-1 |
| Application | PaymentService |
| KMS key | Customer-managed symmetric |
| Key material origin | AWS_KMS |
| Automatic rotation | Enabled during testing |
| Rotation interval | 180 days |
| On-demand rotation | Completed |
| Key ID | Unchanged |
| Key ARN | Unchanged |
| Historical material | Retained |
| TXN-9001 | Decrypts successfully |
| TXN-9002 | Encrypts and decrypts successfully |
| Root concern | Misunderstanding key rotation behavior |
| Recovery | Verified |
| Cleanup | Automatic rotation disabled; key deletion scheduled |
| Incident Status | Resolved after validation |

### Final Conclusion

AWS KMS rotation is a key lifecycle and cryptographic governance feature.

For supported customer-managed keys with AWS-generated material, automatic and on-demand rotation change the active underlying key material without changing the logical KMS key identity.

Previous material remains available for authorized decryption of older ciphertext.

**Key Takeaway: AWS KMS key-material rotation does not require re-encrypting old ciphertext solely because rotation occurred. Always distinguish rotation from key replacement and deletion.**

---

## Official AWS Documentation

- [AWS KMS Developer Guide](https://docs.aws.amazon.com/kms/latest/developerguide/overview.html)
- [Rotate AWS KMS Keys](https://docs.aws.amazon.com/kms/latest/developerguide/rotate-keys.html)
- [Enable Automatic Key Rotation](https://docs.aws.amazon.com/kms/latest/developerguide/rotating-keys-enable.html)
- [Perform On-Demand Key Rotation](https://docs.aws.amazon.com/kms/latest/developerguide/rotating-keys-on-demand.html)
- [Rotate Keys Manually](https://docs.aws.amazon.com/kms/latest/developerguide/rotate-keys-manually.html)
- [List Rotations and Key Materials](https://docs.aws.amazon.com/kms/latest/developerguide/list-rotations.html)
- [AWS CLI — GetKeyRotationStatus](https://docs.aws.amazon.com/cli/latest/reference/kms/get-key-rotation-status.html)
- [AWS CLI — ListKeyRotations](https://docs.aws.amazon.com/cli/latest/reference/kms/list-key-rotations.html)
- [AWS CLI — RotateKeyOnDemand](https://docs.aws.amazon.com/cli/latest/reference/kms/rotate-key-on-demand.html)
- [AWS CLI — EnableKeyRotation](https://docs.aws.amazon.com/cli/latest/reference/kms/enable-key-rotation.html)
- [AWS KMS CloudTrail Logging](https://docs.aws.amazon.com/kms/latest/developerguide/logging-using-cloudtrail.html)
- [AWS KMS Key Deletion](https://docs.aws.amazon.com/kms/latest/developerguide/deleting-keys.html)
- [AWS KMS Pricing](https://aws.amazon.com/kms/pricing/)