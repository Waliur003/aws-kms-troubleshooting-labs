# Lab 02 — AWS KMS Incorrect Key Policy

**Production-Style AWS Cloud Engineering & Cloud Security Engineering Troubleshooting**

## Overview

This lab demonstrates how to investigate and resolve an AWS Key Management Service (AWS KMS) encryption failure caused by an incorrectly configured KMS key policy.

AWS KMS provides cryptographic key management and encryption capabilities for applications and AWS services.

However, successful access to a customer-managed KMS key depends on the applicable authorization mechanisms, including:

- KMS key policies.
- IAM identity-based policies.
- KMS grants.
- AWS Organizations service control policies.
- Other applicable authorization restrictions.

A common production incident occurs when an application has the correct IAM permissions but is denied access because a KMS key policy contains an explicit deny statement.

In this lab, we simulate that exact situation.

We create a customer-managed symmetric KMS key and an application IAM role with permissions to encrypt, decrypt, and describe the key.

We first establish a healthy encryption baseline.

Next, we deliberately modify the KMS key policy to explicitly deny the application role permission to perform `kms:Encrypt`.

Although the IAM policy continues to allow encryption, the KMS operation fails with `AccessDeniedException`.

We investigate the failure using AWS CLI, KMS key policy analysis, IAM policy inspection, IAM simulation, and CloudTrail.

Finally, we restore the original key policy, verify successful encryption and decryption, document the root cause, and safely clean up the resources.

**Primary Learning Outcome:** Understand how KMS key policies interact with IAM policies, why an explicit deny overrides an allow, and how to recover from an incorrect KMS key policy without locking out key administrators.

---

## 01. Incident Metadata

| Item | Details |
|---|---|
| Incident ID | `INC-KMS-002` |
| Lab | 02 — Incorrect Key Policy |
| Difficulty | Intermediate |
| Incident Category | KMS Authorization Failure |
| Primary Service | AWS Key Management Service |
| Supporting Services | IAM, STS, CloudTrail |
| AWS Region | `us-east-1` |
| AWS Accounts | One |
| Operating System | WSL2 Ubuntu |
| Primary Tools | AWS CLI v2, Bash, jq |
| KMS Key Type | Customer-managed symmetric |
| Key Specification | `SYMMETRIC_DEFAULT` |
| Key Usage | `ENCRYPT_DECRYPT` |
| KMS Alias | `alias/kms-lab02-app-key` |
| Application Role | `kms-lab02-app-role` |
| IAM Policy | `KMSLab02AppPolicy` |
| Assumed Role Session | `KMSLab02Session` |
| Policy Deny SID | `DenyApplicationEncryptLab02` |
| Baseline Message | `ORD-2001` |
| Failure Message | `ORD-2002` |
| Recovery Message | `ORD-2003` |
| Fault Injection | Explicit deny in KMS key policy |
| Expected Error | `AccessDeniedException` |
| Root Cause | Incorrect KMS key policy |
| Remediation | Restore original key policy |
| Cleanup | Delete IAM resources and schedule KMS key deletion |

### Incident Severity

**Simulated Severity:** SEV-2

A production application could be unable to encrypt new customer data, potentially interrupting order processing or other business operations.

### Expected Incident Outcome

The application regains access after the incorrect key policy statement is removed, without changing its already-correct IAM permissions.

---

## 02. Learning Objectives

By completing this lab, we practice:

1. Creating customer-managed AWS KMS keys.
2. Understanding symmetric encryption.
3. Understanding KMS key IDs and ARNs.
4. Creating KMS aliases.
5. Understanding KMS resource-based policies.
6. Understanding default KMS key policies.
7. Understanding IAM delegation.
8. Creating application IAM roles.
9. Configuring IAM role trust policies.
10. Assuming IAM roles using AWS STS.
11. Using temporary AWS credentials.
12. Configuring least-privilege IAM permissions.
13. Using `kms:Encrypt`.
14. Using `kms:Decrypt`.
15. Using `kms:DescribeKey`.
16. Reading KMS key policies.
17. Updating KMS key policies.
18. Investigating explicit denies.
19. Understanding implicit versus explicit denies.
20. Comparing healthy and faulty policies.
21. Using IAM policy simulation.
22. Investigating CloudTrail events.
23. Correlating authorization changes with incidents.
24. Protecting administrative key access.
25. Avoiding key policy lockout.
26. Performing controlled fault injection.
27. Collecting troubleshooting evidence.
28. Performing root cause analysis.
29. Applying least-privilege remediation.
30. Cleaning up KMS resources safely.

---

## 03. Production Incident Scenario

### Business Context

An e-commerce company operates an application called `OrderService`.

The application encrypts sensitive order-related information using AWS KMS.

It uses an IAM application role with permissions to perform the following KMS operations:

```text
kms:Encrypt
kms:Decrypt
kms:DescribeKey
```

The organization separates responsibilities:

- Cloud administrators manage the KMS key.
- Security engineers review authorization policies.
- Applications use IAM roles for cryptographic operations.
- CloudTrail provides security audit evidence.

### Expected Behavior

The application assumes its IAM role, calls the AWS KMS Encrypt API, and receives encrypted ciphertext.

### Incident Trigger

A key policy deployment introduces an explicit deny statement targeting the application's IAM role.

### Observed Behavior

```text
AccessDeniedException:
User is not authorized to perform kms:Encrypt
```

### Why This Incident Is Important

The IAM policy remains correct.

The KMS key remains enabled.

The application role can still be assumed.

The failure is caused by the resource-based KMS key policy.

This is a realistic situation in cloud environments where different teams manage IAM policies and KMS key policies.

---

## 04. Healthy Architecture

```text
                    AWS ACCOUNT
   +---------------------------------------------+
   |                                             |
   |                OrderService                 |
   |                     |                       |
   |                     v                       |
   |             IAM Application Role            |
   |                     |                       |
   |                     v                       |
   |             STS Temporary Credentials       |
   |                     |                       |
   |                     v                       |
   |               AWS KMS Encrypt               |
   |                     |                       |
   |          +----------+----------+            |
   |          |                     |            |
   |          v                     v            |
   |       IAM Policy          KMS Key Policy    |
   |       Encrypt Allow       IAM Delegation    |
   |          |                     |            |
   |          +----------+----------+            |
   |                     |                       |
   |                     v                       |
   |           Authorization Allowed             |
   |                     |                       |
   |                     v                       |
   |          Customer-Managed KMS Key           |
   |                     |                       |
   |                     v                       |
   |             Encrypted Ciphertext            |
   |                                             |
   +---------------------------------------------+
```

### Healthy IAM Permissions

```text
kms:Encrypt     = ALLOW
kms:Decrypt     = ALLOW
kms:DescribeKey = ALLOW
```

### Healthy Key Policy

The default key policy enables the account to delegate key permissions through IAM.

No applicable explicit deny blocks the application.

### Expected Result

```text
ORD-2001
    |
    v
KMS Encrypt
    |
    v
Success
```

---

## 05. Faulty Architecture

```text
                     OrderService
                          |
                          v
                   IAM Application Role
                          |
                          v
                     IAM Policy
                  kms:Encrypt ALLOW
                          |
                          v
                    AWS KMS Key
                          |
                          v
                    Key Policy
                  kms:Encrypt DENY
                          |
                          X
                  Explicit Deny Wins
                          |
                          v
                 AccessDeniedException
                          |
                          v
                Encryption Unavailable
```

### Fault Characteristics

| Component | State |
|---|---|
| Application role | Exists |
| STS AssumeRole | Successful |
| IAM Encrypt permission | Allowed |
| IAM Decrypt permission | Allowed |
| KMS key | Exists |
| KMS key state | Enabled |
| Key policy | Incorrect |
| Explicit deny | Present |
| Encrypt operation | Denied |

### Critical Concept

**An applicable explicit deny overrides an allow, regardless of whether the allow comes from an IAM identity-based policy.**

---

## 06. Understanding KMS Key Policies

A KMS key policy is a resource-based policy attached to a particular AWS KMS key.

It controls who can administer and use that key.

### Common Key Policy Elements

| Element | Purpose |
|---|---|
| Version | Policy language version |
| Statement | Collection of permission rules |
| Sid | Statement identifier |
| Effect | Allow or Deny |
| Principal | Identity affected by the statement |
| Action | KMS operations |
| Resource | Key resource |
| Condition | Optional restrictions |

### Example Allow Statement

```json
{
  "Sid": "AllowApplicationEncryption",
  "Effect": "Allow",
  "Principal": {
    "AWS": "arn:aws:iam::ACCOUNT_ID:role/ApplicationRole"
  },
  "Action": [
    "kms:Encrypt",
    "kms:Decrypt"
  ],
  "Resource": "*"
}
```

### Example Deny Statement

```json
{
  "Sid": "DenyApplicationEncryptLab02",
  "Effect": "Deny",
  "Principal": {
    "AWS": "arn:aws:iam::ACCOUNT_ID:role/kms-lab02-app-role"
  },
  "Action": "kms:Encrypt",
  "Resource": "*"
}
```

### Security Lesson

A key policy must be reviewed carefully because incorrect modifications can interrupt cryptographic operations or remove essential administrative access.

---

## 07. IAM Policies vs. KMS Key Policies

| Feature | IAM Policy | KMS Key Policy |
|---|---|---|
| Type | Identity-based | Resource-based |
| Attached to | IAM principal | KMS key |
| Main Purpose | Identity authorization | Key authorization |
| Principal field | Usually absent | Present |
| Can allow Encrypt | Yes | Yes |
| Can deny Encrypt | Yes | Yes |
| Can contain conditions | Yes | Yes |
| Fault in this lab | No | Yes |

### Authorization Example

IAM role policy:

```text
kms:Encrypt = ALLOW
```

KMS key policy:

```text
kms:Encrypt = DENY
```

Final result:

```text
AccessDenied
```

### Why?

AWS authorization evaluation gives precedence to applicable explicit deny statements.

An IAM allow cannot override an explicit deny in the KMS key policy.

### Difference from Lab 01

**Lab 01:** The application IAM role lost `kms:Encrypt`.

**Lab 02:** The IAM role retains `kms:Encrypt`, but the KMS key policy explicitly denies it.

---

## 08. KMS Key Policy Lockout Protection

A dangerous KMS policy mistake is removing the permissions required to manage the key policy itself.

If authorized administrators lose the ability to update the policy, recovering the key may become difficult or require additional AWS support procedures.

### AWS KMS Safety Mechanism

The `PutKeyPolicy` API provides a safety check designed to prevent some policy updates that would remove the caller's future ability to update the policy.

### Dangerous Practice

```text
Remove All Administrative Access
              |
              v
PutKeyPolicy
              |
              v
Potential Key Administration Lockout
```

### Safe Practice

```text
Back Up Healthy Key Policy
              |
              v
Preserve Administrative Access
              |
              v
Modify Only Test Application Permissions
              |
              v
Apply Policy with Safety Check
              |
              v
Test and Restore
```

### Lab Safety Rule

Never use:

```text
--bypass-policy-lockout-safety-check
```

during this lab.

The fault is intentionally limited to denying `kms:Encrypt` for the dedicated application role.

Administrative policy-management permissions remain unchanged.

---

## 09. Prerequisites and Safety

### Required Environment

- AWS sandbox account.
- WSL2 Ubuntu.
- AWS CLI v2.
- Bash.
- jq.
- Authorized AWS credentials.
- Permission to create dedicated KMS keys and IAM roles.

### Relevant API Operations

```text
sts:GetCallerIdentity
sts:AssumeRole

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

These are relevant operations rather than a complete administrator IAM policy.

### Safety Requirements

1. Use a sandbox account.
2. Do not reuse production keys.
3. Create a dedicated lab key.
4. Create a dedicated lab IAM role.
5. Back up the original key policy.
6. Never bypass the KMS lockout safety check.
7. Never remove account administration permissions.
8. Use fabricated order information.
9. Keep temporary credentials out of Git.
10. Verify all resources before deletion.

### Cost Warning

Customer-managed KMS keys can incur charges.

Deleting a KMS key requires scheduling deletion with a 7–30-day waiting period.

---

## 10. Prepare WSL2 Ubuntu

### Step 1 — Open Repository

```bash
cd ~/aws-kms-troubleshooting-labs
```

### Step 2 — Create Lab Folder

```bash
mkdir -p 02-incorrect-key-policy

cd 02-incorrect-key-policy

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

Confirm that the account is the intended sandbox.

---

## 11. Configure Resource Variables

### Step 1 — Define Lab Variables

```bash
export KEY_ALIAS="alias/kms-lab02-app-key"

export ROLE_NAME="kms-lab02-app-role"

export POLICY_NAME="KMSLab02AppPolicy"

export PROJECT_TAG="KMS-Troubleshooting-Lab02"

export DENY_SID="DenyApplicationEncryptLab02"
```

### Step 2 — Define Role ARN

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
key-policy-healthy.json
key-policy-faulty.json
app-role-trust.json
app-role-policy.json
lab02-resources.env

# Local test data
plaintext.txt
ciphertext.bin
decrypted.txt

# Credentials and secrets
.env
.env.*
*.pem
*.key
*.log
EOF
```

### Result

All generated policies, temporary credentials, and local evidence are excluded from Git.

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

### Expected Result

Both resources should be absent in a fresh environment.

If resources already exist, verify that they belong to this lab.

Do not overwrite unrelated resources.

---

## 13. Create Customer-Managed KMS Key

### Step 1 — Create Key

```bash
aws kms create-key \
  --description "Lab 02 - Incorrect KMS Key Policy" \
  --key-spec SYMMETRIC_DEFAULT \
  --key-usage ENCRYPT_DECRYPT \
  --tags "TagKey=Project,TagValue=$PROJECT_TAG" \
  --region "$AWS_REGION" \
  > evidence/key-created.json
```

### Step 2 — Retrieve Key ID

```bash
export KEY_ID=$(jq -r \
  '.KeyMetadata.KeyId' \
  evidence/key-created.json)
```

### Step 3 — Retrieve Key ARN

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

### Step 5 — Create Alias

```bash
aws kms create-alias \
  --alias-name "$KEY_ALIAS" \
  --target-key-id "$KEY_ID" \
  --region "$AWS_REGION"
```

### Step 6 — Inspect Key

```bash
aws kms describe-key \
  --key-id "$KEY_ID" \
  --region "$AWS_REGION" \
  > evidence/key-baseline.json
```

### Step 7 — Verify Key State

```bash
jq -e '
  .KeyMetadata.KeyState == "Enabled"
  and .KeyMetadata.KeyUsage == "ENCRYPT_DECRYPT"
  and .KeyMetadata.KeySpec == "SYMMETRIC_DEFAULT"
' evidence/key-baseline.json
```

Expected:

```text
true
```

### Expected Resource

```text
KMS Key: Customer-managed
Key Spec: SYMMETRIC_DEFAULT
Key Usage: ENCRYPT_DECRYPT
Key State: Enabled
Alias: alias/kms-lab02-app-key
```

---

## 14. Back Up the Healthy KMS Key Policy

This is a mandatory safety step.

### Step 1 — Retrieve the Policy

```bash
aws kms get-key-policy \
  --key-id "$KEY_ID" \
  --policy-name default \
  --query Policy \
  --output text \
  --region "$AWS_REGION" \
  > key-policy-healthy.json
```

### Step 2 — Validate JSON

```bash
jq empty key-policy-healthy.json
```

Expected: no output.

### Step 3 — Inspect Key Policy

```bash
jq . key-policy-healthy.json
```

### Step 4 — Verify Account Delegation

```bash
jq -e \
  --arg root "arn:aws:iam::${ACCOUNT_ID}:root" '
  any(.Statement[];
    .Effect == "Allow"
    and .Principal.AWS == $root
  )
' key-policy-healthy.json
```

Expected:

```text
true
```

### Step 5 — Save Baseline Evidence

```bash
cp key-policy-healthy.json \
  evidence/key-policy-before-fault.json
```

### Important

The default programmatic key policy enables IAM delegation for the account.

Preserving the original policy is essential for safe recovery.

Do not continue if you cannot verify the original policy or the required administrative access.

---

## 15. Create Application IAM Role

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
  }' > app-role-trust.json
```

This trust relationship is simplified for an isolated same-account lab. The setup identity must also be authorized to assume the role.

Production trust policies should restrict access to the appropriate application principal.

### Step 2 — Create IAM Role

```bash
aws iam create-role \
  --role-name "$ROLE_NAME" \
  --assume-role-policy-document file://app-role-trust.json \
  --tags "Key=Project,Value=$PROJECT_TAG" \
  > evidence/role-created.json
```

### Step 3 — Generate Application Policy

```bash
jq -n \
  --arg key "$KEY_ARN" \
  '{
    Version: "2012-10-17",
    Statement: [
      {
        Sid: "AllowKMSApplicationOperations",
        Effect: "Allow",
        Action: [
          "kms:Encrypt",
          "kms:Decrypt",
          "kms:DescribeKey"
        ],
        Resource: $key
      }
    ]
  }' > app-role-policy.json
```

### Step 4 — Attach IAM Policy

```bash
aws iam put-role-policy \
  --role-name "$ROLE_NAME" \
  --policy-name "$POLICY_NAME" \
  --policy-document file://app-role-policy.json
```

### Step 5 — Verify IAM Policy

```bash
aws iam get-role-policy \
  --role-name "$ROLE_NAME" \
  --policy-name "$POLICY_NAME" \
  > evidence/iam-policy-baseline.json
```

### Step 6 — Verify Application Permissions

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

### Result

The application role has IAM permissions to perform encryption, decryption, and key-description operations on the dedicated KMS key.

---

## 16. Assume Application Role

### Step 1 — Assume Role

```bash
aws sts assume-role \
  --role-arn "$ROLE_ARN" \
  --role-session-name KMSLab02Session \
  --duration-seconds 3600 \
  > evidence/assumed-role.json
```

Allow IAM changes to propagate if the newly created role is not immediately assumable.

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

### Step 3 — Verify Caller Identity

```bash
app_aws sts get-caller-identity \
  > evidence/application-identity.json
```

### Step 4 — Inspect Role Session

```bash
jq '.Arn' evidence/application-identity.json
```

Expected ARN pattern:

```text
arn:aws:sts::ACCOUNT_ID:assumed-role/kms-lab02-app-role/KMSLab02Session
```

### Security Note

Do not print or publish the contents of the temporary credentials file.

If the credentials expire, assume the role again.

---

## 17. Establish Healthy Baseline — ORD-2001

### Step 1 — Create Test Plaintext

```bash
cat > plaintext.txt <<'EOF'
Order ID: ORD-2001
Application: OrderService
Environment: Lab02
Status: BASELINE
EOF
```

### Step 2 — Encrypt Using Application Role

```bash
app_aws kms encrypt \
  --key-id "$KEY_ARN" \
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

### Step 4 — Decode Ciphertext

```bash
jq -r '.CiphertextBlob' \
  evidence/baseline-encrypt.json |
base64 --decode > ciphertext.bin
```

### Step 5 — Decrypt Ciphertext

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

### Step 6 — Compare Plaintext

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
| IAM Encrypt | Allowed |
| IAM Decrypt | Allowed |
| Key policy | Healthy |
| Encryption | Successful |
| Decryption | Successful |
| Plaintext comparison | Matched |

**Do not inject the fault until all baseline checks succeed.**

---

## 18. Fault Injection — Incorrect KMS Key Policy

### Fault Objective

Introduce an explicit deny for `kms:Encrypt` in the KMS key policy while preserving IAM application permissions and administrative key access.

### Step 1 — Generate Faulty Policy

```bash
jq \
  --arg role "$ROLE_ARN" \
  --arg sid "$DENY_SID" '
  .Statement += [
    {
      Sid: $sid,
      Effect: "Deny",
      Principal: {
        AWS: $role
      },
      Action: "kms:Encrypt",
      Resource: "*"
    }
  ]
' key-policy-healthy.json > key-policy-faulty.json
```

### Step 2 — Inspect Faulty Policy

```bash
jq . key-policy-faulty.json
```

### Expected Additional Statement

```json
{
  "Sid": "DenyApplicationEncryptLab02",
  "Effect": "Deny",
  "Principal": {
    "AWS": "arn:aws:iam::ACCOUNT_ID:role/kms-lab02-app-role"
  },
  "Action": "kms:Encrypt",
  "Resource": "*"
}
```

### Step 3 — Compare Policies

```bash
diff -u \
  key-policy-healthy.json \
  key-policy-faulty.json
```

Expected: one additional deny statement.

### Step 4 — Validate the Fault

```bash
jq -e \
  --arg sid "$DENY_SID" \
  --arg role "$ROLE_ARN" '
  any(.Statement[];
    .Sid == $sid
    and .Effect == "Deny"
    and .Principal.AWS == $role
    and .Action == "kms:Encrypt"
  )
' key-policy-faulty.json
```

Expected:

```text
true
```

### Step 5 — Verify Account Administration Statement Remains

```bash
jq -e \
  --arg root "arn:aws:iam::${ACCOUNT_ID}:root" '
  any(.Statement[];
    .Effect == "Allow"
    and .Principal.AWS == $root
  )
' key-policy-faulty.json
```

Expected:

```text
true
```

### Step 6 — Apply Faulty Key Policy

```bash
aws kms put-key-policy \
  --key-id "$KEY_ID" \
  --policy-name default \
  --policy file://key-policy-faulty.json \
  --region "$AWS_REGION"
```

Do not bypass the policy lockout safety check.

### Step 7 — Retrieve Active Key Policy

```bash
aws kms get-key-policy \
  --key-id "$KEY_ID" \
  --policy-name default \
  --query Policy \
  --output text \
  --region "$AWS_REGION" \
  > evidence/key-policy-after-fault.json
```

### Step 8 — Verify Explicit Deny

```bash
jq -e \
  --arg sid "$DENY_SID" \
  --arg role "$ROLE_ARN" '
  any(.Statement[];
    .Sid == $sid
    and .Effect == "Deny"
    and .Principal.AWS == $role
    and .Action == "kms:Encrypt"
  )
' evidence/key-policy-after-fault.json
```

Expected:

```text
true
```

### Result

The KMS key policy now explicitly denies encryption requests from the application IAM role.

IAM application permissions remain unchanged.

---

## 19. Reproduce AccessDenied — ORD-2002

### Step 1 — Create Fault Message

```bash
cat > plaintext.txt <<'EOF'
Order ID: ORD-2002
Application: OrderService
Environment: Lab02
Status: KEY_POLICY_FAILURE
EOF
```

### Step 2 — Record Incident Timestamp

```bash
date -u '+%Y-%m-%dT%H:%M:%SZ' \
  > evidence/fault-start.txt
```

### Step 3 — Attempt Encryption

```bash
app_aws kms encrypt \
  --key-id "$KEY_ARN" \
  --plaintext fileb://plaintext.txt \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  > evidence/fault-encrypt.json \
  2> evidence/fault-error.txt
```

The command is expected to fail.

### Step 4 — Inspect Error

```bash
cat evidence/fault-error.txt
```

Expected error classification:

```text
AccessDeniedException
```

Exact error wording may vary.

### Step 5 — Verify Failure

```bash
grep -q "AccessDenied" \
  evidence/fault-error.txt \
  && echo "FAULT REPRODUCED"
```

Expected:

```text
FAULT REPRODUCED
```

### Step 6 — Verify KMS Key Remains Enabled

```bash
aws kms describe-key \
  --key-id "$KEY_ID" \
  --region "$AWS_REGION" \
  > evidence/key-during-fault.json
```

```bash
jq -e '
  .KeyMetadata.KeyState == "Enabled"
' evidence/key-during-fault.json
```

Expected:

```text
true
```

### Incident Observation

The application fails encryption even though the KMS key is enabled.

This indicates an authorization problem rather than a disabled-key problem.

---

## 20. Investigate IAM Permissions

### Step 1 — Retrieve Application Role Policy

```bash
aws iam get-role-policy \
  --role-name "$ROLE_NAME" \
  --policy-name "$POLICY_NAME" \
  > evidence/iam-during-fault.json
```

### Step 2 — Verify IAM Encrypt Permission

```bash
jq -e \
  --arg key "$KEY_ARN" '
  any(.PolicyDocument.Statement[];
    .Effect == "Allow"
    and .Resource == $key
    and (.Action | index("kms:Encrypt"))
  )
' evidence/iam-during-fault.json
```

Expected:

```text
true
```

### Step 3 — Compare Baseline and Fault IAM Policies

```bash
diff -u \
  evidence/iam-policy-baseline.json \
  evidence/iam-during-fault.json
```

Expected: no meaningful differences.

### Step 4 — Verify Application Identity

```bash
app_aws sts get-caller-identity \
  > evidence/app-identity-during-fault.json
```

```bash
jq '.Arn' evidence/app-identity-during-fault.json
```

### Findings

- The correct application role is being used.
- `kms:Encrypt` remains in the IAM policy.
- The IAM policy has not been modified.
- The failure is not caused by the same configuration change as Lab 01.

### Conclusion

Further investigation must focus on KMS resource-based authorization.

---

## 21. Investigate KMS Key Policy

### Step 1 — Inspect All Statements

```bash
jq '.Statement[] | {
  Sid,
  Effect,
  Principal,
  Action,
  Resource
}' evidence/key-policy-after-fault.json
```

### Step 2 — Find Deny Statements

```bash
jq '
  .Statement[]
  | select(.Effect == "Deny")
' evidence/key-policy-after-fault.json
```

### Step 3 — Identify Denied Principal

```bash
jq -r \
  --arg sid "$DENY_SID" '
  .Statement[]
  | select(.Sid == $sid)
  | .Principal.AWS
' evidence/key-policy-after-fault.json
```

Expected:

```text
arn:aws:iam::ACCOUNT_ID:role/kms-lab02-app-role
```

### Step 4 — Identify Denied Operation

```bash
jq -r \
  --arg sid "$DENY_SID" '
  .Statement[]
  | select(.Sid == $sid)
  | .Action
' evidence/key-policy-after-fault.json
```

Expected:

```text
kms:Encrypt
```

### Step 5 — Compare Key Policies

```bash
diff -u \
  evidence/key-policy-before-fault.json \
  evidence/key-policy-after-fault.json
```

Expected difference: the explicit deny statement introduced during fault injection.

### Investigation Matrix

| Component | Finding |
|---|---|
| IAM Role | Correct |
| IAM Encrypt | Allowed |
| KMS Key | Enabled |
| KMS Key ARN | Correct |
| KMS Key Policy | Modified |
| Explicit Deny | Present |
| Denied Principal | Application role |
| Denied Action | `kms:Encrypt` |
| Actual API Result | AccessDenied |

### Root Cause Identified

The KMS key policy contains an explicit deny statement for `kms:Encrypt` targeting the application's IAM role.

---

## 22. IAM Simulation and CloudTrail Investigation

### Part A — IAM Policy Simulation

#### Step 1 — Simulate IAM Permission

```bash
aws iam simulate-principal-policy \
  --policy-source-arn "$ROLE_ARN" \
  --action-names kms:Encrypt \
  --resource-arns "$KEY_ARN" \
  --region "$AWS_REGION" \
  > evidence/iam-simulation-fault.json
```

#### Step 2 — Inspect Results

```bash
jq '.EvaluationResults[] | {
  EvalActionName,
  EvalResourceName,
  EvalDecision
}' evidence/iam-simulation-fault.json
```

The simulator may return:

```text
allowed
```

### Important Interpretation

The basic IAM simulation may indicate that the identity-based policy allows the requested operation.

However, actual AWS KMS authorization also considers the applicable key policy and other controls.

A simulated identity-policy allow does not prove that the real KMS operation will succeed.

### Part B — CloudTrail

#### Step 3 — Query Key Policy Changes

```bash
aws cloudtrail lookup-events \
  --lookup-attributes \
    AttributeKey=EventName,AttributeValue=PutKeyPolicy \
  --max-results 20 \
  --region "$AWS_REGION" \
  > evidence/cloudtrail-policy-updates.json
```

#### Step 4 — Inspect Events

```bash
jq -r '.Events[]?.CloudTrailEvent' \
  evidence/cloudtrail-policy-updates.json |
jq -c '{
  eventTime,
  eventName,
  eventSource,
  errorCode,
  userIdentity,
  requestParameters
}'
```

Look for `PutKeyPolicy` involving the lab key.

#### Step 5 — Query Encrypt Events

```bash
aws cloudtrail lookup-events \
  --lookup-attributes \
    AttributeKey=EventName,AttributeValue=Encrypt \
  --max-results 20 \
  --region "$AWS_REGION" \
  > evidence/cloudtrail-encrypt.json
```

#### Step 6 — Inspect Errors

```bash
jq -r '.Events[]?.CloudTrailEvent' \
  evidence/cloudtrail-encrypt.json |
jq -c '{
  eventTime,
  eventName,
  eventSource,
  errorCode,
  errorMessage,
  userIdentity
}'
```

Look for:

```text
eventSource: kms.amazonaws.com
eventName: Encrypt
errorCode: AccessDenied
```

KMS events are typically recorded as CloudTrail management events, subject to logging configuration and event exclusions. Event delivery may be delayed.

### Incident Timeline

```text
ORD-2001 Successfully Encrypted
            |
            v
PutKeyPolicy Executed
            |
            v
Explicit Deny Introduced
            |
            v
ORD-2002 Encrypt Attempt
            |
            v
AccessDeniedException
            |
            v
Policy Investigation
```

### Evidence-Based Conclusion

The policy change introduced an explicit deny that corresponds with the application's encryption failure.

---

## 23. Root Cause Analysis — Five Whys

### Root Cause Summary

| Field | Finding |
|---|---|
| Incident | INC-KMS-002 |
| Failed Service | AWS KMS |
| Failed Operation | `kms:Encrypt` |
| Affected Principal | `kms-lab02-app-role` |
| IAM Policy | Correct |
| Key State | Enabled |
| Key Policy | Incorrect |
| Failure Mechanism | Explicit deny |
| Root Cause | Incorrect key policy statement |
| Remediation | Restore healthy key policy |

### Five Whys

**Why 1 — Why did the application fail to encrypt ORD-2002?**

The AWS KMS Encrypt API returned `AccessDeniedException`.

**Why 2 — Why did AWS KMS deny the operation?**

The KMS key policy explicitly denied `kms:Encrypt` for the application IAM role.

**Why 3 — Why did the IAM allow not grant access?**

An applicable explicit deny overrides an IAM allow statement.

**Why 4 — Why was the explicit deny present?**

A controlled key policy deployment added `DenyApplicationEncryptLab02`.

**Why 5 — How can this kind of incident be prevented?**

Use version-controlled key policies, policy change reviews, security testing, administrative access checks, and post-deployment encryption verification.

### Root Cause Diagram

```text
KMS Key Policy Deployment
          |
          v
Explicit Deny Added
          |
          v
Application Calls Encrypt
          |
          v
IAM Policy Allows Encrypt
          |
          v
Key Policy Denies Encrypt
          |
          X
Explicit Deny Takes Precedence
          |
          v
AccessDeniedException
```

### Root Cause Conclusion

The application IAM policy did not require modification.

The incident was caused entirely by an incorrect KMS key policy statement.

---

## 24. Remediation — Restore Original Key Policy

### Step 1 — Restore Healthy Policy

```bash
aws kms put-key-policy \
  --key-id "$KEY_ID" \
  --policy-name default \
  --policy file://key-policy-healthy.json \
  --region "$AWS_REGION"
```

Do not bypass the KMS policy lockout safety check.

### Step 2 — Retrieve Restored Policy

```bash
aws kms get-key-policy \
  --key-id "$KEY_ID" \
  --policy-name default \
  --query Policy \
  --output text \
  --region "$AWS_REGION" \
  > evidence/key-policy-restored.json
```

### Step 3 — Verify Deny Statement Removed

```bash
jq -e \
  --arg sid "$DENY_SID" '
  [.Statement[] | select(.Sid == $sid)]
  | length == 0
' evidence/key-policy-restored.json
```

Expected:

```text
true
```

### Step 4 — Compare Original and Restored Policies

```bash
diff -u \
  key-policy-healthy.json \
  evidence/key-policy-restored.json
```

Expected: no differences in policy content.

### Step 5 — Verify Key State

```bash
aws kms describe-key \
  --key-id "$KEY_ID" \
  --query KeyMetadata.KeyState \
  --output text \
  --region "$AWS_REGION"
```

Expected:

```text
Enabled
```

### Remediation Summary

```text
Incorrect Key Policy
        |
        v
Restore Original Policy
        |
        v
Remove Explicit Deny
        |
        v
KMS Authorization Restored
```

Allow the restored policy to become effective before recovery testing.

---

## 25. Recovery Verification — ORD-2003

### Step 1 — Create Recovery Plaintext

```bash
cat > plaintext.txt <<'EOF'
Order ID: ORD-2003
Application: OrderService
Environment: Lab02
Status: RECOVERY
EOF
```

### Step 2 — Encrypt Recovery Message

```bash
app_aws kms encrypt \
  --key-id "$KEY_ARN" \
  --plaintext fileb://plaintext.txt \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  > evidence/recovery-encrypt.json
```

### Step 3 — Verify Encryption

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

### Step 4 — Decode Ciphertext

```bash
jq -r '.CiphertextBlob' \
  evidence/recovery-encrypt.json |
base64 --decode > ciphertext.bin
```

### Step 5 — Decrypt Ciphertext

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
  && echo "RECOVERY SUCCESSFUL"
```

Expected:

```text
RECOVERY SUCCESSFUL
```

### Final Verification Matrix

| Component | Baseline | Fault | Recovery |
|---|---|---|---|
| KMS Key | Enabled | Enabled | Enabled |
| IAM Role | Correct | Correct | Correct |
| IAM Encrypt | Allowed | Allowed | Allowed |
| KMS Key Policy | Healthy | Explicit deny | Restored |
| Order | ORD-2001 | ORD-2002 | ORD-2003 |
| Encryption | Success | AccessDenied | Success |
| Decryption | Success | Not required | Success |

### Recovery Conclusion

The application regained encryption access after the original key policy was restored.

The IAM application policy did not need to change.

---

## 26. Additional Troubleshooting Scenarios

### Scenario A — Key Policy Missing IAM Delegation

**Symptom:** An IAM allow policy exists, but the key policy does not authorize the required delegation.

**Investigation:** Inspect the key policy and determine whether the caller is authorized directly or through IAM delegation.

### Scenario B — Incorrect Principal ARN

**Symptom:** A policy statement references the wrong IAM role or an outdated principal.

**Investigation:** Verify the principal ARN and role identity.

### Scenario C — Explicit Deny with a Condition

**Symptom:** Encryption succeeds only under specific conditions.

**Investigation:** Inspect the key policy condition keys, including encryption context conditions where applicable.

### Scenario D — Key Policy Lockout

**Symptom:** Authorized administrators cannot update the key policy.

**Investigation:** Identify whether administrative permissions were removed and follow approved recovery procedures.

### Scenario E — Cross-Account Key Policy Failure

**Symptom:** An application in another AWS account cannot use the KMS key.

**Investigation:** Review both accounts' policies and the target KMS key policy.

### Scenario F — KMS Key Disabled

**Symptom:** Cryptographic operations fail because the key is disabled.

**Investigation:**

```bash
aws kms describe-key \
  --key-id "$KEY_ID" \
  --query KeyMetadata.KeyState \
  --output text \
  --region "$AWS_REGION"
```

### General Troubleshooting Workflow

```text
KMS AccessDenied
      |
      v
Verify Caller Identity
      |
      v
Verify Key ARN and Region
      |
      v
Verify Key State
      |
      v
Inspect IAM Policy
      |
      v
Inspect KMS Key Policy
      |
      v
Identify Deny Statements
      |
      v
Review CloudTrail
      |
      v
Restore Correct Authorization
      |
      v
Verify Encryption
```

---

## 27. Security, Reliability, and Prevention

### Least-Privilege Authorization

Give applications only the permissions necessary for their business operations.

Avoid broad `kms:*` access.

### Key Administration Protection

Keep key administration permissions separate from ordinary cryptographic permissions.

### Policy Change Management

Review changes to resource-based key policies before deployment.

### Infrastructure as Code

Use Terraform or CloudFormation to manage key policies consistently.

### Version Control

Store reviewed policy definitions in a secure source-control repository.

### Automated Testing

Test application encryption after deploying IAM or KMS policy changes.

### Security Monitoring

Monitor key policy modifications and unexpected KMS authorization failures.

### Audit Logging

Use CloudTrail for investigating supported KMS operations and administrative actions.

### Incident Prevention Controls

| Control | Benefit |
|---|---|
| Policy review | Detect incorrect denies |
| Terraform plan review | Identify unexpected changes |
| Least privilege | Limit access scope |
| CloudTrail | Investigate policy changes |
| Encryption smoke tests | Detect application disruption |
| Policy backups | Support safe recovery |
| Restricted admin roles | Protect key administration |
| Sandbox testing | Reduce production risk |

### Production Recommendation

Treat KMS key policy changes as security-sensitive infrastructure changes requiring validation before and after deployment.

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
| STS role assumption | No separate charge for this lab |

### Step 1 — Save Resource Variables

```bash
cat > lab02-resources.env <<EOF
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
export DENY_SID="$DENY_SID"
EOF

chmod 600 lab02-resources.env
```

Restore variables later using:

```bash
source lab02-resources.env
```

### Step 2 — Verify Resource Ownership

```bash
aws kms list-resource-tags \
  --key-id "$KEY_ID" \
  --region "$AWS_REGION"
```

```bash
aws iam list-role-tags \
  --role-name "$ROLE_NAME"
```

Verify the project tag:

```text
KMS-Troubleshooting-Lab02
```

### Step 3 — Verify Healthy Key Policy Restored

```bash
aws kms get-key-policy \
  --key-id "$KEY_ID" \
  --policy-name default \
  --query Policy \
  --output text \
  --region "$AWS_REGION" \
  > evidence/key-policy-before-cleanup.json
```

```bash
jq -e \
  --arg sid "$DENY_SID" '
  [.Statement[] | select(.Sid == $sid)]
  | length == 0
' evidence/key-policy-before-cleanup.json
```

Expected:

```text
true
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

### Step 6 — Delete KMS Alias

```bash
aws kms delete-alias \
  --alias-name "$KEY_ALIAS" \
  --region "$AWS_REGION"
```

### Step 7 — Schedule KMS Key Deletion

**Only proceed after confirming that the key is disposable and protects no data that must be retained.**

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

### Important KMS Cleanup Note

Scheduling key deletion is not the same as immediate deletion.

Permanent deletion occurs only after the mandatory waiting period.

Never schedule a production key for deletion as part of troubleshooting.

### Step 9 — Remove Local Test Files

```bash
rm -f plaintext.txt

rm -f ciphertext.bin

rm -f decrypted.txt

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
| Application IAM Role | Deleted |
| Inline IAM Policy | Deleted |
| KMS Alias | Deleted |
| Customer-Managed Key | PendingDeletion |
| Temporary Credentials File | Deleted |
| Local Plaintext | Deleted |
| Local Ciphertext | Deleted |
| Decrypted Data | Deleted |
| Private Evidence | Retained if needed |

---

## 29. Interview Preparation — Questions and Answers

### Q1. What is a KMS key policy?

A resource-based policy that controls access to a specific AWS KMS key.

### Q2. How is a KMS key policy different from an IAM policy?

IAM policies control permissions for IAM identities, while KMS key policies control access to individual KMS keys.

### Q3. Why can KMS return AccessDenied when IAM allows Encrypt?

An applicable explicit deny in the key policy or another authorization control can override the IAM allow.

### Q4. What is an explicit deny?

A policy statement that directly prohibits an operation.

### Q5. Does explicit deny override an allow?

Yes, when the deny applies to the request.

### Q6. What caused the failure in this lab?

An explicit `kms:Encrypt` deny was added to the KMS key policy.

### Q7. Why did the IAM role remain healthy?

Its identity-based permissions were never modified.

### Q8. Why was the key still enabled?

The fault only changed the key policy, not the key state.

### Q9. How do you retrieve a KMS key policy?

Use `aws kms get-key-policy`.

### Q10. How do you update a KMS key policy?

Use `aws kms put-key-policy`.

### Q11. What is the policy lockout safety check?

An AWS KMS protection that helps prevent policy changes that remove the caller's future ability to update the key policy.

### Q12. Should you bypass policy lockout protection?

Not as a normal troubleshooting shortcut. Doing so can create serious key administration problems.

### Q13. Why did we back up the original key policy?

To preserve a known-good configuration for comparison and recovery.

### Q14. What is the default KMS key policy?

For programmatically created keys, the default policy enables the account to delegate key permissions through IAM policies.

### Q15. Does account IAM delegation grant every principal access?

No. The identity still needs effective authorization.

### Q16. What is the role of AWS STS?

STS provides temporary credentials for authorized IAM role sessions.

### Q17. How do you verify the active AWS principal?

Use `aws sts get-caller-identity`.

### Q18. Can IAM simulation return allowed while KMS denies the request?

Yes. A basic identity-policy simulation may not account for all resource-based KMS authorization decisions.

### Q19. How does CloudTrail help with this incident?

CloudTrail can provide evidence of key policy changes and related KMS API failures.

### Q20. What is the difference between implicit deny and explicit deny?

Implicit deny results from no effective allow. Explicit deny actively blocks the operation and overrides applicable allows.

### Q21. Why use a customer-managed KMS key?

It allows customers to manage key configuration, access policies, rotation settings, and other supported key controls.

### Q22. What is the safest way to correct a faulty key policy?

Identify the incorrect statement, preserve administrative access, and restore only the required authorization.

### Q23. How would Terraform help prevent policy incidents?

Terraform can define policies in version-controlled infrastructure code and support change reviews.

### Q24. Why should KMS key policy changes require review?

They can disrupt application encryption or unintentionally grant or remove sensitive access.

### Q25. How would you explain this lab in an interview?

I created an AWS KMS environment with a customer-managed symmetric key and a dedicated application IAM role.

The role had permission to encrypt, decrypt, and describe the key.

I established a healthy encryption baseline and verified successful encryption and decryption.

Then I deliberately added an explicit deny statement to the KMS key policy targeting the application role's `kms:Encrypt` operation.

Although the IAM role still allowed encryption and the KMS key remained enabled, the application received `AccessDeniedException`.

I investigated the IAM policy, KMS key policy, key state, IAM simulation, and available CloudTrail evidence.

I identified the key-policy explicit deny as the root cause.

Finally, I restored the original key policy and verified successful encryption and decryption again.

This demonstrated practical experience with AWS KMS authorization, IAM policy evaluation, resource-based policies, incident investigation, root cause analysis, and least-privilege remediation.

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
│   ├── README.md
│   ├── .gitignore
│   ├── key-policy-healthy.json
│   ├── key-policy-faulty.json
│   ├── app-role-trust.json
│   ├── app-role-policy.json
│   ├── lab02-resources.env
│   ├── plaintext.txt
│   ├── ciphertext.bin
│   ├── decrypted.txt
│   │
│   └── evidence/
│       ├── key-created.json
│       ├── key-baseline.json
│       ├── key-policy-before-fault.json
│       ├── role-created.json
│       ├── iam-policy-baseline.json
│       ├── assumed-role.json
│       ├── application-identity.json
│       ├── baseline-encrypt.json
│       ├── key-policy-after-fault.json
│       ├── fault-start.txt
│       ├── fault-encrypt.json
│       ├── fault-error.txt
│       ├── key-during-fault.json
│       ├── iam-during-fault.json
│       ├── app-identity-during-fault.json
│       ├── iam-simulation-fault.json
│       ├── cloudtrail-policy-updates.json
│       ├── cloudtrail-encrypt.json
│       ├── key-policy-restored.json
│       ├── recovery-encrypt.json
│       ├── key-policy-before-cleanup.json
│       ├── key-deletion-scheduled.json
│       └── key-pending-deletion.json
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
    └── README.md
```

### Public GitHub Files

The recommended public folder contains:

```text
02-incorrect-key-policy/
├── README.md
└── .gitignore
```

Generated policies, temporary role credentials, private evidence, and local plaintext are excluded from Git.

The README provides the commands necessary to reproduce the incident.

### Skills Demonstrated

- AWS KMS.
- Customer-managed KMS keys.
- Symmetric encryption.
- KMS key policies.
- IAM identity-based policies.
- IAM application roles.
- AWS STS AssumeRole.
- Temporary credentials.
- Resource-based authorization.
- Explicit deny evaluation.
- Key policy lockout safety.
- `kms:Encrypt`.
- `kms:Decrypt`.
- `kms:DescribeKey`.
- AWS CLI v2.
- Linux Bash.
- jq.
- CloudTrail investigation.
- IAM policy simulation.
- Controlled fault injection.
- Root cause analysis.
- Least-privilege remediation.
- Cloud security incident response.
- Safe KMS resource cleanup.

### Lessons Learned

This lab demonstrates that AWS KMS key policies are critical to encryption authorization.

Even when an application IAM role has the correct encryption permissions, a resource-based key policy can deny the requested operation.

We created a healthy KMS environment and verified encryption and decryption.

We then added a controlled explicit deny to the KMS key policy.

The application received AccessDenied, even though the IAM permissions were unchanged and the KMS key remained enabled.

We investigated the IAM role, KMS key policy, key state, and CloudTrail evidence.

After identifying the explicit deny, we restored the original key policy and verified successful recovery.

### Final Outcome

| Item | Expected Result |
|---|---|
| Incident ID | INC-KMS-002 |
| Scenario | Incorrect KMS Key Policy |
| AWS Region | us-east-1 |
| Application Role | kms-lab02-app-role |
| Key Alias | alias/kms-lab02-app-key |
| IAM Encrypt | Allowed throughout |
| Baseline | ORD-2001 successful |
| Fault Injection | Explicit deny added |
| Fault Event | ORD-2002 |
| Fault Result | AccessDenied |
| Root Cause | Key policy explicit deny |
| Remediation | Restore original policy |
| Recovery Event | ORD-2003 |
| Recovery Result | Successful encryption/decryption |
| Security | Administrative key access preserved |
| Cleanup | IAM deleted; KMS deletion scheduled |
| Incident Status | Resolved when recovery verified |

### Final Conclusion

AWS KMS authorization requires understanding both IAM identity-based permissions and KMS resource-based key policies.

A correct IAM policy does not guarantee successful encryption if a key policy explicitly denies access.

**Key Takeaway: An applicable explicit deny in a KMS key policy overrides an IAM allow. Always investigate the key policy before changing already-correct IAM permissions.**

---

## Official AWS Documentation

- [AWS KMS Developer Guide](https://docs.aws.amazon.com/kms/latest/developerguide/overview.html)
- [AWS KMS Key Policies](https://docs.aws.amazon.com/kms/latest/developerguide/key-policies.html)
- [Default KMS Key Policy](https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-default.html)
- [Modifying a KMS Key Policy](https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-modifying.html)
- [AWS KMS Policy Evaluation](https://docs.aws.amazon.com/kms/latest/developerguide/policy-evaluation.html)
- [AWS KMS IAM Policies](https://docs.aws.amazon.com/kms/latest/developerguide/iam-policies.html)
- [AWS KMS Troubleshooting](https://docs.aws.amazon.com/kms/latest/developerguide/troubleshooting.html)
- [AWS KMS CloudTrail Logging](https://docs.aws.amazon.com/kms/latest/developerguide/logging-using-cloudtrail.html)
- [AWS CLI — GetKeyPolicy](https://docs.aws.amazon.com/cli/latest/reference/kms/get-key-policy.html)
- [AWS CLI — PutKeyPolicy](https://docs.aws.amazon.com/cli/latest/reference/kms/put-key-policy.html)
- [AWS CLI — ScheduleKeyDeletion](https://docs.aws.amazon.com/cli/latest/reference/kms/schedule-key-deletion.html)
- [AWS KMS Pricing](https://aws.amazon.com/kms/pricing/)