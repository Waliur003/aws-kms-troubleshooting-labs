# Lab 01 — AWS KMS Key AccessDenied

**Production-Style AWS Cloud Engineering & Cloud Security Engineering Troubleshooting**

## Overview

This lab demonstrates how to investigate and resolve an AWS Key Management Service (AWS KMS) encryption failure caused by a missing IAM permission.

AWS KMS is a managed cryptographic service that allows applications and AWS services to protect sensitive information using cryptographic keys.

Organizations commonly use AWS KMS to implement encryption at rest, protect application secrets, secure databases, encrypt storage resources, and control access to sensitive business data.

However, successful cryptographic operations depend on correctly configured authorization.

Common causes of AWS KMS access failures include:

- Missing `kms:Encrypt` permission.
- Missing `kms:Decrypt` permission.
- Incorrect IAM identity-based policies.
- Incorrect KMS key policies.
- Explicit deny statements.
- Incorrect IAM role assumptions.
- Incorrect KMS key ARNs.
- Disabled KMS keys.
- Wrong AWS account or Region.
- Missing KMS grants.
- AWS Organizations service control policy restrictions.
- Encryption context restrictions.
- Customer-managed key policy conditions.

In this lab, we create a customer-managed symmetric AWS KMS key and a dedicated IAM application role.

We first configure the correct IAM permissions and verify successful encryption and decryption.

Next, we deliberately remove the application's `kms:Encrypt` permission while preserving its other KMS permissions.

The KMS key remains enabled, its key policy remains unchanged, and the application role continues to exist.

However, the application can no longer encrypt new data.

We investigate the failure using AWS CLI, IAM policy inspection, KMS key metadata, key policy analysis, IAM policy simulation, and AWS CloudTrail.

Finally, we restore the missing permission, verify encryption recovery, preserve incident evidence, and safely clean up the temporary resources.

**Primary Learning Outcome:** Understand how AWS KMS evaluates access permissions and troubleshoot `AccessDeniedException` errors using production-style IAM and KMS evidence.

---

## 01. Incident Metadata

| Item | Configuration |
|---|---|
| Incident ID | INC-KMS-001 |
| Lab | KMS Key AccessDenied |
| Difficulty | Beginner to Intermediate |
| Primary Service | AWS Key Management Service |
| Supporting Services | AWS IAM, AWS STS, AWS CloudTrail |
| AWS Accounts | One account |
| Region | `us-east-1` |
| Operating System | WSL2 Ubuntu |
| Tools | AWS CLI v2, Bash, jq |
| KMS Key Type | Customer-managed symmetric |
| Key Spec | `SYMMETRIC_DEFAULT` |
| Key Usage | `ENCRYPT_DECRYPT` |
| Key Alias | `alias/kms-lab01-app-key` |
| Application IAM Role | `kms-lab01-app-role` |
| Inline IAM Policy | `KMSLab01AppPolicy` |
| Assumed Role Session | `KMSLab01Session` |
| Baseline Event | ORD-1001 |
| Fault Event | ORD-1002 |
| Recovery Event | ORD-1003 |
| Fault Injection | Remove `kms:Encrypt` from IAM policy |
| Expected Error | `AccessDeniedException` |
| Root Cause | Missing identity-based authorization |
| Remediation | Restore `kms:Encrypt` |
| Project Tag | `KMS-Troubleshooting-Lab01` |
| Cleanup | Delete IAM resources and schedule KMS key deletion |

### Incident Classification

**Category:** Cloud Encryption Authorization Failure

**Failure Type:** IAM Identity-Based Permission Misconfiguration

**Affected Component:** Application IAM Role

**Potential Business Impact:** Applications cannot encrypt new data using the configured AWS KMS key, interrupting workflows that depend on encryption.

---

## 02. Learning Objectives

This lab covers:

1. AWS KMS architecture.
2. Customer-managed KMS keys.
3. Symmetric encryption.
4. KMS key IDs.
5. KMS key ARNs.
6. KMS aliases.
7. IAM application roles.
8. IAM role trust policies.
9. AWS STS temporary credentials.
10. `sts:AssumeRole`.
11. `kms:Encrypt`.
12. `kms:Decrypt`.
13. `kms:DescribeKey`.
14. IAM identity-based policies.
15. KMS key policies.
16. Default KMS key policies.
17. IAM delegation through key policies.
18. Implicit deny.
19. Explicit deny.
20. AWS CLI binary parameter handling.
21. Ciphertext blobs.
22. IAM policy simulation.
23. CloudTrail investigation.
24. Application identity verification.
25. Controlled fault injection.
26. Evidence collection.
27. Root cause analysis.
28. Least-privilege remediation.
29. Recovery verification.
30. Safe KMS key cleanup.

---

## 03. Production Incident Scenario

### Business Context

An e-commerce company uses AWS KMS to encrypt sensitive application data before storing or processing it.

The application uses an IAM role with permission to perform encryption and decryption operations on a customer-managed KMS key.

The company separates administrative permissions from application permissions.

Administrators manage the KMS key, while the application receives only the cryptographic permissions it requires.

### Expected Behavior

```text
Application
     |
     v
IAM Application Role
     |
     v
AWS STS Temporary Credentials
     |
     v
AWS KMS Encrypt Request
     |
     v
IAM Authorization
     |
     v
KMS Key Policy
     |
     v
Customer-Managed KMS Key
     |
     v
Encrypted Ciphertext
```

### Incident Description

A security policy deployment accidentally removes the `kms:Encrypt` action from the application's IAM role policy.

The role still exists and can be assumed.

The KMS key remains enabled.

The KMS key policy is unchanged.

However, the application no longer has effective authorization to encrypt new data.

### Observable Symptoms

- The application can assume its IAM role.
- The KMS key exists.
- The KMS key is enabled.
- The KMS key ARN is correct.
- The key policy remains unchanged.
- The application can call `kms:DescribeKey`.
- The role still allows `kms:Decrypt`.
- The role no longer allows `kms:Encrypt`.
- Encryption requests return AccessDenied.
- IAM policy simulation indicates an implicit deny.

### Business Impact

- Failed application encryption requests.
- Interrupted encrypted-data workflows.
- Potential application errors.
- Failed business transactions.
- Delayed processing.
- Increased operational investigation time.
- Security policy deployment rollback requirements.

---

## 04. Healthy KMS Encryption Architecture

```text
                    AWS ACCOUNT
   +---------------------------------------------+
   |                                             |
   |             Application                     |
   |                  |                          |
   |                  v                          |
   |          IAM Application Role               |
   |                  |                          |
   |                  v                          |
   |          Temporary Credentials              |
   |                  |                          |
   |                  v                          |
   |            AWS KMS Request                  |
   |                  |                          |
   |          +-------+-------+                  |
   |          |               |                  |
   |          v               v                  |
   |      IAM Policy      KMS Key Policy         |
   |          |               |                  |
   |          +-------+-------+                  |
   |                  |                          |
   |                  v                          |
   |           Authorization                     |
   |                  |                          |
   |                  v                          |
   |         Customer-Managed Key                |
   |                  |                          |
   |                  v                          |
   |           Encrypt / Decrypt                 |
   |                                             |
   +---------------------------------------------+
```

### Component Responsibilities

| Component | Responsibility |
|---|---|
| Application | Requests encryption and decryption |
| IAM Role | Provides application identity |
| STS | Issues temporary role credentials |
| IAM Policy | Permits application operations |
| KMS Key Policy | Controls access to the KMS key |
| KMS Key | Performs cryptographic operations |
| KMS Alias | Provides a friendly key reference |
| CloudTrail | Provides API audit evidence |
| AWS CLI | Executes and investigates operations |

### Healthy Authorization

```text
kms:Encrypt   = Allowed
kms:Decrypt   = Allowed
kms:DescribeKey = Allowed
```

### Expected Result

The application can encrypt plaintext and decrypt the resulting ciphertext.

---

## 05. Faulty KMS Encryption Architecture

```text
Application
     |
     v
IAM Application Role
     |
     v
AssumeRole Successful
     |
     v
AWS KMS Encrypt Request
     |
     v
IAM Policy Evaluation
     |
     X
kms:Encrypt Permission Missing
     |
     v
Implicit Deny
     |
     v
AccessDeniedException
     |
     v
Application Encryption Failure
```

### Failure Isolation

| Layer | State |
|---|---|
| AWS account | Correct |
| AWS Region | Correct |
| Application IAM role | Exists |
| Role trust policy | Correct |
| STS AssumeRole | Successful |
| KMS key | Exists |
| KMS key state | Enabled |
| KMS key policy | Unchanged |
| `kms:DescribeKey` | Allowed |
| `kms:Decrypt` | Allowed |
| `kms:Encrypt` | Missing |
| Encryption | Denied |

### Security Lesson

A KMS key can be healthy and enabled while an application is unable to use it because of missing IAM authorization.

---

## 06. Understanding AWS KMS Authorization

AWS KMS uses multiple authorization mechanisms.

### IAM Identity-Based Policies

IAM policies can grant permissions to IAM users and roles.

Example:

```json
{
  "Effect": "Allow",
  "Action": [
    "kms:Encrypt",
    "kms:Decrypt"
  ],
  "Resource": "KMS_KEY_ARN"
}
```

### KMS Key Policies

A KMS key policy is a resource-based policy that controls access to a specific key.

For customer-managed KMS keys, the key policy is a primary authorization mechanism.

### IAM Delegation

The default key policy for a programmatically created KMS key enables the AWS account to use IAM policies to delegate key permissions.

This does not automatically give every IAM principal unrestricted access.

### KMS Grants

A grant can provide a principal permission to perform specified operations on a KMS key.

Grants are not used to authorize the application in this particular lab.

### Explicit and Implicit Deny

**Implicit deny:** No applicable authorization allows the request.

**Explicit deny:** A policy explicitly blocks the operation.

An applicable explicit deny overrides an allow.

### Authorization Flow

```text
Caller Identity
      |
      v
Requested KMS Operation
      |
      v
KMS Key Policy
      |
      v
IAM Policy / Grants / Restrictions
      |
      v
Authorization Decision
      |
   +--+--+
   |     |
   v     v
 Allow  Deny
   |     |
   v     v
KMS API Error
Success
```

### Important

For this lab, the key policy enables IAM delegation, and the application's role policy must allow `kms:Encrypt`.

Removing that allow causes the simulated failure.

---

## 07. IAM Policies vs. KMS Key Policies

| Feature | IAM Identity Policy | KMS Key Policy |
|---|---|---|
| Attached To | IAM user or role | KMS key |
| Policy Type | Identity-based | Resource-based |
| Primary Purpose | Control identity permissions | Control access to a specific key |
| Contains Principal Field | Normally no | Yes |
| Can Allow Encrypt | Yes | Yes |
| Can Allow Decrypt | Yes | Yes |
| Scope | Specified resources | Attached KMS key |
| Fault in This Lab | Permission removed | Unchanged |

### Example IAM Permission

```json
{
  "Sid": "AllowApplicationEncryption",
  "Effect": "Allow",
  "Action": [
    "kms:Encrypt",
    "kms:Decrypt",
    "kms:DescribeKey"
  ],
  "Resource": "KMS_KEY_ARN"
}
```

### Example Account Delegation Statement

```json
{
  "Sid": "Enable IAM User Permissions",
  "Effect": "Allow",
  "Principal": {
    "AWS": "arn:aws:iam::ACCOUNT_ID:root"
  },
  "Action": "kms:*",
  "Resource": "*"
}
```

The account principal in this type of key policy statement enables delegation through IAM policies.

It does not mean that all identities automatically receive full KMS access.

### Production Recommendation

Inspect the key policy before changing IAM permissions.

Never assume that an identity-based allow statement is sufficient by itself.

---

## 08. Understanding the Application IAM Role

Applications commonly use IAM roles instead of long-term access keys.

### IAM Role Trust Policy

The trust policy determines which principal can assume the role.

### Role Permissions Policy

The permissions policy determines which AWS API operations the assumed role can perform.

### AWS STS

AWS Security Token Service provides temporary credentials for an assumed-role session.

### Role-Assumption Flow

```text
Authorized Lab Identity
          |
          v
STS AssumeRole
          |
          v
Temporary Credentials
          |
          v
Application IAM Role Session
          |
          v
AWS KMS Encrypt
```

### Production Recommendation

Use narrowly scoped role trust policies, short-lived credentials, and the smallest required KMS permissions.

### Important

A successful `sts:AssumeRole` operation does not mean the resulting role is authorized to perform every KMS operation.

---

## 09. Understanding KMS Ciphertext Handling

AWS KMS Encrypt accepts plaintext and returns an encrypted ciphertext blob.

### Plaintext Input

```text
Order ID: ORD-1001
Customer: Test Customer
Amount: 100 USD
```

### Encryption

```text
Plaintext
    |
    v
AWS KMS Encrypt
    |
    v
CiphertextBlob
```

### Decryption

```text
CiphertextBlob
    |
    v
AWS KMS Decrypt
    |
    v
Plaintext
```

### AWS CLI Binary Parameters

The CLI uses:

```text
fileb://plaintext.txt
```

to read binary-compatible input from a file.

The ciphertext returned in JSON is base64-encoded for transport.

To use the returned ciphertext as a binary file:

```bash
jq -r '.CiphertextBlob' response.json |
base64 --decode > ciphertext.bin
```

### Security Note

Never commit real plaintext, decrypted secrets, or sensitive ciphertext to a public GitHub repository.

This lab uses fabricated data.

---

## 10. Prerequisites and Safety

### Required Tools

- WSL2 Ubuntu.
- AWS CLI v2.
- Bash.
- jq.
- An authorized AWS account.
- Permissions to create and manage dedicated IAM and KMS lab resources.

### Relevant AWS Permissions

```text
sts:GetCallerIdentity
sts:AssumeRole

kms:CreateKey
kms:DescribeKey
kms:CreateAlias
kms:DeleteAlias
kms:GetKeyPolicy
kms:ListResourceTags
kms:Encrypt
kms:Decrypt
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

These are relevant API operations, not a complete IAM policy.

### Safety Rules

- Use an AWS sandbox account.
- Never modify a production KMS key.
- Never modify an existing production IAM role.
- Use only fabricated test messages.
- Verify the AWS account before creating resources.
- Do not change unrelated key policies.
- Preserve the original healthy IAM policy.
- Keep temporary credentials private.
- Keep incident evidence private.
- Verify resource tags before cleanup.
- Schedule deletion only for a disposable test key.

### KMS Deletion Warning

Customer-managed KMS key deletion is not immediate.

AWS requires a waiting period of 7–30 days before permanent deletion.

Never schedule deletion for a key protecting data that must remain accessible.

---

## 11. Prepare WSL2 Ubuntu and AWS CLI

### Step 1 — Create Repository Folder

```bash
cd ~/aws-kms-troubleshooting-labs

mkdir -p 01-kms-key-accessdenied

cd 01-kms-key-accessdenied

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

Install if necessary:

```bash
sudo apt update

sudo apt install -y jq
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

### Step 7 — Verify Environment

```bash
echo "Account: $ACCOUNT_ID"

echo "Region: $AWS_REGION"
```

Confirm that the AWS account is authorized for the lab.

---

## 12. Configure Lab Variables and Git Ignore

### Step 1 — Define Resource Names

```bash
export KEY_ALIAS="alias/kms-lab01-app-key"

export ROLE_NAME="kms-lab01-app-role"

export POLICY_NAME="KMSLab01AppPolicy"

export PROJECT_TAG="KMS-Troubleshooting-Lab01"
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
# Private evidence
evidence/

# Generated policies and configuration
role-trust.json
policy-healthy.json
policy-faulty.json
lab01-resources.env

# Sensitive local test data
plaintext.txt
ciphertext.bin
decrypted.txt

# Environment and credentials
.env
.env.*
*.pem
*.key
*.log
EOF
```

### Result

The lab environment now has consistent resource names and a Git ignore policy for private evidence.

---

## 13. Verify Existing Resources

Before creating resources, verify that the names are not already in use.

### Step 1 — Check Key Alias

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

For a fresh lab, the key alias and IAM role should not exist.

If they already exist, verify ownership before continuing.

Do not overwrite unrelated resources.

---

## 14. Create a Customer-Managed KMS Key

### Step 1 — Create Symmetric Key

```bash
aws kms create-key \
  --description "Lab 01 - KMS AccessDenied troubleshooting" \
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

### Step 4 — Verify Key Values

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

### Step 6 — Describe KMS Key

```bash
aws kms describe-key \
  --key-id "$KEY_ID" \
  --region "$AWS_REGION" \
  > evidence/key-baseline.json
```

### Step 7 — Inspect Key Metadata

```bash
jq '{
  KeyId: .KeyMetadata.KeyId,
  Arn: .KeyMetadata.Arn,
  KeyState: .KeyMetadata.KeyState,
  KeyUsage: .KeyMetadata.KeyUsage,
  KeySpec: .KeyMetadata.KeySpec
}' evidence/key-baseline.json
```

### Step 8 — Verify Enabled State

```bash
jq -e '
  .KeyMetadata.KeyState == "Enabled"
' evidence/key-baseline.json
```

Expected:

```text
true
```

### Step 9 — Verify Key Usage

```bash
jq -e '
  .KeyMetadata.KeyUsage == "ENCRYPT_DECRYPT"
' evidence/key-baseline.json
```

Expected:

```text
true
```

### Result

A customer-managed symmetric KMS key is available for encryption and decryption.

---

## 15. Inspect the KMS Key Policy

### Step 1 — Retrieve Key Policy

```bash
aws kms get-key-policy \
  --key-id "$KEY_ID" \
  --policy-name default \
  --region "$AWS_REGION" \
  > evidence/key-policy-baseline.json
```

### Step 2 — Display Key Policy

```bash
jq -r '.Policy' \
  evidence/key-policy-baseline.json | jq .
```

### Step 3 — Inspect Account Principal

```bash
jq -r '.Policy' \
  evidence/key-policy-baseline.json |
jq '.Statement[] | {
  Sid,
  Effect,
  Principal,
  Action,
  Resource
}'
```

### Expected Behavior

The programmatically created key's default policy should include a statement allowing the AWS account to delegate key access through IAM.

### Important

The key policy is not modified during this lab.

This is deliberate because the incident focuses on the application role's identity-based permissions.

### Evidence

```text
evidence/key-policy-baseline.json
```

---

## 16. Create the Application IAM Role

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

### Step 2 — Create IAM Role

```bash
aws iam create-role \
  --role-name "$ROLE_NAME" \
  --assume-role-policy-document file://role-trust.json \
  --tags "Key=Project,Value=$PROJECT_TAG" \
  > evidence/role-created.json
```

### Step 3 — Generate Healthy IAM Policy

```bash
jq -n \
  --arg key "$KEY_ARN" \
  '{
    Version: "2012-10-17",
    Statement: [
      {
        Sid: "AllowApplicationEncryption",
        Effect: "Allow",
        Action: [
          "kms:Encrypt",
          "kms:Decrypt",
          "kms:DescribeKey"
        ],
        Resource: $key
      }
    ]
  }' > policy-healthy.json
```

### Step 4 — Attach Policy

```bash
aws iam put-role-policy \
  --role-name "$ROLE_NAME" \
  --policy-name "$POLICY_NAME" \
  --policy-document file://policy-healthy.json
```

### Step 5 — Retrieve IAM Policy

```bash
aws iam get-role-policy \
  --role-name "$ROLE_NAME" \
  --policy-name "$POLICY_NAME" \
  > evidence/iam-policy-baseline.json
```

### Step 6 — Verify Encryption Permission

```bash
jq -e \
  --arg key "$KEY_ARN" '
  [
    .PolicyDocument.Statement[]
    | select(
        .Sid == "AllowApplicationEncryption"
        and .Effect == "Allow"
        and .Resource == $key
        and (.Action | index("kms:Encrypt"))
      )
  ]
  | length == 1
' evidence/iam-policy-baseline.json
```

Expected:

```text
true
```

### Step 7 — Verify Role Trust

```bash
aws iam get-role \
  --role-name "$ROLE_NAME" \
  > evidence/role-trust-baseline.json
```

```bash
jq '.Role.AssumeRolePolicyDocument' \
  evidence/role-trust-baseline.json
```

### Result

The application role has encryption, decryption, and key-description permissions scoped to the dedicated KMS key.

Allow IAM changes to propagate before the next step.

---

## 17. Assume the Application Role

### Step 1 — Assume Role

```bash
aws sts assume-role \
  --role-arn "$ROLE_ARN" \
  --role-session-name KMSLab01Session \
  --duration-seconds 3600 \
  > evidence/assumed-role.json
```

The current setup identity must be authorized to assume this role.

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

This function uses the temporary credentials inside a subshell.

### Step 3 — Verify Assumed Identity

```bash
app_aws sts get-caller-identity \
  > evidence/app-identity.json
```

### Step 4 — Inspect Application ARN

```bash
jq '.Arn' evidence/app-identity.json
```

Expected ARN structure:

```text
arn:aws:sts::ACCOUNT_ID:assumed-role/kms-lab01-app-role/KMSLab01Session
```

### Important

Subsequent `app_aws` commands use the application's temporary role credentials.

Administrative commands continue using the normal AWS CLI configuration.

If the temporary credentials expire, assume the role again.

Never commit `evidence/assumed-role.json`.

---

## 18. Establish Healthy Baseline — ORD-1001

### Step 1 — Create Baseline Plaintext

```bash
cat > plaintext.txt <<'EOF'
Order ID: ORD-1001
Customer: Test Customer
Amount: 100 USD
Environment: KMS Lab 01
EOF
```

### Step 2 — Encrypt as Application Role

```bash
app_aws kms encrypt \
  --key-id "$KEY_ARN" \
  --plaintext fileb://plaintext.txt \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  > evidence/baseline-encrypt.json
```

### Step 3 — Verify Encryption Result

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

### Step 4 — Decode Ciphertext Blob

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
diff plaintext.txt decrypted.txt
```

Expected: no differences.

### Step 7 — Verify Baseline Success

```bash
cmp -s plaintext.txt decrypted.txt \
  && echo "BASELINE PASSED"
```

Expected:

```text
BASELINE PASSED
```

### Baseline Verification Matrix

| Check | Expected |
|---|---|
| KMS key | Enabled |
| Application role | Assumable |
| KMS key policy | Correct |
| IAM Encrypt permission | Present |
| IAM Decrypt permission | Present |
| ORD-1001 encryption | Successful |
| ORD-1001 decryption | Successful |
| Plaintext comparison | Matched |

**Do not inject the fault until encryption and decryption are successful.**

---

## 19. Fault Injection — Remove kms:Encrypt

### Objective

Break application encryption authorization while keeping the KMS key and key policy unchanged.

### Step 1 — Back Up Healthy IAM Policy

```bash
aws iam get-role-policy \
  --role-name "$ROLE_NAME" \
  --policy-name "$POLICY_NAME" \
  > evidence/policy-before-fault.json
```

### Step 2 — Generate Faulty IAM Policy

```bash
jq '
  .Statement |= map(
    if .Sid == "AllowApplicationEncryption"
    then .Action -= ["kms:Encrypt"]
    else .
    end
  )
' policy-healthy.json > policy-faulty.json
```

### Step 3 — Inspect Faulty Policy

```bash
jq . policy-faulty.json
```

Expected remaining actions:

```text
kms:Decrypt
kms:DescribeKey
```

### Step 4 — Compare Policies

```bash
diff -u policy-healthy.json policy-faulty.json
```

### Step 5 — Apply Faulty IAM Policy

```bash
aws iam put-role-policy \
  --role-name "$ROLE_NAME" \
  --policy-name "$POLICY_NAME" \
  --policy-document file://policy-faulty.json
```

### Step 6 — Retrieve Active Policy

```bash
aws iam get-role-policy \
  --role-name "$ROLE_NAME" \
  --policy-name "$POLICY_NAME" \
  > evidence/policy-after-fault.json
```

### Step 7 — Verify Encrypt Permission Is Missing

```bash
jq -e '
  [
    .PolicyDocument.Statement[]
    | .Action
    | if type == "array" then .[] else . end
    | select(. == "kms:Encrypt")
  ]
  | length == 0
' evidence/policy-after-fault.json
```

Expected:

```text
true
```

### Step 8 — Verify Decrypt Permission Remains

```bash
jq -e '
  [
    .PolicyDocument.Statement[]
    | .Action
    | if type == "array" then .[] else . end
    | select(. == "kms:Decrypt")
  ]
  | length == 1
' evidence/policy-after-fault.json
```

Expected:

```text
true
```

### Fault Result

```text
Application Role
       |
       v
Healthy Key Policy
       |
       v
IAM Permission Removed
       |
       X
kms:Encrypt Not Allowed
       |
       v
AccessDenied
```

Allow IAM policy changes to propagate before reproducing the error.

---

## 20. Reproduce AccessDenied — ORD-1002

### Step 1 — Create Fault Plaintext

```bash
cat > plaintext.txt <<'EOF'
Order ID: ORD-1002
Environment: KMS Lab 01
Status: New encryption request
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

Expected error pattern:

```text
AccessDeniedException

User is not authorized to perform kms:Encrypt
```

### Step 5 — Verify the Error Classification

```bash
grep -q "AccessDenied" evidence/fault-error.txt \
  && echo "FAULT REPRODUCED"
```

Expected:

```text
FAULT REPRODUCED
```

### Step 6 — Verify Key Is Still Enabled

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

### Step 7 — Verify Application Can Describe Key

```bash
app_aws kms describe-key \
  --key-id "$KEY_ARN" \
  --region "$AWS_REGION" \
  > evidence/app-describe-during-fault.json
```

### Interpretation

The application can still perform an authorized KMS operation but cannot encrypt new data.

This suggests an operation-specific permission problem rather than complete loss of access to the key.

---

## 21. Investigate IAM Policy and Authorization

### Step 1 — Verify Application Identity

```bash
app_aws sts get-caller-identity \
  > evidence/app-identity-during-fault.json
```

```bash
jq '.Arn' evidence/app-identity-during-fault.json
```

### Step 2 — Retrieve Current IAM Policy

```bash
aws iam get-role-policy \
  --role-name "$ROLE_NAME" \
  --policy-name "$POLICY_NAME" \
  > evidence/iam-investigation.json
```

### Step 3 — Inspect Current Permissions

```bash
jq '.PolicyDocument.Statement' \
  evidence/iam-investigation.json
```

### Step 4 — Simulate Encrypt Permission

```bash
aws iam simulate-principal-policy \
  --policy-source-arn "$ROLE_ARN" \
  --action-names kms:Encrypt \
  --resource-arns "$KEY_ARN" \
  --region "$AWS_REGION" \
  > evidence/iam-simulation-fault.json
```

### Step 5 — Inspect Simulation

```bash
jq '.EvaluationResults[] | {
  EvalActionName,
  EvalResourceName,
  EvalDecision
}' evidence/iam-simulation-fault.json
```

Expected identity-policy simulation decision:

```text
implicitDeny
```

### Step 6 — Verify Active Key Policy

```bash
aws kms get-key-policy \
  --key-id "$KEY_ID" \
  --policy-name default \
  --region "$AWS_REGION" \
  > evidence/key-policy-investigation.json
```

### Step 7 — Compare Key Policies

```bash
diff -u \
  evidence/key-policy-baseline.json \
  evidence/key-policy-investigation.json
```

Expected: no differences.

### Investigation Interpretation

| Evidence | Meaning |
|---|---|
| Application role correct | Caller identity verified |
| Key enabled | Key-state failure ruled out |
| Key ARN correct | Key-reference failure ruled out |
| Key policy unchanged | No lab-induced key policy regression |
| IAM Encrypt missing | Application authorization incomplete |
| IAM simulation implicit deny | Missing identity-based allow |
| Encrypt API AccessDenied | Real request confirms failure |

IAM simulation is supporting evidence; the actual AWS KMS error remains the decisive operational observation.

---

## 22. Investigate AWS CloudTrail

AWS CloudTrail can help correlate KMS API failures and IAM policy changes.

### Step 1 — Query KMS Encrypt Events

```bash
aws cloudtrail lookup-events \
  --lookup-attributes \
    AttributeKey=EventName,AttributeValue=Encrypt \
  --max-results 20 \
  --region "$AWS_REGION" \
  > evidence/cloudtrail-encrypt.json
```

### Step 2 — Inspect KMS Events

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

Look for a failed KMS `Encrypt` event associated with the application role.

### Step 3 — Query IAM Policy Modifications

```bash
aws cloudtrail lookup-events \
  --lookup-attributes \
    AttributeKey=EventName,AttributeValue=PutRolePolicy \
  --max-results 20 \
  --region "$AWS_REGION" \
  > evidence/cloudtrail-policy-changes.json
```

### Step 4 — Inspect Policy Change Events

```bash
jq -r '.Events[]?.CloudTrailEvent' \
  evidence/cloudtrail-policy-changes.json |
jq -c '{
  eventTime,
  eventName,
  eventSource,
  userIdentity,
  requestParameters
}'
```

### Step 5 — Correlate Evidence

Compare the timestamp of the IAM policy modification with the first observed encryption failure.

### Important

CloudTrail event availability depends on logging configuration, Region, retention, permissions, and event exclusions.

AWS KMS calls are generally recorded as CloudTrail management events, but KMS events can be excluded from configured trails.

An empty lookup alone does not establish that the operation was never attempted.

### Production Recommendation

Monitor changes to IAM role policies and KMS key policies, and correlate them with unexpected spikes in encryption authorization errors.

---

## 23. Root Cause Analysis — Five Whys

### Root Cause Summary

| Component | Finding |
|---|---|
| AWS account | Correct |
| Region | Correct |
| Application IAM role | Available |
| STS role assumption | Successful |
| KMS key | Exists |
| Key state | Enabled |
| Key policy | Unchanged |
| IAM DescribeKey | Allowed |
| IAM Decrypt | Allowed |
| IAM Encrypt | Missing |
| Observed error | AccessDeniedException |
| Root cause | Missing IAM allow |

### Five Whys

**Why 1 — Why did ORD-1002 fail to encrypt?**

The KMS Encrypt operation returned AccessDenied.

**Why 2 — Why did AWS KMS deny the request?**

The application role did not have effective authorization for `kms:Encrypt`.

**Why 3 — Why was authorization missing?**

The controlled IAM policy deployment removed `kms:Encrypt` from the role's allowed actions.

**Why 4 — Why didn't the KMS key policy restore access?**

The key policy enabled IAM delegation, but the role's identity-based policy no longer permitted encryption.

**Why 5 — How could the failure be prevented?**

Use infrastructure as code, IAM policy review, automated permission validation, CloudTrail auditing, and encryption smoke tests following deployments.

### Root Cause Diagram

```text
IAM Policy Deployment
         |
         v
kms:Encrypt Removed
         |
         v
Application Assumes IAM Role
         |
         v
Application Calls KMS Encrypt
         |
         v
IAM Authorization Evaluation
         |
         X
No Effective Permission
         |
         v
AccessDeniedException
```

### Security Conclusion

The incident did not require modifying the KMS key or its key policy.

The failure was isolated to the application IAM role's encryption permission.

---

## 24. Remediation — Restore kms:Encrypt

### Step 1 — Reapply Healthy IAM Policy

```bash
aws iam put-role-policy \
  --role-name "$ROLE_NAME" \
  --policy-name "$POLICY_NAME" \
  --policy-document file://policy-healthy.json
```

### Step 2 — Retrieve Restored Policy

```bash
aws iam get-role-policy \
  --role-name "$ROLE_NAME" \
  --policy-name "$POLICY_NAME" \
  > evidence/policy-restored.json
```

### Step 3 — Verify Encrypt Permission

```bash
jq -e '
  [
    .PolicyDocument.Statement[]
    | .Action
    | if type == "array" then .[] else . end
    | select(. == "kms:Encrypt")
  ]
  | length == 1
' evidence/policy-restored.json
```

Expected:

```text
true
```

### Step 4 — Simulate Encryption Permission Again

```bash
aws iam simulate-principal-policy \
  --policy-source-arn "$ROLE_ARN" \
  --action-names kms:Encrypt \
  --resource-arns "$KEY_ARN" \
  --region "$AWS_REGION" \
  > evidence/iam-simulation-restored.json
```

### Step 5 — Inspect Authorization

```bash
jq '.EvaluationResults[] | {
  EvalActionName,
  EvalDecision
}' evidence/iam-simulation-restored.json
```

Expected identity-policy simulation decision:

```text
allowed
```

### Remediation Result

```text
Application IAM Policy
         |
         v
kms:Encrypt Restored
         |
         v
KMS Authorization Allowed
         |
         v
Application Encryption Restored
```

Allow IAM changes to propagate before recovery verification.

---

## 25. Recovery Verification — ORD-1003

### Step 1 — Create Recovery Plaintext

```bash
cat > plaintext.txt <<'EOF'
Order ID: ORD-1003
Environment: KMS Lab 01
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

### Step 5 — Decrypt Recovery Ciphertext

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

### Step 6 — Verify Recovered Plaintext

```bash
cmp -s plaintext.txt decrypted.txt \
  && echo "RECOVERY SUCCESSFUL"
```

Expected:

```text
RECOVERY SUCCESSFUL
```

### Step 7 — Save Recovery State

```bash
aws kms describe-key \
  --key-id "$KEY_ID" \
  --region "$AWS_REGION" \
  > evidence/key-recovery-final.json
```

### Final Verification Matrix

| Component | Baseline | Fault | Recovery |
|---|---|---|---|
| KMS key | Enabled | Enabled | Enabled |
| Key policy | Correct | Correct | Correct |
| Application role | Assumable | Assumable | Assumable |
| IAM Encrypt | Present | Missing | Restored |
| IAM Decrypt | Present | Present | Present |
| Test order | ORD-1001 | ORD-1002 | ORD-1003 |
| Encrypt result | Successful | AccessDenied | Successful |
| Decrypt result | Successful | Not required | Successful |

### Recovery Conclusion

Restoring the missing `kms:Encrypt` permission allowed the application role to encrypt new data again.

The key policy did not need to be modified.

---

## 26. Additional KMS Failure Scenarios

The following issues can produce similar symptoms.

| Failure | Investigation |
|---|---|
| IAM permission missing | Role policy |
| Explicit deny | IAM, key policy, and applicable controls |
| Key disabled | `DescribeKey` |
| Incorrect key ARN | Key identifier and Region |
| Wrong AWS account | STS identity |
| Incorrect key policy | `GetKeyPolicy` |
| Missing grant | `ListGrants` |
| Encryption context restriction | Context and policy conditions |
| Cross-account key access failure | Both accounts' permissions |
| AWS Organizations restriction | Applicable SCPs |
| Key pending deletion | Key state |
| Incorrect role identity | `GetCallerIdentity` |

### Production Troubleshooting Order

```text
AccessDenied Detected
        |
        v
Identify Caller
        |
        v
Identify Failed Operation
        |
        v
Verify Key ARN and Region
        |
        v
Verify Key State
        |
        v
Inspect Key Policy
        |
        v
Inspect IAM Policy
        |
        v
Inspect Grants and Restrictions
        |
        v
Review CloudTrail
        |
        v
Apply Least-Privilege Fix
```

### Important

An AccessDenied error should not be fixed by immediately granting `kms:*` to every resource.

Identify exactly which permission and resource are required.

---

## 27. Cloud Security Engineering Considerations

### Least Privilege

Grant only the KMS operations needed by the application.

### IAM Role Security

Use temporary credentials and restricted role trust policies.

### Key Policy Security

Avoid changing a KMS key policy without understanding its administrative and application access implications.

### Separation of Duties

Separate key administration from ordinary cryptographic use.

### CloudTrail

Audit changes to IAM role policies, KMS key policies, key states, and grants.

### Infrastructure as Code

Use Terraform or CloudFormation to define and review authorization changes.

### Encryption Security

Do not publish real plaintext or decrypted secrets.

### Key Availability

Monitor disabled keys and keys pending deletion.

### Deployment Validation

Run encryption and decryption smoke tests after IAM changes.

### Production Monitoring

Monitor unexpected KMS authorization errors, failed application requests, and related service failures.

### Security Lesson

A small IAM change can interrupt encryption-dependent application workflows even when the KMS key itself remains healthy.

---

## 28. Cost Management and Comprehensive Cleanup

### Cost Considerations

| Resource | Possible Charges |
|---|---|
| Customer-managed KMS key | Key storage/management |
| KMS Encrypt requests | API request charges |
| KMS Decrypt requests | API request charges |
| CloudTrail | Applicable logging and storage |
| IAM role | No separate IAM role charge |
| STS | No separate charge for this lab's role assumption |

Check current AWS pricing before running the lab.

### Save Environment Variables

```bash
cat > lab01-resources.env <<EOF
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

chmod 600 lab01-resources.env
```

Restore in a new shell:

```bash
source lab01-resources.env
```

### Cleanup Step 1 — Verify Resource Ownership

```bash
aws kms list-resource-tags \
  --key-id "$KEY_ID" \
  --region "$AWS_REGION"
```

```bash
aws iam list-role-tags \
  --role-name "$ROLE_NAME"
```

Confirm the resources belong to Lab 01.

### Cleanup Step 2 — Preserve Incident Evidence

Keep the nonsecret evidence needed for the incident report.

Remove temporary credentials from any files intended for public sharing.

### Cleanup Step 3 — Delete IAM Inline Policy

```bash
aws iam delete-role-policy \
  --role-name "$ROLE_NAME" \
  --policy-name "$POLICY_NAME"
```

### Cleanup Step 4 — Delete Application IAM Role

```bash
aws iam delete-role \
  --role-name "$ROLE_NAME"
```

### Cleanup Step 5 — Delete KMS Alias

```bash
aws kms delete-alias \
  --alias-name "$KEY_ALIAS" \
  --region "$AWS_REGION"
```

### Cleanup Step 6 — Schedule Deletion of the Disposable KMS Key

**Only proceed after confirming that this dedicated lab key protects no data you need to retain.**

```bash
aws kms schedule-key-deletion \
  --key-id "$KEY_ID" \
  --pending-window-in-days 7 \
  --region "$AWS_REGION" \
  > evidence/key-deletion-scheduled.json
```

### Cleanup Step 7 — Verify Pending Deletion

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

Scheduling deletion does not immediately delete the key.

Permanent key deletion occurs only after the required waiting period.

If deletion is canceled, the key may need to be explicitly re-enabled before use.

### Cleanup Step 8 — Remove Local Test Data

```bash
rm -f plaintext.txt

rm -f ciphertext.bin

rm -f decrypted.txt

rm -f evidence/assumed-role.json
```

### Cleanup Step 9 — Verify IAM Role Deletion

```bash
aws iam get-role \
  --role-name "$ROLE_NAME"
```

Expected: no such role.

### Cleanup Step 10 — Verify Alias Deletion

```bash
aws kms list-aliases \
  --region "$AWS_REGION" \
  --query "Aliases[?AliasName=='$KEY_ALIAS']"
```

Expected:

```json
[]
```

### Cleanup Summary

| Resource | Expected State |
|---|---|
| Application IAM role | Deleted |
| Inline IAM policy | Deleted |
| KMS alias | Deleted |
| Customer-managed KMS key | PendingDeletion |
| Temporary role credentials file | Deleted |
| Local plaintext | Deleted |
| Local ciphertext | Deleted |
| Local decrypted plaintext | Deleted |
| Sanitized incident evidence | Retained privately |

---

## 29. Interview Preparation

### Interview Questions and Answers

**Q1. What is AWS KMS?**

AWS Key Management Service is a managed service for creating and controlling cryptographic keys and performing supported cryptographic operations.

**Q2. What is an AWS KMS customer-managed key?**

A KMS key created and managed by a customer within their AWS account.

**Q3. What is `kms:Encrypt`?**

The IAM action authorizing a supported encryption request using AWS KMS.

**Q4. What is `kms:Decrypt`?**

The IAM action authorizing decryption using AWS KMS.

**Q5. Why did the application receive AccessDenied?**

Its IAM role no longer allowed `kms:Encrypt`.

**Q6. Why did the KMS key remain healthy?**

The fault affected IAM authorization, not the key's operational state.

**Q7. What is a KMS key policy?**

A resource-based policy controlling access to a KMS key.

**Q8. Why can an IAM allow statement be insufficient for KMS?**

Because the applicable key policy and other authorization controls must also permit access.

**Q9. What is an implicit deny?**

A denied request caused by the absence of an effective authorization allowing the action.

**Q10. What is an explicit deny?**

A policy statement that explicitly prohibits an action and overrides applicable allows.

**Q11. Why did we use an IAM role?**

To simulate application access using temporary credentials rather than administrative credentials.

**Q12. What is STS AssumeRole?**

An operation that provides temporary credentials for an authorized IAM role session.

**Q13. How do you verify the current AWS principal?**

Use `aws sts get-caller-identity`.

**Q14. How do you inspect KMS key state?**

Use `aws kms describe-key`.

**Q15. How do you inspect a KMS key policy?**

Use `aws kms get-key-policy`.

**Q16. How do you inspect an IAM role's inline policy?**

Use `aws iam get-role-policy`.

**Q17. What is IAM policy simulation?**

A diagnostic method for evaluating how IAM policies authorize or deny specified actions and resources.

**Q18. Why use CloudTrail in KMS troubleshooting?**

To investigate API activity and administrative changes related to cryptographic access.

**Q19. Why should you avoid granting `kms:*`?**

Broad permissions create unnecessary security risk.

**Q20. What is a KMS key alias?**

A friendly reference that points to a KMS key.

**Q21. What happens if you disable a KMS key?**

Cryptographic operations requiring that key generally become unavailable until it is enabled.

**Q22. Why does AWS require a waiting period for key deletion?**

To provide an opportunity to detect and cancel potentially destructive deletion decisions.

**Q23. How would Terraform help prevent this incident?**

Terraform can provide version-controlled policy definitions, change review, and repeatable deployments.

**Q24. How can you distinguish a permission problem from a key-state problem?**

Inspect the key state, caller identity, IAM permissions, key policy, and actual API error.

**Q25. How would you explain this incident in a Cloud Security Engineering interview?**

I created an AWS KMS encryption environment using a customer-managed symmetric key and a dedicated application IAM role.

I configured the role with least-privilege encryption and decryption permissions, then assumed the role using temporary AWS STS credentials.

I verified healthy encryption and decryption using fabricated application data.

Next, I deliberately removed `kms:Encrypt` from the IAM role policy.

The KMS key remained enabled, the role continued to exist, and the key policy remained unchanged. However, encryption requests started returning AccessDenied.

I investigated the current caller identity, IAM permissions, KMS key state, key policy, IAM policy simulation, and available CloudTrail evidence.

I identified the missing IAM encryption permission as the root cause, restored the healthy policy, and verified successful encryption and decryption again.

This demonstrated AWS KMS authorization troubleshooting, IAM least privilege, secure application credentials, incident investigation, and production-style cloud security remediation.

---

## 30. Repository Structure, Lessons Learned, and Final Outcome

### Repository Structure

```text
aws-kms-troubleshooting-labs/
│
├── README.md
│
├── 01-kms-key-accessdenied/
│   ├── README.md
│   ├── .gitignore
│   ├── role-trust.json
│   ├── policy-healthy.json
│   ├── policy-faulty.json
│   ├── lab01-resources.env
│   ├── plaintext.txt
│   ├── ciphertext.bin
│   ├── decrypted.txt
│   │
│   └── evidence/
│       ├── key-created.json
│       ├── key-baseline.json
│       ├── key-policy-baseline.json
│       ├── role-created.json
│       ├── iam-policy-baseline.json
│       ├── role-trust-baseline.json
│       ├── assumed-role.json
│       ├── app-identity.json
│       ├── baseline-encrypt.json
│       ├── policy-before-fault.json
│       ├── policy-after-fault.json
│       ├── fault-start.txt
│       ├── fault-encrypt.json
│       ├── fault-error.txt
│       ├── key-during-fault.json
│       ├── app-describe-during-fault.json
│       ├── app-identity-during-fault.json
│       ├── iam-investigation.json
│       ├── iam-simulation-fault.json
│       ├── key-policy-investigation.json
│       ├── cloudtrail-encrypt.json
│       ├── cloudtrail-policy-changes.json
│       ├── policy-restored.json
│       ├── iam-simulation-restored.json
│       ├── recovery-encrypt.json
│       ├── key-recovery-final.json
│       ├── key-deletion-scheduled.json
│       └── key-pending-deletion.json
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
    └── README.md
```

### Recommended Public GitHub Structure

```text
01-kms-key-accessdenied/
├── README.md
└── .gitignore
```

Generated IAM policies, environment variables, private evidence, and test plaintext are excluded from public Git by default.

The README contains the AWS CLI commands required to recreate the environment.

### Skills Demonstrated

- AWS Key Management Service.
- Customer-managed KMS keys.
- Symmetric encryption.
- KMS key IDs and ARNs.
- KMS aliases.
- KMS key policies.
- IAM identity-based policies.
- IAM execution roles.
- STS AssumeRole.
- Temporary AWS credentials.
- `kms:Encrypt`.
- `kms:Decrypt`.
- `kms:DescribeKey`.
- IAM implicit deny.
- IAM policy simulation.
- AWS CloudTrail.
- AWS CLI v2.
- Linux Bash.
- jq.
- Ciphertext handling.
- Controlled fault injection.
- Authorization troubleshooting.
- Root cause analysis.
- Least-privilege remediation.
- Cloud Security Engineering.
- Secure KMS cleanup.

### Lessons Learned

This lab demonstrates that AWS KMS authorization depends on more than the operational state of the cryptographic key.

We created a customer-managed symmetric KMS key, a dedicated IAM application role, and the required encryption permissions.

We first verified healthy encryption and decryption using ORD-1001.

Next, we removed the role's `kms:Encrypt` permission.

The KMS key remained enabled and its key policy remained unchanged.

However, the application could no longer encrypt new data.

We investigated the failure using AWS CLI, IAM policy inspection, IAM simulation, KMS metadata, key policy comparison, and available CloudTrail evidence.

We restored the missing IAM permission and verified successful encryption and decryption using ORD-1003.

### Final Outcome

| Item | Expected Result |
|---|---|
| Incident ID | INC-KMS-001 |
| Scenario | KMS Key AccessDenied |
| AWS Region | us-east-1 |
| Key Alias | alias/kms-lab01-app-key |
| Application Role | kms-lab01-app-role |
| IAM Policy | KMSLab01AppPolicy |
| Baseline Event | ORD-1001 |
| Baseline Result | Encryption and decryption verified |
| Fault Injection | Removed `kms:Encrypt` |
| Fault Event | ORD-1002 |
| Fault Result | AccessDenied |
| Root Cause | Missing IAM encryption permission |
| Remediation | Restore `kms:Encrypt` |
| Recovery Event | ORD-1003 |
| Recovery Result | Encryption and decryption verified |
| Audit | CloudTrail investigated |
| Security | Least-privilege IAM |
| Cleanup | IAM deleted, KMS deletion scheduled |
| Incident Status | Resolved upon verification |

### Final Conclusion

AWS KMS is an important component of cloud security architecture because it enables controlled use of cryptographic keys.

However, successful encryption and decryption depend on correct authorization.

A KMS key can remain enabled and operational while an application cannot use it because of a missing identity-based permission.

Cloud Engineers and Cloud Security Engineers must understand IAM role permissions, KMS key policies, temporary credentials, and the distinction between authentication and authorization.

**Key Takeaway:** When AWS KMS returns AccessDenied, verify the calling principal, requested operation, KMS key policy, IAM permissions, key state, and applicable restrictions before applying a least-privilege remediation.

---

## Official AWS Documentation

- [AWS KMS Developer Guide](https://docs.aws.amazon.com/kms/latest/developerguide/overview.html)
- [AWS KMS Key Policies](https://docs.aws.amazon.com/kms/latest/developerguide/key-policies.html)
- [Default Key Policy](https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-default.html)
- [AWS KMS IAM Policies](https://docs.aws.amazon.com/kms/latest/developerguide/iam-policies.html)
- [AWS KMS Access Control](https://docs.aws.amazon.com/kms/latest/developerguide/control-access.html)
- [AWS KMS Troubleshooting](https://docs.aws.amazon.com/kms/latest/developerguide/troubleshooting.html)
- [AWS KMS CloudTrail Logging](https://docs.aws.amazon.com/kms/latest/developerguide/logging-using-cloudtrail.html)
- [AWS CLI — CreateKey](https://docs.aws.amazon.com/cli/latest/reference/kms/create-key.html)
- [AWS CLI — DescribeKey](https://docs.aws.amazon.com/cli/latest/reference/kms/describe-key.html)
- [AWS CLI — Encrypt](https://docs.aws.amazon.com/cli/latest/reference/kms/encrypt.html)
- [AWS CLI — Decrypt](https://docs.aws.amazon.com/cli/latest/reference/kms/decrypt.html)
- [AWS CLI — GetKeyPolicy](https://docs.aws.amazon.com/cli/latest/reference/kms/get-key-policy.html)
- [AWS CLI — ScheduleKeyDeletion](https://docs.aws.amazon.com/cli/latest/reference/kms/schedule-key-deletion.html)
- [AWS KMS Pricing](https://aws.amazon.com/kms/pricing/)