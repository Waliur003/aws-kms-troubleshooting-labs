# Lab 08 — AWS KMS Grant Misconfiguration

**Production-Style AWS Cloud Engineering & Cloud Security Engineering Troubleshooting**

## Overview

This lab demonstrates how to investigate and resolve AWS Key Management Service (AWS KMS) authorization failures caused by incorrectly configured or revoked KMS grants.

AWS KMS grants provide a mechanism for delegating specific permissions on a KMS key to an AWS principal.

Organizations use grants to provide temporary or narrowly scoped cryptographic access without modifying IAM policies or KMS key policies for every application operation.

AWS services such as Amazon EBS also use KMS grants in their encryption workflows.

However, a KMS grant can exist without authorizing the application's intended operation.

A grant may contain incorrect permissions, reference the wrong principal, have an incompatible encryption-context constraint, or be revoked.

These situations can cause applications to receive `AccessDeniedException` even when the KMS key exists and remains enabled.

This lab simulates two production incidents.

**Incident 1 — Incorrect Encryption-Context Constraint**

An application uses a KMS grant that requires the encryption context:

`App=BillingService,Environment=Lab08`

However, the application sends:

`App=OrderService,Environment=Lab08`

Because the application request does not satisfy the grant's `EncryptionContextEquals` constraint, AWS KMS denies the operation.

**Incident 2 — Revoked KMS Grant**

An administrator revokes the working KMS grant during a security cleanup.

The application loses the ability to encrypt and decrypt data because its IAM role has no independent cryptographic permissions.

We create a dedicated customer-managed symmetric KMS key, configure an application IAM role, establish a healthy grant, and verify encryption and decryption.

Next, we deliberately inject both faults.

We investigate the failures using AWS CLI, `ListGrants`, grant constraints, IAM role inspection, KMS key metadata, CloudTrail, and saved troubleshooting evidence.

Finally, we recreate a correctly configured grant, verify encryption and decryption, and safely clean up the AWS resources.

**Primary Learning Outcome:** Understand how AWS KMS grants authorize cryptographic operations, how grant constraints affect authorization, and how to troubleshoot grant-related AccessDenied incidents.

---

## 01. Incident Metadata

| Item | Configuration |
|---|---|
| Incident ID | `INC-KMS-008` |
| Lab | 08 — KMS Grant Misconfiguration |
| Difficulty | Advanced |
| Incident Category | Grant Authorization Failure |
| Primary Service | AWS Key Management Service |
| Supporting Services | IAM, STS, CloudTrail |
| AWS Accounts | One |
| AWS Region | `us-east-1` |
| Operating System | WSL2 Ubuntu |
| Tools | AWS CLI v2, Bash, jq |
| KMS Key Type | Customer-managed symmetric |
| Key Specification | `SYMMETRIC_DEFAULT` |
| Key Usage | `ENCRYPT_DECRYPT` |
| KMS Alias | `alias/kms-lab08-grant-key` |
| Application Role | `kms-lab08-app-role` |
| STS Session | `KMSLab08Session` |
| Grant Operations | `Encrypt`, `Decrypt` |
| Grant Constraint | `EncryptionContextEquals` |
| Healthy Application Context | `App=OrderService,Environment=Lab08` |
| Incorrect Grant Context | `App=BillingService,Environment=Lab08` |
| Project Tag | `KMS-Troubleshooting-Lab08` |
| Baseline Event | `ORD-8001` |
| Fault 1 Event | `ORD-8002` |
| Fault 2 Event | `ORD-8003` |
| Recovery Event | `ORD-8004` |
| Expected Error | `AccessDeniedException` |
| Fault 1 Root Cause | Incorrect grant constraint |
| Fault 2 Root Cause | Revoked grant |
| Remediation | Create a correctly configured grant |
| Cleanup | Revoke remaining grants, delete IAM role, schedule key deletion |

### Incident Severity

**Simulated Severity:** SEV-2

### Potential Business Impact

- Application encryption requests fail.
- Existing encrypted data becomes inaccessible to affected principals.
- Background workloads may stop processing.
- Automated application deployments can fail.
- Encrypted storage workflows may be interrupted.
- Security teams may incorrectly assume the key policy is broken.
- Applications depending on grant-based authorization can experience outages.

### Expected Outcome

After recreating an authorized KMS grant with the correct operations, principal, and encryption-context constraints, encryption and decryption succeed again.

---

## 02. Learning Objectives

By completing this lab, we practice:

1. AWS KMS fundamentals.
2. Customer-managed symmetric KMS keys.
3. KMS grants.
4. Grant-based authorization.
5. Grantee principals.
6. Grant operations.
7. Grant IDs.
8. Grant tokens.
9. Grant names.
10. Grant constraints.
11. `EncryptionContextEquals`.
12. `EncryptionContextSubset`.
13. Encryption-context case sensitivity.
14. Grant eventual consistency.
15. KMS grant creation.
16. KMS grant revocation.
17. Grant retirement concepts.
18. IAM application roles.
19. AWS STS temporary credentials.
20. Grant-only cryptographic access.
21. `kms:CreateGrant`.
22. `kms:ListGrants`.
23. `kms:RevokeGrant`.
24. `kms:Encrypt`.
25. `kms:Decrypt`.
26. `AccessDeniedException` troubleshooting.
27. CloudTrail investigation.
28. Controlled fault injection.
29. Least-privilege remediation.
30. Secure resource cleanup.

---

## 03. Production Incident Scenario

### Business Context

An e-commerce company operates an application named `OrderService`.

The application encrypts sensitive business records using a customer-managed AWS KMS key.

Instead of granting permanent cryptographic permissions directly through the application's IAM policy, the security team authorizes the application using a KMS grant.

The grant permits:

```text
Encrypt
Decrypt
```

The grant also requires a specific encryption context:

```text
App=OrderService
Environment=Lab08
```

### Healthy Behavior

The application supplies the correct encryption context and successfully encrypts and decrypts records.

### Incident 1 — Incorrect Grant Constraint

A deployment replaces the healthy grant with one configured for another application.

```text
App=BillingService
Environment=Lab08
```

The application continues using the original `OrderService` context.

AWS KMS denies its cryptographic request.

### Incident 2 — Grant Revoked

A security administrator revokes the corrected grant.

The application loses its authorization source.

### Observable Symptoms

- KMS key remains enabled.
- Application IAM role remains available.
- Key policy remains unchanged.
- The requested KMS key ARN is correct.
- Encryption-context constraints do not match, or no usable grant remains.
- Cryptographic requests return AccessDenied.

### Troubleshooting Objective

Identify the grant authorization problem and restore access without unnecessarily granting broad permissions through IAM policies.

---

## 04. Healthy System Architecture

```text
                     AWS ACCOUNT
  +------------------------------------------------+
  |                                                |
  |                   OrderService                 |
  |                        |                       |
  |                        v                       |
  |                Application IAM Role            |
  |                        |                       |
  |                        v                       |
  |                 AWS KMS Request                |
  |                        |                       |
  |                        v                       |
  |                Customer-Managed Key            |
  |                        |                       |
  |                        v                       |
  |                    KMS Grant                   |
  |                        |                       |
  |            +-----------+-----------+           |
  |            |           |           |           |
  |            v           v           v           |
  |         Grantee    Operations   Constraints    |
  |         Correct     Allowed      Matched       |
  |            |           |           |           |
  |            +-----------+-----------+           |
  |                        |                       |
  |                        v                       |
  |                 Authorization                  |
  |                        |                       |
  |                        v                       |
  |                 Encrypt / Decrypt              |
  |                        |                       |
  |                        v                       |
  |                      Success                   |
  |                                                |
  +------------------------------------------------+
```

### Healthy Grant Configuration

| Component | Configuration |
|---|---|
| KMS key | Enabled |
| Grantee | Application IAM role |
| Operations | Encrypt, Decrypt |
| Constraint | EncryptionContextEquals |
| Application name | OrderService |
| Environment | Lab08 |
| Grant state | Active |
| Encryption | Successful |
| Decryption | Successful |

### Important

The application role does not need a separate IAM `kms:Encrypt` or `kms:Decrypt` allow policy when an effective grant authorizes those operations in this same-account environment.

---

## 05. Faulty Architecture — Incorrect Grant Constraint

```text
                  OrderService
                       |
                       v
               Application IAM Role
                       |
                       v
                 AWS KMS Encrypt
                       |
                       v
               Application Context
                 App=OrderService
                       |
                       v
                  KMS Grant
                       |
                       v
                 Grant Constraint
                 App=BillingService
                       |
                       X
                Context Does Not Match
                       |
                       v
                AccessDeniedException
```

### Failure Characteristics

| Component | Finding |
|---|---|
| KMS key | Enabled |
| IAM role | Correct |
| Grant | Exists |
| Grantee principal | Correct |
| Grant operations | Correct |
| Encryption context | Mismatch |
| Encrypt | Denied |
| Root cause | Incorrect grant constraint |

### Important

A KMS grant can exist and still fail to authorize a particular cryptographic request.

---

## 06. Faulty Architecture — Revoked Grant

```text
                  OrderService
                       |
                       v
               Application IAM Role
                       |
                       v
                  AWS KMS Key
                       |
                       v
                Grant Lookup
                       |
                       v
                Grant Revoked
                       |
                       X
               No Applicable Grant
                       |
                       v
                AccessDeniedException
```

### Failure Characteristics

| Component | Finding |
|---|---|
| KMS key | Enabled |
| Application role | Exists |
| Encryption context | Correct |
| KMS key policy | Unchanged |
| Direct IAM cryptographic permission | Absent |
| Working grant | Revoked |
| Encrypt | Denied |
| Decrypt | Denied |

### Important

Revoking a grant removes the permissions provided by that grant after the revocation becomes effective.

Other independent authorization paths, if present, may still allow operations.

---

## 07. Understanding AWS KMS Grants

A KMS grant delegates specific KMS operations to an AWS principal.

Grants are associated with individual KMS keys.

They can authorize cryptographic operations without requiring administrators to modify the application's IAM policy for each permission change.

### Important Grant Components

| Component | Description |
|---|---|
| KMS key | Resource protected by the grant |
| GranteePrincipal | Principal receiving the permissions |
| Operations | KMS operations the grant allows |
| Constraints | Conditions applied to supported operations |
| GrantId | Identifier assigned to the grant |
| GrantToken | Token for immediate use of newly created grants |
| Name | Optional name for identifying the grant |

### Grant Example

```json
{
  "GranteePrincipal": "arn:aws:iam::ACCOUNT_ID:role/kms-lab08-app-role",
  "Operations": [
    "Encrypt",
    "Decrypt"
  ],
  "Constraints": {
    "EncryptionContextEquals": {
      "App": "OrderService",
      "Environment": "Lab08"
    }
  }
}
```

The example represents selected grant fields.

### Grants vs. IAM Policies

| Feature | KMS Grant | IAM Policy |
|---|---|---|
| Authorization mechanism | KMS-specific delegation | Identity-based permissions |
| Scope | A particular KMS key | Supported AWS resources |
| Operations | Supported KMS grant operations | IAM-supported actions |
| Constraints | Grant constraints | IAM conditions |
| Temporary delegation | Common use case | Possible |
| Explicit deny | Not supported | Supported |
| Removal | Revoke or retire grant | Change or remove policy |

### Security Lesson

KMS grants add another authorization mechanism that must be included in production troubleshooting.

---

## 08. Understanding Encryption-Context Constraints

An encryption context is a set of nonsecret key-value pairs used as additional authenticated data for supported symmetric KMS cryptographic operations.

Example:

```text
App=OrderService
Environment=Lab08
```

### EncryptionContextEquals

Requires the request encryption context to contain exactly the same pairs as the constraint.

Example:

```json
{
  "EncryptionContextEquals": {
    "App": "OrderService",
    "Environment": "Lab08"
  }
}
```

A request with additional context pairs does not satisfy `EncryptionContextEquals`.

### EncryptionContextSubset

Requires the request to include all context pairs defined in the constraint.

Additional pairs are permitted.

Example:

```json
{
  "EncryptionContextSubset": {
    "App": "OrderService"
  }
}
```

The following request satisfies that subset:

```text
App=OrderService
Environment=Lab08
```

### Comparison

| Feature | EncryptionContextEquals | EncryptionContextSubset |
|---|---|---|
| Exact pair set required | Yes | No |
| Additional context pairs | Not allowed | Allowed |
| Case-sensitive | Yes | Yes |
| Supported for symmetric cryptographic operations | Yes | Yes |

### Important Distinction

Grant authorization constraints and cryptographic encryption-context validation are related but different.

For decryption, the supplied encryption context must match the context originally used for encryption.

### Security Rule

Never include passwords, secret tokens, or confidential information in an encryption context.

Encryption-context values can appear in plaintext in audit records.

---

## 09. Understanding Grant Tokens and Eventual Consistency

AWS KMS grant changes are eventually consistent.

This means newly created grants may not become immediately effective throughout AWS KMS.

Similarly, revocation may take a short period to propagate.

### Grant Creation

```text
CreateGrant
     |
     v
GrantId + GrantToken
     |
     v
Grant Propagation
     |
     v
Permissions Available
```

### Grant Token

The grant token can be included in a cryptographic request so the grantee can use a newly created grant immediately.

Example:

```bash
aws kms encrypt \
  --key-id KEY_ARN \
  --plaintext fileb://plaintext.txt \
  --encryption-context App=OrderService,Environment=Lab08 \
  --grant-tokens "$GRANT_TOKEN" \
  --cli-binary-format raw-in-base64-out
```

### Important Facts

- CreateGrant returns a grant ID and grant token.
- A grant token permits immediate use of a new grant.
- A grant token does not override the grant's constraints.
- A grant token does not override an applicable explicit deny.
- Once a grant propagates, it can normally be used without its token.
- Grant revocation does not necessarily become effective instantly.

### Production Lesson

Distinguish eventual-consistency delays from permanent grant misconfiguration.

---

## 10. Prerequisites and Safety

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
kms:CreateGrant
kms:ListGrants
kms:RevokeGrant
kms:Encrypt
kms:Decrypt
kms:ListResourceTags
kms:DeleteAlias
kms:ScheduleKeyDeletion

iam:CreateRole
iam:GetRole
iam:ListRolePolicies
iam:ListAttachedRolePolicies
iam:ListRoleTags
iam:DeleteRole

cloudtrail:LookupEvents
```

These are relevant API actions rather than a complete administrator policy.

### Safety Requirements

1. Use a dedicated sandbox account.
2. Create a disposable customer-managed KMS key.
3. Never revoke production grants.
4. Never change unrelated grants.
5. Use fabricated plaintext.
6. Keep temporary credentials private.
7. Preserve the original KMS key policy.
8. Do not broaden IAM permissions to bypass the grant.
9. Verify grant IDs before revocation.
10. Confirm resource ownership before cleanup.

### Cost Considerations

Customer-managed KMS keys and cryptographic API requests can incur charges.

The lab uses only small local files.

---

## 11. Prepare WSL2 Ubuntu

### Step 1 — Open Repository

```bash
cd ~/aws-kms-troubleshooting-labs
```

### Step 2 — Create Lab Directory

```bash
mkdir -p 08-kms-grant-misconfiguration

cd 08-kms-grant-misconfiguration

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

### Step 8 — Configure Resource Names

```bash
export PROJECT_TAG="KMS-Troubleshooting-Lab08"

export KEY_ALIAS="alias/kms-lab08-grant-key"

export ROLE_NAME="kms-lab08-app-role"

export ROLE_ARN="arn:aws:iam::${ACCOUNT_ID}:role/${ROLE_NAME}"

export HEALTHY_CONTEXT="App=OrderService,Environment=Lab08"

export WRONG_CONTEXT="App=BillingService,Environment=Lab08"
```

### Step 9 — Verify Variables

```bash
echo "Account: $ACCOUNT_ID"

echo "Region: $AWS_REGION"

echo "Role: $ROLE_ARN"

echo "Alias: $KEY_ALIAS"
```

### Step 10 — Create .gitignore

```bash
cat > .gitignore <<'EOF'
# Private troubleshooting evidence
evidence/

# Generated configuration
role-trust.json
grant-healthy-constraints.json
grant-wrong-constraints.json
lab08-resources.env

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

---

## 12. Verify Existing Resources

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

In a fresh sandbox, both resources should be absent.

If either resource exists, verify ownership before continuing.

Never overwrite unrelated resources.

---

## 13. Create Customer-Managed KMS Key

### Step 1 — Create Symmetric KMS Key

```bash
aws kms create-key \
  --description "Lab 08 - KMS Grant Misconfiguration" \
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

### Step 6 — Retrieve Key Metadata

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
  and .KeyMetadata.KeySpec == "SYMMETRIC_DEFAULT"
  and .KeyMetadata.KeyUsage == "ENCRYPT_DECRYPT"
' evidence/key-baseline.json
```

Expected:

```text
true
```

### Step 8 — Preserve Original Key Policy

```bash
aws kms get-key-policy \
  --key-id "$KEY_ID" \
  --policy-name default \
  --query Policy \
  --output text \
  --region "$AWS_REGION" \
  > evidence/key-policy-baseline.json
```

### Important

This lab does not modify the KMS key policy.

The permission failures will be isolated to KMS grant configuration and lifecycle changes.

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

This is a simplified same-account sandbox trust relationship.

The setup identity must also have permission to assume the role.

### Step 2 — Create IAM Role

```bash
aws iam create-role \
  --role-name "$ROLE_NAME" \
  --assume-role-policy-document file://role-trust.json \
  --tags "Key=Project,Value=$PROJECT_TAG" \
  > evidence/role-created.json
```

### Step 3 — Retrieve Role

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

### Step 5 — Verify No Inline Policies

```bash
aws iam list-role-policies \
  --role-name "$ROLE_NAME" \
  > evidence/role-inline-policies.json
```

### Step 6 — Verify No Attached Policies

```bash
aws iam list-attached-role-policies \
  --role-name "$ROLE_NAME" \
  > evidence/role-attached-policies.json
```

### Step 7 — Inspect Results

```bash
jq . evidence/role-inline-policies.json

jq . evidence/role-attached-policies.json
```

Expected:

```json
{
  "PolicyNames": []
}
```

and:

```json
{
  "AttachedPolicies": []
}
```

### Important

Do not attach IAM permissions allowing `kms:Encrypt` or `kms:Decrypt`.

The application will depend on its KMS grants.

---

## 15. Assume Application Role and Verify Pre-Grant Denial

### Step 1 — Assume Application Role

```bash
aws sts assume-role \
  --role-arn "$ROLE_ARN" \
  --role-session-name KMSLab08Session \
  --duration-seconds 3600 \
  > evidence/assumed-role.json
```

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

```bash
jq -r '.Arn' \
  evidence/application-identity.json
```

Expected format:

```text
arn:aws:sts::ACCOUNT_ID:assumed-role/kms-lab08-app-role/KMSLab08Session
```

### Step 4 — Create Pre-Grant Test Plaintext

```bash
printf '%s' "Pre-grant authorization test" > plaintext.txt
```

### Step 5 — Attempt Encryption Without Grant

```bash
app_aws kms encrypt \
  --key-id "$KEY_ARN" \
  --plaintext fileb://plaintext.txt \
  --encryption-context "$HEALTHY_CONTEXT" \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  > evidence/pre-grant-response.json \
  2> evidence/pre-grant-error.txt
```

### Step 6 — Inspect Failure

```bash
cat evidence/pre-grant-error.txt
```

Expected error classification:

```text
AccessDeniedException
```

### Step 7 — Verify Failure

```bash
grep -q "AccessDenied" \
  evidence/pre-grant-error.txt \
  && echo "PRE-GRANT DENIAL VERIFIED"
```

### Result

The application does not have effective cryptographic authorization before its KMS grant is created.

---

## 16. Create Healthy KMS Grant

### Step 1 — Generate Grant Constraint

```bash
jq -n '{
  EncryptionContextEquals: {
    App: "OrderService",
    Environment: "Lab08"
  }
}' > grant-healthy-constraints.json
```

### Step 2 — Create Healthy Grant

```bash
aws kms create-grant \
  --key-id "$KEY_ARN" \
  --grantee-principal "$ROLE_ARN" \
  --operations Encrypt Decrypt \
  --constraints file://grant-healthy-constraints.json \
  --name "KMSLab08HealthyGrant" \
  --region "$AWS_REGION" \
  > evidence/grant-healthy-created.json
```

### Step 3 — Extract Grant ID

```bash
export HEALTHY_GRANT_ID=$(jq -r \
  '.GrantId' \
  evidence/grant-healthy-created.json)
```

### Step 4 — Extract Grant Token

```bash
export HEALTHY_GRANT_TOKEN=$(jq -r \
  '.GrantToken' \
  evidence/grant-healthy-created.json)
```

### Step 5 — Verify Grant ID

```bash
echo "$HEALTHY_GRANT_ID"
```

Do not publish the grant token.

### Step 6 — List Grants

```bash
aws kms list-grants \
  --key-id "$KEY_ARN" \
  --region "$AWS_REGION" \
  > evidence/grants-healthy.json
```

### Step 7 — Inspect Healthy Grant

```bash
jq --arg id "$HEALTHY_GRANT_ID" '
  .Grants[]
  | select(.GrantId == $id)
  | {
      GrantId,
      Name,
      GranteePrincipal,
      Operations,
      Constraints
    }
' evidence/grants-healthy.json
```

Expected after propagation:

```text
GranteePrincipal = Application IAM role

Operations = Encrypt, Decrypt

EncryptionContextEquals:
App = OrderService
Environment = Lab08
```

### Important Propagation Note

A newly created grant may not immediately appear in every KMS read or authorization result.

Use the returned grant token for immediate cryptographic testing.

### Result

The dedicated application IAM role now has grant-based authorization for encryption and decryption requests that satisfy the configured context.

---

## 17. Establish Healthy Baseline — ORD-8001

### Step 1 — Create Baseline Plaintext

```bash
cat > plaintext.txt <<'EOF'
Order ID: ORD-8001
Application: OrderService
Environment: Lab08
Status: BASELINE
EOF
```

### Step 2 — Preserve Original Plaintext

```bash
cp plaintext.txt baseline-plaintext.txt
```

### Step 3 — Encrypt Using the Healthy Grant

```bash
app_aws kms encrypt \
  --key-id "$KEY_ARN" \
  --plaintext fileb://plaintext.txt \
  --encryption-context "$HEALTHY_CONTEXT" \
  --grant-tokens "$HEALTHY_GRANT_TOKEN" \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  > evidence/baseline-encrypt.json
```

### Step 4 — Verify Encryption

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

### Step 6 — Decrypt Using the Grant

```bash
app_aws kms decrypt \
  --ciphertext-blob fileb://ciphertext.bin \
  --key-id "$KEY_ARN" \
  --encryption-context "$HEALTHY_CONTEXT" \
  --grant-tokens "$HEALTHY_GRANT_TOKEN" \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  --query Plaintext \
  --output text |
base64 --decode > decrypted.txt
```

### Step 7 — Verify Plaintext

```bash
cmp -s baseline-plaintext.txt decrypted.txt \
  && echo "GRANT BASELINE PASSED"
```

Expected:

```text
GRANT BASELINE PASSED
```

### Step 8 — Preserve Ciphertext Checksum

```bash
sha256sum ciphertext.bin \
  > evidence/ciphertext.sha256
```

### Baseline Verification Matrix

| Component | Expected Result |
|---|---|
| KMS key | Enabled |
| Application IAM role | Correct |
| Direct IAM Encrypt/Decrypt allow | Absent |
| Healthy grant | Created |
| Grantee principal | Correct |
| Grant operations | Encrypt and Decrypt |
| Constraint | Matching |
| Grant token | Valid |
| Encrypt | Successful |
| Decrypt | Successful |
| Plaintext comparison | Matched |

**Do not inject the first fault until both encryption and decryption succeed.**

---

## 18. Fault Injection 1 — Incorrect Grant Constraint

### Production Scenario

A deployment replaces a healthy KMS grant with one containing an incorrect application name.

Original constraint:

```text
App=OrderService
Environment=Lab08
```

Faulty constraint:

```text
App=BillingService
Environment=Lab08
```

### Step 1 — Revoke Healthy Grant

```bash
aws kms revoke-grant \
  --key-id "$KEY_ARN" \
  --grant-id "$HEALTHY_GRANT_ID" \
  --region "$AWS_REGION"
```

### Step 2 — Verify Revocation Propagates

```bash
aws kms list-grants \
  --key-id "$KEY_ARN" \
  --region "$AWS_REGION" \
  > evidence/grants-after-healthy-revoke.json
```

```bash
jq -e \
  --arg id "$HEALTHY_GRANT_ID" '
  [.Grants[] | select(.GrantId == $id)]
  | length == 0
' evidence/grants-after-healthy-revoke.json
```

Expected after propagation:

```text
true
```

If the grant is still visible, repeat the lookup after the change propagates.

### Step 3 — Generate Incorrect Constraint

```bash
jq -n '{
  EncryptionContextEquals: {
    App: "BillingService",
    Environment: "Lab08"
  }
}' > grant-wrong-constraints.json
```

### Step 4 — Create Faulty Grant

```bash
aws kms create-grant \
  --key-id "$KEY_ARN" \
  --grantee-principal "$ROLE_ARN" \
  --operations Encrypt Decrypt \
  --constraints file://grant-wrong-constraints.json \
  --name "KMSLab08WrongContextGrant" \
  --region "$AWS_REGION" \
  > evidence/grant-wrong-created.json
```

### Step 5 — Extract Grant ID and Token

```bash
export WRONG_GRANT_ID=$(jq -r \
  '.GrantId' \
  evidence/grant-wrong-created.json)

export WRONG_GRANT_TOKEN=$(jq -r \
  '.GrantToken' \
  evidence/grant-wrong-created.json)
```

### Step 6 — Inspect Active Grants

```bash
aws kms list-grants \
  --key-id "$KEY_ARN" \
  --region "$AWS_REGION" \
  > evidence/grants-wrong-context.json
```

### Step 7 — Inspect Incorrect Constraint

```bash
jq --arg id "$WRONG_GRANT_ID" '
  .Grants[]
  | select(.GrantId == $id)
  | {
      GranteePrincipal,
      Operations,
      Constraints
    }
' evidence/grants-wrong-context.json
```

Expected after propagation:

```text
App = BillingService
Environment = Lab08
```

### Fault Result

The grant exists but its constraint does not match the intended application's encryption context.

---

## 19. Reproduce Constraint Failure — ORD-8002

### Step 1 — Create Incident Plaintext

```bash
cat > plaintext.txt <<'EOF'
Order ID: ORD-8002
Application: OrderService
Environment: Lab08
Status: WRONG_GRANT_CONSTRAINT
EOF
```

### Step 2 — Record Incident Timestamp

```bash
date -u '+%Y-%m-%dT%H:%M:%SZ' \
  > evidence/fault-context-start.txt
```

### Step 3 — Attempt Encryption

```bash
app_aws kms encrypt \
  --key-id "$KEY_ARN" \
  --plaintext fileb://plaintext.txt \
  --encryption-context "$HEALTHY_CONTEXT" \
  --grant-tokens "$WRONG_GRANT_TOKEN" \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  > evidence/fault-context-response.json \
  2> evidence/fault-context-error.txt
```

### Step 4 — Inspect Error

```bash
cat evidence/fault-context-error.txt
```

Expected classification:

```text
AccessDeniedException
```

### Step 5 — Verify Failure

```bash
grep -q "AccessDenied" \
  evidence/fault-context-error.txt \
  && echo "GRANT CONSTRAINT FAILURE REPRODUCED"
```

### Step 6 — Compare Contexts

```bash
echo "Application Context: $HEALTHY_CONTEXT"

echo "Faulty Grant Context: $WRONG_CONTEXT"
```

### Why the Operation Failed

```text
Application Context
    App=OrderService
         |
         v
Grant Constraint
    App=BillingService
         |
         X
No Matching Grant Authorization
         |
         v
AccessDeniedException
```

### Important

The grant token cannot override an incorrect encryption-context constraint.

The problem is grant authorization, not ciphertext corruption.

---

## 20. Investigate the Incorrect Grant Constraint

### Step 1 — Retrieve Grant Details

```bash
aws kms list-grants \
  --key-id "$KEY_ARN" \
  --region "$AWS_REGION" \
  > evidence/grant-investigation.json
```

### Step 2 — Inspect Faulty Grant

```bash
jq --arg id "$WRONG_GRANT_ID" '
  .Grants[]
  | select(.GrantId == $id)
  | {
      GrantId,
      GranteePrincipal,
      Operations,
      Constraints
    }
' evidence/grant-investigation.json
```

### Step 3 — Verify Grantee Principal

```bash
jq -e \
  --arg id "$WRONG_GRANT_ID" \
  --arg role "$ROLE_ARN" '
  any(.Grants[];
    .GrantId == $id
    and .GranteePrincipal == $role
  )
' evidence/grant-investigation.json
```

Expected:

```text
true
```

### Step 4 — Verify Operations

```bash
jq -e \
  --arg id "$WRONG_GRANT_ID" '
  any(.Grants[];
    .GrantId == $id
    and (.Operations | index("Encrypt"))
    and (.Operations | index("Decrypt"))
  )
' evidence/grant-investigation.json
```

Expected:

```text
true
```

### Step 5 — Verify Constraint Mismatch

```bash
jq -e \
  --arg id "$WRONG_GRANT_ID" '
  any(.Grants[];
    .GrantId == $id
    and .Constraints.EncryptionContextEquals.App == "BillingService"
    and .Constraints.EncryptionContextEquals.Environment == "Lab08"
  )
' evidence/grant-investigation.json
```

Expected:

```text
true
```

### Step 6 — Verify KMS Key State

```bash
aws kms describe-key \
  --key-id "$KEY_ARN" \
  --region "$AWS_REGION" \
  > evidence/key-during-context-fault.json
```

```bash
jq -r '.KeyMetadata.KeyState' \
  evidence/key-during-context-fault.json
```

Expected:

```text
Enabled
```

### Investigation Matrix

| Component | Finding |
|---|---|
| KMS key | Enabled |
| IAM role | Correct |
| Grant | Exists |
| Grantee principal | Correct |
| Grant operations | Correct |
| Application context | OrderService |
| Grant context | BillingService |
| Encrypt | AccessDenied |
| Root cause | Incorrect constraint |

### Root Cause

The grant authorizes the correct principal and operations but does not authorize requests containing the application's actual encryption context.

---

## 21. Remediate Incorrect Grant Constraint

### Important

An existing KMS grant cannot be edited in place.

To change the constraint, create a replacement grant and revoke the incorrect grant.

### Step 1 — Revoke Incorrect Grant

```bash
aws kms revoke-grant \
  --key-id "$KEY_ARN" \
  --grant-id "$WRONG_GRANT_ID" \
  --region "$AWS_REGION"
```

### Step 2 — Create Corrected Grant

```bash
aws kms create-grant \
  --key-id "$KEY_ARN" \
  --grantee-principal "$ROLE_ARN" \
  --operations Encrypt Decrypt \
  --constraints file://grant-healthy-constraints.json \
  --name "KMSLab08CorrectedGrant" \
  --region "$AWS_REGION" \
  > evidence/grant-corrected-created.json
```

### Step 3 — Extract Grant ID

```bash
export CORRECTED_GRANT_ID=$(jq -r \
  '.GrantId' \
  evidence/grant-corrected-created.json)
```

### Step 4 — Extract Grant Token

```bash
export CORRECTED_GRANT_TOKEN=$(jq -r \
  '.GrantToken' \
  evidence/grant-corrected-created.json)
```

### Step 5 — Retry Encryption

```bash
app_aws kms encrypt \
  --key-id "$KEY_ARN" \
  --plaintext fileb://plaintext.txt \
  --encryption-context "$HEALTHY_CONTEXT" \
  --grant-tokens "$CORRECTED_GRANT_TOKEN" \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  > evidence/context-recovery-encrypt.json
```

### Step 6 — Verify Success

```bash
jq -e \
  --arg key "$KEY_ARN" '
  .KeyId == $key
  and .CiphertextBlob != null
' evidence/context-recovery-encrypt.json
```

Expected:

```text
true
```

### Remediation Result

The corrected grant permits the application's cryptographic request because the encryption context matches the configured constraint.

**Incident 1 resolved.**

---

## 22. Fault Injection 2 — Revoke Working Grant

### Production Scenario

A security administrator revokes the corrected grant during a maintenance operation.

The application still uses the correct KMS key and encryption context but no longer has a valid grant-based authorization path.

### Step 1 — Record Incident Timestamp

```bash
date -u '+%Y-%m-%dT%H:%M:%SZ' \
  > evidence/fault-revoked-start.txt
```

### Step 2 — Revoke Corrected Grant

```bash
aws kms revoke-grant \
  --key-id "$KEY_ARN" \
  --grant-id "$CORRECTED_GRANT_ID" \
  --region "$AWS_REGION"
```

### Step 3 — List Remaining Grants

```bash
aws kms list-grants \
  --key-id "$KEY_ARN" \
  --region "$AWS_REGION" \
  > evidence/grants-after-revoke.json
```

### Step 4 — Verify Grant Is Absent

```bash
jq -e \
  --arg id "$CORRECTED_GRANT_ID" '
  [.Grants[] | select(.GrantId == $id)]
  | length == 0
' evidence/grants-after-revoke.json
```

Expected after propagation:

```text
true
```

### Step 5 — Verify No Other Matching Grant Exists

```bash
jq --arg role "$ROLE_ARN" '
  .Grants[]
  | select(.GranteePrincipal == $role)
  | {
      GrantId,
      Name,
      Operations,
      Constraints
    }
' evidence/grants-after-revoke.json
```

Expected: no active grant authorizing this application's Encrypt/Decrypt requests.

### Important

Grant revocation is eventually consistent.

If a grant is still visible, or a cryptographic request remains authorized briefly after revocation, repeat the verification after propagation.

Do not revoke unrelated grants.

---

## 23. Reproduce and Investigate Revoked-Grant Failure — ORD-8003

### Step 1 — Create Incident Plaintext

```bash
cat > plaintext.txt <<'EOF'
Order ID: ORD-8003
Application: OrderService
Environment: Lab08
Status: GRANT_REVOKED
EOF
```

### Step 2 — Attempt Encryption Without Grant Token

```bash
app_aws kms encrypt \
  --key-id "$KEY_ARN" \
  --plaintext fileb://plaintext.txt \
  --encryption-context "$HEALTHY_CONTEXT" \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  > evidence/fault-revoked-encrypt.json \
  2> evidence/fault-revoked-encrypt-error.txt
```

### Step 3 — Inspect Error

```bash
cat evidence/fault-revoked-encrypt-error.txt
```

Expected classification:

```text
AccessDeniedException
```

### Step 4 — Verify Original Ciphertext Integrity

```bash
sha256sum -c evidence/ciphertext.sha256
```

Expected:

```text
ciphertext.bin: OK
```

### Step 5 — Attempt Original Ciphertext Decryption

```bash
app_aws kms decrypt \
  --ciphertext-blob fileb://ciphertext.bin \
  --key-id "$KEY_ARN" \
  --encryption-context "$HEALTHY_CONTEXT" \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  > evidence/fault-revoked-decrypt.json \
  2> evidence/fault-revoked-decrypt-error.txt
```

### Step 6 — Inspect Error

```bash
cat evidence/fault-revoked-decrypt-error.txt
```

Expected:

```text
AccessDeniedException
```

### Step 7 — Verify Application Identity

```bash
app_aws sts get-caller-identity \
  > evidence/revoked-app-identity.json
```

### Step 8 — Verify Key State

```bash
aws kms describe-key \
  --key-id "$KEY_ARN" \
  --region "$AWS_REGION" \
  > evidence/revoked-key-state.json
```

```bash
jq -r '.KeyMetadata.KeyState' \
  evidence/revoked-key-state.json
```

Expected:

```text
Enabled
```

### Step 9 — Inspect Remaining Grants

```bash
aws kms list-grants \
  --key-id "$KEY_ARN" \
  --region "$AWS_REGION" \
  > evidence/revoked-grant-investigation.json
```

### Step 10 — Inspect Application's IAM Policies

```bash
aws iam list-role-policies \
  --role-name "$ROLE_NAME"
```

```bash
aws iam list-attached-role-policies \
  --role-name "$ROLE_NAME"
```

Expected: no direct IAM cryptographic permissions.

### Investigation Matrix

| Component | Finding |
|---|---|
| KMS key | Enabled |
| IAM role | Exists |
| KMS key policy | Unchanged |
| Encryption context | Correct |
| Active matching grant | Absent |
| Direct cryptographic IAM allow | Absent |
| Encrypt | AccessDenied |
| Decrypt | AccessDenied |
| Root cause | Revoked KMS grant |

### Root Cause

The application lost its grant-based authorization when the working grant was revoked.

---

## 24. Remediation and Final Recovery — ORD-8004

### Step 1 — Create Recovery Grant

```bash
aws kms create-grant \
  --key-id "$KEY_ARN" \
  --grantee-principal "$ROLE_ARN" \
  --operations Encrypt Decrypt \
  --constraints file://grant-healthy-constraints.json \
  --name "KMSLab08RecoveryGrant" \
  --region "$AWS_REGION" \
  > evidence/grant-recovery-created.json
```

### Step 2 — Extract Grant ID

```bash
export RECOVERY_GRANT_ID=$(jq -r \
  '.GrantId' \
  evidence/grant-recovery-created.json)
```

### Step 3 — Extract Grant Token

```bash
export RECOVERY_GRANT_TOKEN=$(jq -r \
  '.GrantToken' \
  evidence/grant-recovery-created.json)
```

### Step 4 — Inspect Recovery Grant

```bash
aws kms list-grants \
  --key-id "$KEY_ARN" \
  --region "$AWS_REGION" \
  > evidence/grants-recovery.json
```

### Step 5 — Create Recovery Plaintext

```bash
cat > plaintext.txt <<'EOF'
Order ID: ORD-8004
Application: OrderService
Environment: Lab08
Status: RECOVERY
EOF
```

### Step 6 — Encrypt Using Recovery Grant

```bash
app_aws kms encrypt \
  --key-id "$KEY_ARN" \
  --plaintext fileb://plaintext.txt \
  --encryption-context "$HEALTHY_CONTEXT" \
  --grant-tokens "$RECOVERY_GRANT_TOKEN" \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  > evidence/recovery-encrypt.json
```

### Step 7 — Verify Encryption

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

### Step 8 — Decode Ciphertext

```bash
jq -r '.CiphertextBlob' \
  evidence/recovery-encrypt.json |
base64 --decode > ciphertext.bin
```

### Step 9 — Decrypt Using Recovery Grant

```bash
app_aws kms decrypt \
  --ciphertext-blob fileb://ciphertext.bin \
  --key-id "$KEY_ARN" \
  --encryption-context "$HEALTHY_CONTEXT" \
  --grant-tokens "$RECOVERY_GRANT_TOKEN" \
  --cli-binary-format raw-in-base64-out \
  --region "$AWS_REGION" \
  --query Plaintext \
  --output text |
base64 --decode > decrypted.txt
```

### Step 10 — Verify Plaintext

```bash
cmp -s plaintext.txt decrypted.txt \
  && echo "GRANT RECOVERY SUCCESSFUL"
```

Expected:

```text
GRANT RECOVERY SUCCESSFUL
```

### Step 11 — Save Recovery Timestamp

```bash
date -u '+%Y-%m-%dT%H:%M:%SZ' \
  > evidence/recovery-completed.txt
```

### Final Verification Matrix

| Component | Baseline | Fault 1 | Fault 2 | Recovery |
|---|---|---|---|---|
| KMS key | Enabled | Enabled | Enabled | Enabled |
| Application role | Correct | Correct | Correct | Correct |
| Grant | Healthy | Wrong constraint | Revoked | Healthy |
| Operations | Encrypt/Decrypt | Encrypt/Decrypt | Unavailable | Encrypt/Decrypt |
| Context | Matches | Mismatch | Matches | Matches |
| Encryption | Success | AccessDenied | AccessDenied | Success |
| Decryption | Success | Not tested | AccessDenied | Success |
| IAM cryptographic allow | Absent | Absent | Absent | Absent |

### Recovery Conclusion

The application regains cryptographic access through a correctly configured KMS grant without requiring a new broad IAM cryptographic policy.

---

## 25. CloudTrail Investigation and Evidence Collection

### Step 1 — Query CreateGrant Events

```bash
aws cloudtrail lookup-events \
  --lookup-attributes \
    AttributeKey=EventName,AttributeValue=CreateGrant \
  --max-results 50 \
  --region "$AWS_REGION" \
  > evidence/cloudtrail-create-grant.json
```

### Step 2 — Query RevokeGrant Events

```bash
aws cloudtrail lookup-events \
  --lookup-attributes \
    AttributeKey=EventName,AttributeValue=RevokeGrant \
  --max-results 50 \
  --region "$AWS_REGION" \
  > evidence/cloudtrail-revoke-grant.json
```

### Step 3 — Query Encrypt Events

```bash
aws cloudtrail lookup-events \
  --lookup-attributes \
    AttributeKey=EventName,AttributeValue=Encrypt \
  --max-results 50 \
  --region "$AWS_REGION" \
  > evidence/cloudtrail-encrypt.json
```

### Step 4 — Query Decrypt Events

```bash
aws cloudtrail lookup-events \
  --lookup-attributes \
    AttributeKey=EventName,AttributeValue=Decrypt \
  --max-results 50 \
  --region "$AWS_REGION" \
  > evidence/cloudtrail-decrypt.json
```

### Step 5 — Inspect Relevant Events

```bash
for FILE in \
  evidence/cloudtrail-create-grant.json \
  evidence/cloudtrail-revoke-grant.json \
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

### Important Event Fields

| Field | Purpose |
|---|---|
| `eventTime` | API operation time |
| `eventName` | CreateGrant, RevokeGrant, Encrypt, Decrypt |
| `errorCode` | Failure classification |
| `errorMessage` | Available failure details |
| `userIdentity` | Calling principal |
| `requestParameters` | Request information, including available context |

### CloudTrail Limitations

- Events may be delayed.
- Event history is Region-specific.
- KMS events may be excluded from configured logging.
- Not every failed request necessarily generates the expected audit record.
- Grant tokens are not recoverable from CloudTrail.
- Correlate event timestamps with saved IAM and KMS evidence.

### Incident Timeline

```text
Application Has No Grant
          |
          v
Initial AccessDenied
          |
          v
Healthy Grant Created
          |
          v
Encryption / Decryption Success
          |
          v
Healthy Grant Revoked
          |
          v
Wrong-Context Grant Created
          |
          v
AccessDenied
          |
          v
Corrected Grant Created
          |
          v
Encryption Success
          |
          v
Corrected Grant Revoked
          |
          v
AccessDenied
          |
          v
Recovery Grant Created
          |
          v
Encryption / Decryption Success
```

### Evidence Matrix

| Evidence File | Purpose |
|---|---|
| `key-created.json` | KMS key identity |
| `key-baseline.json` | Healthy key metadata |
| `key-policy-baseline.json` | Original key policy |
| `role-created.json` | IAM role creation |
| `role-baseline.json` | Application role identity |
| `application-identity.json` | Assumed-role identity |
| `pre-grant-error.txt` | Initial denial |
| `grant-healthy-created.json` | Healthy grant creation |
| `grants-healthy.json` | Healthy grant listing |
| `baseline-encrypt.json` | Successful encryption |
| `ciphertext.sha256` | Ciphertext integrity |
| `grant-wrong-created.json` | Misconfigured grant |
| `fault-context-error.txt` | Constraint failure |
| `grant-investigation.json` | Grant permissions and constraints |
| `grant-corrected-created.json` | Corrected grant |
| `context-recovery-encrypt.json` | First remediation |
| `grants-after-revoke.json` | Revocation investigation |
| `fault-revoked-encrypt-error.txt` | Encrypt denial |
| `fault-revoked-decrypt-error.txt` | Decrypt denial |
| `grant-recovery-created.json` | Recovery grant |
| `recovery-encrypt.json` | Successful recovery |
| `cloudtrail-create-grant.json` | Grant creation audit |
| `cloudtrail-revoke-grant.json` | Grant revocation audit |

---

## 26. Root Cause Analysis — Five Whys

### Incident 1 — Incorrect Grant Constraint

**Why 1 — Why did the application receive AccessDenied?**

The cryptographic request did not satisfy the active grant's encryption-context constraint.

**Why 2 — Why did the constraint not match?**

The grant specified `BillingService`, while the application supplied `OrderService`.

**Why 3 — Why was the wrong value configured?**

The controlled deployment created a grant with an incorrect application identifier.

**Why 4 — Why didn't the IAM role provide access independently?**

The role was deliberately configured without separate cryptographic IAM permissions.

**Why 5 — How can it be prevented?**

Validate encryption-context constraints, use reviewed configuration, and perform application encryption smoke tests.

### Incident 2 — Revoked Grant

**Why 1 — Why did encryption and decryption fail?**

The application had no active matching KMS grant.

**Why 2 — Why was the grant missing?**

An administrator revoked the working grant.

**Why 3 — Why did the application depend on that grant?**

The application's cryptographic access was delegated through the grant.

**Why 4 — Why wasn't another permission available?**

The IAM role had no independent cryptographic authorization.

**Why 5 — How can it be prevented?**

Implement grant lifecycle governance, monitor revocation events, and verify dependent workloads before revoking grants.

### Root Cause Summary

| Fault | Root Cause | Remediation |
|---|---|---|
| Incorrect context | Grant constraint mismatch | Recreate with correct constraint |
| Revoked grant | No remaining authorization | Create approved replacement grant |

### Root Cause Conclusion

Both incidents were caused by grant authorization configuration, not KMS key availability or ciphertext corruption.

---

## 27. Cloud Security Engineering and Prevention

### Least-Privilege Grants

Grant only the KMS operations the application requires.

For this lab:

```text
Encrypt
Decrypt
```

### Restrict CreateGrant Permissions

Treat `kms:CreateGrant` as a sensitive authorization-management action.

Only approved administrators or services should be allowed to create grants.

### Grant Constraint Validation

Validate encryption-context values before deploying a grant.

### Grant Lifecycle Management

Track when grants are created, which principals depend on them, and when they should be retired or revoked.

### Grant Token Handling

Use grant tokens when immediate use of a newly created grant is required.

Avoid printing them into logs unnecessarily.

### CloudTrail Monitoring

Monitor:

```text
CreateGrant
RevokeGrant
RetireGrant
Encrypt
Decrypt
```

### AWS Service Integration

AWS services may create KMS grants to support encrypted resources.

Investigate service-created grants carefully before revocation.

### IAM and Key Policy Analysis

An application may have more than one authorization path.

Inspect IAM policies, key policies, grants, and applicable explicit denies.

### Monitoring Matrix

| Control | Purpose |
|---|---|
| Least-privilege grants | Reduce excessive KMS access |
| Grant constraints | Restrict cryptographic usage |
| CreateGrant restrictions | Prevent unauthorized delegation |
| CloudTrail | Audit grant changes |
| Change approval | Reduce accidental revocations |
| Grant inventory | Track application dependencies |
| Encryption smoke tests | Verify application access |
| Recovery runbook | Restore approved grants safely |

### Production Lesson

Grant management is part of AWS KMS security engineering, especially in environments where AWS services or applications depend on delegated cryptographic permissions.

---

## 28. Cost Management and Comprehensive Cleanup

### Cost Considerations

| Resource | Potential Cost |
|---|---|
| Customer-managed KMS key | Key-related charges |
| KMS Encrypt requests | API request charges |
| KMS Decrypt requests | API request charges |
| KMS grant management | Subject to applicable KMS pricing |
| CloudTrail | Applicable logging and storage charges |
| IAM role | No separate IAM role charge |

### Step 1 — Save Resource Identifiers

```bash
cat > lab08-resources.env <<EOF
export AWS_REGION="$AWS_REGION"
export AWS_DEFAULT_REGION="$AWS_REGION"
export ACCOUNT_ID="$ACCOUNT_ID"
export KEY_ID="$KEY_ID"
export KEY_ARN="$KEY_ARN"
export KEY_ALIAS="$KEY_ALIAS"
export ROLE_NAME="$ROLE_NAME"
export ROLE_ARN="$ROLE_ARN"
export PROJECT_TAG="$PROJECT_TAG"
export RECOVERY_GRANT_ID="$RECOVERY_GRANT_ID"
EOF

chmod 600 lab08-resources.env
```

Restore variables in a new terminal:

```bash
source lab08-resources.env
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
KMS-Troubleshooting-Lab08
```

### Step 4 — Revoke Recovery Grant

```bash
aws kms revoke-grant \
  --key-id "$KEY_ARN" \
  --grant-id "$RECOVERY_GRANT_ID" \
  --region "$AWS_REGION"
```

### Step 5 — Inspect Remaining Grants

```bash
aws kms list-grants \
  --key-id "$KEY_ARN" \
  --region "$AWS_REGION" \
  > evidence/grants-cleanup.json
```

### Step 6 — Verify Application Grants Are Gone

```bash
jq --arg role "$ROLE_ARN" '
  .Grants[]
  | select(.GranteePrincipal == $role)
  | {
      GrantId,
      Name,
      Operations,
      Constraints
    }
' evidence/grants-cleanup.json
```

Expected after propagation: no remaining lab application grants.

Do not revoke any unrelated grants.

### Step 7 — Delete Application IAM Role

```bash
aws iam delete-role \
  --role-name "$ROLE_NAME"
```

This lab does not attach any inline or managed permission policies to the role.

### Step 8 — Delete KMS Alias

```bash
aws kms delete-alias \
  --alias-name "$KEY_ALIAS" \
  --region "$AWS_REGION"
```

### Step 9 — Schedule Disposable Key Deletion

**Only perform this step after confirming that the key is exclusively used for this lab and protects no data that must be retained.**

```bash
aws kms schedule-key-deletion \
  --key-id "$KEY_ID" \
  --pending-window-in-days 7 \
  --region "$AWS_REGION" \
  > evidence/key-deletion-scheduled.json
```

### Step 10 — Verify Pending Deletion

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

### Step 11 — Remove Local Test Data

```bash
rm -f plaintext.txt

rm -f baseline-plaintext.txt

rm -f decrypted.txt

rm -f ciphertext.bin

rm -f evidence/assumed-role.json
```

### Step 12 — Verify Role Deletion

```bash
aws iam get-role \
  --role-name "$ROLE_NAME"
```

Expected: resource-not-found error.

### Cleanup Matrix

| Resource | Expected State |
|---|---|
| Healthy grant | Revoked |
| Wrong-context grant | Revoked |
| Corrected grant | Revoked |
| Recovery grant | Revoked |
| Application IAM role | Deleted |
| KMS alias | Deleted |
| Customer-managed KMS key | PendingDeletion |
| Temporary AWS credentials | Removed |
| Local test plaintext | Deleted |
| Local ciphertext | Deleted |
| Private evidence | Retained only if needed |

### Important KMS Deletion Warning

AWS KMS requires a 7–30-day waiting period before permanently deleting a customer-managed KMS key.

Scheduling deletion does not immediately delete the key.

Never schedule deletion of a production key or a key protecting required data.

---

## 29. Interview Preparation — Questions and Answers

### Q1. What is an AWS KMS grant?

A KMS grant delegates specific operations on a KMS key to an AWS principal.

### Q2. Why do organizations use KMS grants?

To provide controlled cryptographic access without repeatedly modifying IAM policies or key policies.

### Q3. What is a grantee principal?

The AWS principal receiving the grant's permissions.

### Q4. What are grant operations?

The KMS operations the grant authorizes, such as Encrypt, Decrypt, or GenerateDataKey.

### Q5. What is a grant ID?

A unique identifier assigned to a KMS grant.

### Q6. What is a grant token?

A token returned by CreateGrant that allows immediate use of a new grant before propagation completes.

### Q7. What is EncryptionContextEquals?

A constraint requiring the request's encryption context to match the specified context exactly.

### Q8. What is EncryptionContextSubset?

A constraint requiring the request to include the specified context pairs while permitting additional pairs.

### Q9. Are encryption-context values case-sensitive?

Yes.

### Q10. Why did the application's request fail when the grant existed?

The grant's encryption-context constraint did not match the application's request.

### Q11. Can a grant token override a constraint mismatch?

No. Grant tokens do not bypass grant constraints.

### Q12. Can you modify a grant after creating it?

No. Create a replacement grant and revoke or retire the old grant.

### Q13. What happens when a KMS grant is revoked?

The permissions provided by that grant are removed after revocation becomes effective.

### Q14. What is the difference between RevokeGrant and RetireGrant?

Both remove grant permissions, but they have different authorization requirements and are intended for different grant-management roles.

### Q15. Can an IAM role encrypt without a direct IAM Encrypt permission?

Yes, when another valid authorization mechanism, such as a KMS grant, permits the operation.

### Q16. Can an IAM role have multiple applicable grants?

Yes. Multiple grants can authorize different operations or contexts.

### Q17. Can a KMS grant explicitly deny access?

No. Grants only provide permissions.

### Q18. Can an explicit deny override a grant?

Yes. An applicable explicit deny prevents the operation.

### Q19. Why does eventual consistency matter for grants?

Grant creation or revocation may not become effective everywhere immediately.

### Q20. What should you inspect when a grant appears correct but access fails?

Verify the caller, grantee, operations, constraints, key state, applicable policies, and propagation status.

### Q21. What does ListGrants show?

Grants associated with a KMS key, including their IDs, grantees, operations, and constraints.

### Q22. How can CloudTrail help?

It can show grant creation, revocation, and available cryptographic API activity.

### Q23. Should applications normally receive unrestricted CreateGrant permission?

No. Grant creation should be restricted to approved principals and use cases.

### Q24. What is the difference between a grant constraint and an encryption-context mismatch during decryption?

A grant constraint controls authorization. A mismatch with the context originally used to encrypt ciphertext prevents successful authenticated decryption, even when authorization exists.

### Q25. How would you explain this lab in a Cloud Security Engineering interview?

I created an AWS KMS troubleshooting environment using a customer-managed symmetric key and an application IAM role.

The application did not have direct IAM encryption or decryption permissions.

Instead, I provided cryptographic access using a KMS grant with an EncryptionContextEquals constraint.

After verifying successful encryption and decryption, I deliberately replaced the healthy grant with one containing an incorrect application context.

The application began receiving AccessDeniedException because the grant constraint did not match its request.

I investigated the grant using ListGrants and compared the grantee principal, allowed operations, and encryption-context constraints.

I revoked the incorrect grant, created a corrected grant, and verified that encryption worked again.

Next, I revoked the corrected grant to simulate an accidental removal of application authorization.

The application could no longer encrypt or decrypt because no other cryptographic permission was available.

I restored access by creating a new grant with the correct operations and constraints.

Finally, I verified recovery, reviewed CloudTrail grant events, and cleaned up the temporary AWS resources.

This demonstrated practical experience with KMS grant lifecycle management, encryption-context authorization, IAM security, controlled fault injection, root cause analysis, and least-privilege remediation.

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
│   ├── README.md
│   ├── .gitignore
│   ├── role-trust.json
│   ├── grant-healthy-constraints.json
│   ├── grant-wrong-constraints.json
│   ├── lab08-resources.env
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
│       ├── role-baseline.json
│       ├── role-inline-policies.json
│       ├── role-attached-policies.json
│       ├── assumed-role.json
│       ├── application-identity.json
│       ├── pre-grant-response.json
│       ├── pre-grant-error.txt
│       ├── grant-healthy-created.json
│       ├── grants-healthy.json
│       ├── baseline-encrypt.json
│       ├── ciphertext.sha256
│       ├── grants-after-healthy-revoke.json
│       ├── grant-wrong-created.json
│       ├── grants-wrong-context.json
│       ├── fault-context-start.txt
│       ├── fault-context-response.json
│       ├── fault-context-error.txt
│       ├── grant-investigation.json
│       ├── key-during-context-fault.json
│       ├── grant-corrected-created.json
│       ├── context-recovery-encrypt.json
│       ├── fault-revoked-start.txt
│       ├── grants-after-revoke.json
│       ├── fault-revoked-encrypt.json
│       ├── fault-revoked-encrypt-error.txt
│       ├── fault-revoked-decrypt.json
│       ├── fault-revoked-decrypt-error.txt
│       ├── revoked-app-identity.json
│       ├── revoked-key-state.json
│       ├── revoked-grant-investigation.json
│       ├── grant-recovery-created.json
│       ├── grants-recovery.json
│       ├── recovery-encrypt.json
│       ├── recovery-completed.txt
│       ├── cloudtrail-create-grant.json
│       ├── cloudtrail-revoke-grant.json
│       ├── cloudtrail-encrypt.json
│       ├── cloudtrail-decrypt.json
│       ├── grants-cleanup.json
│       ├── key-deletion-scheduled.json
│       └── key-pending-deletion.json
│
├── 09-kms-key-rotation-investigation/
│   └── README.md
│
└── 10-kms-encryption-context-mismatch/
    └── README.md
```

### Recommended Public GitHub Folder

```text
08-kms-grant-misconfiguration/
├── README.md
└── .gitignore
```

Generated configuration files, temporary credentials, local plaintext, ciphertext, and private evidence are excluded from Git.

The README contains the complete commands required to reproduce both incidents.

### Skills Demonstrated

- AWS Key Management Service.
- Customer-managed symmetric keys.
- KMS grant-based authorization.
- Grantee principal configuration.
- Encryption-context grant constraints.
- EncryptionContextEquals.
- EncryptionContextSubset.
- KMS grant tokens.
- Eventual consistency.
- Grant creation and revocation.
- IAM application roles.
- AWS STS temporary credentials.
- AWS CLI v2.
- WSL2 Ubuntu.
- Linux Bash.
- jq JSON analysis.
- KMS Encrypt and Decrypt.
- ListGrants investigation.
- CloudTrail auditing.
- Controlled fault injection.
- Root cause analysis.
- Least-privilege remediation.
- Cryptographic recovery.
- Safe AWS resource cleanup.

### Lessons Learned

This lab demonstrates that AWS KMS grants are an important security authorization mechanism.

A grant can exist without authorizing the application's requested operation when the permissions or constraints are incorrect.

We created a customer-managed KMS key and a dedicated application IAM role.

We deliberately avoided assigning direct IAM cryptographic permissions so the role depended on grants.

After establishing successful encryption and decryption, we reproduced an authorization failure using an incorrect encryption-context constraint.

We investigated the grant's principal, operations, and constraint values.

Next, we revoked the working grant and reproduced an application outage caused by missing grant authorization.

We restored access by creating a correctly configured recovery grant.

Finally, we verified successful encryption and decryption and cleaned up the disposable AWS resources.

### Final Outcome

| Item | Expected Result |
|---|---|
| Incident ID | INC-KMS-008 |
| Scenario | KMS Grant Misconfiguration |
| AWS Region | us-east-1 |
| KMS key | Customer-managed symmetric |
| Application role | kms-lab08-app-role |
| Baseline | Successful grant-based Encrypt/Decrypt |
| Fault 1 | Incorrect grant constraint |
| Fault 1 error | AccessDeniedException |
| Fault 2 | Revoked KMS grant |
| Fault 2 error | AccessDeniedException |
| Root causes | Constraint mismatch and revoked grant |
| Remediation | Recreate correctly configured grants |
| Recovery | Successful Encrypt/Decrypt |
| Security | Grant-only cryptographic permissions |
| Cleanup | Grants revoked, IAM role deleted, key deletion scheduled |
| Incident Status | Resolved after recovery verification |

### Final Conclusion

AWS KMS grants provide flexible authorization for applications and AWS services, but grant permissions depend on the correct principal, operations, constraints, and lifecycle state.

Cloud Engineers and Cloud Security Engineers must understand how KMS grants interact with IAM policies and key policies when investigating encryption failures.

**Key Takeaway: When KMS returns AccessDenied for grant-based access, verify the grant's principal, allowed operations, encryption-context constraints, revocation status, and eventual consistency before changing IAM or key policies.**

---

## Official AWS Documentation

- [AWS KMS Developer Guide](https://docs.aws.amazon.com/kms/latest/developerguide/overview.html)
- [AWS KMS Grants](https://docs.aws.amazon.com/kms/latest/developerguide/grants.html)
- [Creating KMS Grants](https://docs.aws.amazon.com/kms/latest/developerguide/create-grant-overview.html)
- [Using Grant Tokens](https://docs.aws.amazon.com/kms/latest/developerguide/using-grant-token.html)
- [Retiring and Revoking Grants](https://docs.aws.amazon.com/kms/latest/developerguide/grant-delete.html)
- [Examining Grants](https://docs.aws.amazon.com/kms/latest/developerguide/determining-access-grants.html)
- [Encryption Context](https://docs.aws.amazon.com/kms/latest/developerguide/encrypt_context.html)
- [Grant Best Practices](https://docs.aws.amazon.com/kms/latest/developerguide/grant-best-practices.html)
- [Controlling Access to Grants](https://docs.aws.amazon.com/kms/latest/developerguide/grant-authorization.html)
- [AWS CLI — CreateGrant](https://docs.aws.amazon.com/cli/latest/reference/kms/create-grant.html)
- [AWS CLI — ListGrants](https://docs.aws.amazon.com/cli/latest/reference/kms/list-grants.html)
- [AWS CLI — RevokeGrant](https://docs.aws.amazon.com/cli/latest/reference/kms/revoke-grant.html)
- [AWS KMS CloudTrail Logging](https://docs.aws.amazon.com/kms/latest/developerguide/logging-using-cloudtrail.html)
- [AWS KMS Key Deletion](https://docs.aws.amazon.com/kms/latest/developerguide/deleting-keys.html)
- [AWS KMS Pricing](https://aws.amazon.com/kms/pricing/)