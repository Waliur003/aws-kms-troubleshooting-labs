# Lab 06 — Amazon S3 SSE-KMS Permission Failure

**Production-Style AWS Cloud Engineering & Cloud Security Engineering Troubleshooting**

## Overview

This lab demonstrates how to investigate and resolve Amazon S3 encryption and decryption failures caused by missing AWS Key Management Service (AWS KMS) permissions.

Amazon S3 supports server-side encryption using AWS KMS keys, commonly called SSE-KMS.

Organizations use SSE-KMS to protect sensitive files while retaining control over cryptographic key access, auditing, and key management.

However, successful access to SSE-KMS encrypted objects requires authorization from both Amazon S3 and AWS KMS.

An application may have permission to upload or download S3 objects but still receive `AccessDenied` because the IAM role lacks the necessary KMS permissions.

This lab investigates two production-style incidents.

**Incident 1 — S3 PutObject Failure**

An application has `s3:PutObject` permission but lacks `kms:GenerateDataKey`.

The application attempts to upload an object into a bucket configured with SSE-KMS.

The upload fails because Amazon S3 cannot obtain the required encryption data key through KMS.

**Incident 2 — S3 GetObject Failure**

An application has `s3:GetObject` permission but lacks `kms:Decrypt`.

The application attempts to download an existing SSE-KMS encrypted object.

The download fails because the application is not authorized to use the KMS key for decryption.

We create a private S3 bucket, configure default SSE-KMS encryption using a customer-managed KMS key, and create a dedicated application IAM role.

We first establish successful upload and download operations.

Next, we deliberately remove individual KMS permissions from the application's IAM policy.

We investigate the failures using AWS CLI, IAM policy analysis, KMS key metadata, S3 encryption settings, policy simulation, and CloudTrail.

Finally, we restore the permissions, verify that encrypted uploads and downloads work again, and safely clean up the AWS resources.

**Primary Learning Outcome:** Understand the relationship between S3 object permissions and KMS cryptographic permissions, diagnose SSE-KMS authorization failures, and apply least-privilege remediation.

---

## 01. Incident Metadata

| Item | Configuration |
|---|---|
| Incident ID | `INC-KMS-006` |
| Lab | 06 — S3 SSE-KMS Permission Failure |
| Difficulty | Intermediate to Advanced |
| Incident Category | S3 and KMS Authorization Failure |
| Primary Services | Amazon S3, AWS KMS |
| Supporting Services | IAM, STS, CloudTrail |
| AWS Region | `us-east-1` |
| AWS Accounts | One |
| Operating System | WSL2 Ubuntu |
| Tools | AWS CLI v2, Bash, jq |
| S3 Bucket | `kms-lab06-ACCOUNTID-RANDOM` |
| S3 Object Prefix | `invoices/` |
| Bucket Accessibility | Private |
| Public Access Block | Enabled |
| Object Ownership | BucketOwnerEnforced |
| Default Encryption | SSE-KMS |
| S3 Bucket Key | Disabled for testing |
| KMS Key Type | Customer-managed symmetric |
| KMS Alias | `alias/kms-lab06-s3-key` |
| Application Role | `kms-lab06-app-role` |
| IAM Policy | `KMSLab06AppPolicy` |
| STS Session | `KMSLab06Session` |
| Project Tag | `KMS-Troubleshooting-Lab06` |
| Fault 1 | Missing `kms:GenerateDataKey` |
| Fault 2 | Missing `kms:Decrypt` |
| Expected S3 Error | `AccessDenied` |
| Remediation | Restore missing KMS permissions |
| Cleanup | Delete S3 resources and IAM role; schedule KMS key deletion |

### Incident Severity

**Simulated Severity:** SEV-2

### Potential Business Impact

- Customer invoice uploads fail.
- Applications cannot retrieve encrypted documents.
- Business workflows may stop processing.
- Application requests may return HTTP 403 errors.
- Automated file-processing jobs may fail.
- Customer-facing services may experience errors.
- Security teams may mistakenly investigate only S3 permissions.
- Production incidents may persist until KMS authorization is corrected.

### Expected Incident Outcome

After restoring the required KMS permissions, the application can upload and download SSE-KMS encrypted objects while retaining least-privilege S3 access.

---

## 02. Learning Objectives

This lab covers:

1. Amazon S3 security fundamentals.
2. AWS KMS fundamentals.
3. Server-side encryption.
4. SSE-S3 versus SSE-KMS.
5. Customer-managed KMS keys.
6. Envelope encryption.
7. S3 default bucket encryption.
8. S3 Block Public Access.
9. Bucket-owner-enforced object ownership.
10. S3 Bucket Keys.
11. S3 object prefixes.
12. IAM application roles.
13. STS temporary credentials.
14. IAM identity-based policies.
15. KMS key policies.
16. `s3:PutObject`.
17. `s3:GetObject`.
18. `kms:GenerateDataKey`.
19. `kms:Decrypt`.
20. `kms:DescribeKey`.
21. S3 encryption metadata.
22. S3 `AccessDenied` errors.
23. KMS authorization troubleshooting.
24. IAM policy simulation.
25. CloudTrail management events.
26. S3 CloudTrail data events.
27. Controlled permission fault injection.
28. Root cause analysis.
29. Least-privilege remediation.
30. Safe resource cleanup.

---

## 03. Production Incident Scenario

### Business Context

An e-commerce company operates an application called `OrderService`.

The application generates customer invoices and stores them in Amazon S3.

The company requires the invoices to be encrypted using a customer-managed AWS KMS key.

The application uses an IAM role with permissions to:

- Upload S3 objects.
- Download S3 objects.
- Generate KMS data keys for encryption.
- Decrypt KMS-protected data keys.
- Describe the KMS key.

### Healthy Application Workflow

```text
OrderService
     |
     v
Application IAM Role
     |
     v
Amazon S3 PutObject
     |
     v
SSE-KMS Encryption
     |
     v
Customer-Managed KMS Key
     |
     v
Encrypted S3 Object
```

For downloads:

```text
OrderService
     |
     v
Amazon S3 GetObject
     |
     v
KMS Decrypt Authorization
     |
     v
Encrypted Data Key Decrypted
     |
     v
S3 Returns Plaintext Object
```

### Incident Trigger 1

An IAM policy update removes `kms:GenerateDataKey`.

The application still has `s3:PutObject`.

However, uploads fail.

### Incident Trigger 2

Another IAM update removes `kms:Decrypt`.

The application still has `s3:GetObject`.

However, encrypted object downloads fail.

### Important Diagnostic Question

Why do S3 operations fail even though the application has the relevant S3 permissions?

**Answer:** S3 object authorization and KMS cryptographic authorization are separate requirements.

---

## 04. Healthy Architecture

```text
                         AWS ACCOUNT
  +------------------------------------------------------+
  |                                                      |
  |                     OrderService                     |
  |                          |                           |
  |                          v                           |
  |                  Application IAM Role                |
  |                          |                           |
  |                          v                           |
  |                  STS Role Credentials                |
  |                          |                           |
  |                          v                           |
  |                    Amazon S3 Bucket                  |
  |                          |                           |
  |                 Default Encryption                   |
  |                       SSE-KMS                        |
  |                          |                           |
  |                          v                           |
  |                    AWS KMS Key                       |
  |                          |                           |
  |          +---------------+---------------+           |
  |          |                               |           |
  |          v                               v           |
  |     GenerateDataKey                   Decrypt         |
  |          |                               |           |
  |          v                               v           |
  |     Encrypt Object                  Decrypt Data Key  |
  |          |                               |           |
  |          v                               v           |
  |     PutObject Success                GetObject Success|
  |                                                      |
  +------------------------------------------------------+
```

### Healthy IAM Permissions

```text
s3:PutObject        = ALLOW
s3:GetObject        = ALLOW

kms:GenerateDataKey = ALLOW
kms:Decrypt         = ALLOW
kms:DescribeKey     = ALLOW
```

### Healthy Configuration

| Component | Configuration |
|---|---|
| S3 bucket | Private |
| Bucket default encryption | SSE-KMS |
| KMS key | Customer-managed |
| KMS key state | Enabled |
| S3 Bucket Key | Disabled |
| IAM role | Correct |
| KMS key policy | Enables IAM delegation |
| Upload | Successful |
| Download | Successful |

---

## 05. Faulty Architecture — Missing GenerateDataKey

```text
                    OrderService
                         |
                         v
                 Application IAM Role
                         |
                         v
                  s3:PutObject ALLOW
                         |
                         v
                      Amazon S3
                         |
                         v
                  Default SSE-KMS
                         |
                         v
                  AWS KMS Request
                         |
                         v
              kms:GenerateDataKey Missing
                         |
                         X
                    AccessDenied
                         |
                         v
                    Upload Failed
```

### Fault Characteristics

| Component | Result |
|---|---|
| S3 bucket | Exists |
| Bucket encryption | SSE-KMS |
| KMS key | Enabled |
| IAM role | Correct |
| `s3:PutObject` | Allowed |
| `kms:GenerateDataKey` | Missing |
| PutObject | Failed |
| Root cause | Insufficient KMS permission |

### Key Concept

An application needs more than `s3:PutObject` to upload an object using SSE-KMS.

---

## 06. Faulty Architecture — Missing Decrypt

```text
                    OrderService
                         |
                         v
                 Application IAM Role
                         |
                         v
                  s3:GetObject ALLOW
                         |
                         v
                      Amazon S3
                         |
                         v
                  Encrypted Object
                         |
                         v
                 AWS KMS Decrypt
                         |
                         v
                kms:Decrypt Missing
                         |
                         X
                    AccessDenied
                         |
                         v
                   Download Failed
```

### Fault Characteristics

| Component | Result |
|---|---|
| S3 object | Exists |
| Object encryption | SSE-KMS |
| KMS key | Enabled |
| IAM role | Correct |
| `s3:GetObject` | Allowed |
| `kms:Decrypt` | Missing |
| GetObject | Failed |
| Root cause | Missing decryption authorization |

### Key Concept

An application must be authorized to use the relevant KMS key for decryption before it can download SSE-KMS protected data.

---

## 07. Understanding SSE-KMS

SSE-KMS stands for Server-Side Encryption with AWS Key Management Service keys.

Amazon S3 performs encryption and decryption on behalf of an authorized application.

### Encryption Workflow

```text
Application Uploads Object
          |
          v
Amazon S3 Receives Data
          |
          v
S3 Requests Data Key from KMS
          |
          v
KMS Generates Data Key
          |
          v
S3 Encrypts Object
          |
          v
Encrypted Object Stored
```

### Decryption Workflow

```text
Application Requests Object
          |
          v
Amazon S3 Locates Object
          |
          v
S3 Requests KMS Decrypt
          |
          v
Encrypted Data Key Decrypted
          |
          v
S3 Decrypts Object
          |
          v
Plaintext Returned to Application
```

### SSE-S3 vs. SSE-KMS

| Feature | SSE-S3 | SSE-KMS |
|---|---|---|
| Server-side encryption | Yes | Yes |
| Uses AWS KMS | No | Yes |
| Customer-managed KMS key support | No | Yes |
| Separate KMS authorization | No | Yes |
| KMS API audit visibility | Not applicable | Available |
| KMS API request charges | No | Applicable |
| Fine-grained KMS access controls | No | Yes |

### Production Consideration

SSE-KMS offers additional security controls, but requires correct management of KMS authorization and key availability.

---

## 08. Understanding Envelope Encryption

AWS KMS commonly supports an encryption model called envelope encryption.

Envelope encryption uses two types of keys:

**Data key:** Encrypts the application data.

**KMS key:** Protects the data key.

### Architecture

```text
Customer Invoice
       |
       v
Plaintext Data Key
       |
       v
Encrypted Invoice
       |
       v
Amazon S3 Storage
```

The data key is protected separately:

```text
Plaintext Data Key
       |
       v
KMS Key Protection
       |
       v
Encrypted Data Key
       |
       v
Stored With Object Metadata
```

### Why It Matters

During upload, S3 needs KMS data-key generation permission.

During download, S3 needs authorization to decrypt the protected data key.

### Permission Mapping

| Operation | KMS Permission |
|---|---|
| Standard SSE-KMS PutObject | `kms:GenerateDataKey` |
| SSE-KMS GetObject | `kms:Decrypt` |
| SSE-KMS multipart upload | `kms:GenerateDataKey` and `kms:Decrypt` |
| Inspect KMS metadata | `kms:DescribeKey` |

This lab uses ordinary single-request uploads to isolate the two KMS permission failures.

---

## 09. Understanding S3 Bucket Keys

S3 Bucket Keys reduce the number of direct KMS requests for SSE-KMS workloads.

They help lower KMS request costs by reducing repeated use of KMS for individual objects.

### Without S3 Bucket Keys

```text
S3 Object A ---> KMS
S3 Object B ---> KMS
S3 Object C ---> KMS
```

### With S3 Bucket Keys

```text
                KMS
                 |
                 v
             S3 Bucket Key
                 |
        +--------+--------+
        |        |        |
        v        v        v
     Object A Object B Object C
```

### Why We Disable Bucket Keys

For this exercise, we want the standard object upload and download workflows to exercise the relevant KMS permissions.

Bucket Keys can change how often KMS is called because of caching and reuse.

Therefore, our bucket configuration includes:

```json
{
  "BucketKeyEnabled": false
}
```

### Production Recommendation

Consider enabling S3 Bucket Keys for appropriate production workloads to reduce KMS request charges.

Evaluate their encryption-context behavior and implications for KMS authorization policies.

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

s3:CreateBucket
s3:PutBucketPublicAccessBlock
s3:PutBucketOwnershipControls
s3:PutBucketTagging
s3:PutEncryptionConfiguration
s3:GetEncryptionConfiguration
s3:GetBucketTagging
s3:ListBucket
s3:PutObject
s3:GetObject
s3:DeleteObject
s3:DeleteBucket

kms:CreateKey
kms:CreateAlias
kms:DescribeKey
kms:GetKeyPolicy
kms:GenerateDataKey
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

These are relevant IAM actions and AWS operations, not a complete administrator IAM policy.

### Safety Requirements

1. Use a sandbox account.
2. Create a dedicated bucket and KMS key.
3. Keep the bucket private.
4. Block public access.
5. Use fabricated invoice data.
6. Do not modify production IAM roles.
7. Do not modify production KMS keys.
8. Do not publish temporary credentials.
9. Do not upload sensitive data to the repository.
10. Confirm resource ownership before cleanup.

### Cost Warning

Customer-managed KMS keys, S3 requests, S3 storage, and CloudTrail logging can incur charges.

---

## 11. Prepare WSL2 Ubuntu

### Step 1 — Open Repository

```bash
cd ~/aws-kms-troubleshooting-labs
```

### Step 2 — Create Lab Directory

```bash
mkdir -p 06-s3-sse-kms-permission-failure

cd 06-s3-sse-kms-permission-failure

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

Install jq if necessary:

```bash
sudo apt update

sudo apt install -y jq
```

### Step 5 — Verify AWS Identity

```bash
aws sts get-caller-identity
```

### Step 6 — Configure Environment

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
export PROJECT_TAG="KMS-Troubleshooting-Lab06"

export KEY_ALIAS="alias/kms-lab06-s3-key"

export ROLE_NAME="kms-lab06-app-role"

export POLICY_NAME="KMSLab06AppPolicy"

export ROLE_ARN="arn:aws:iam::${ACCOUNT_ID}:role/${ROLE_NAME}"

export RANDOM_SUFFIX=$(cat /proc/sys/kernel/random/uuid | cut -c1-8)

export BUCKET_NAME="kms-lab06-${ACCOUNT_ID}-${RANDOM_SUFFIX}"
```

### Step 9 — Verify Variables

```bash
echo "Account: $ACCOUNT_ID"

echo "Region: $AWS_REGION"

echo "Bucket: $BUCKET_NAME"

echo "KMS Alias: $KEY_ALIAS"

echo "IAM Role: $ROLE_NAME"
```

### Step 10 — Create `.gitignore`

```bash
cat > .gitignore <<'EOF'
# Private incident evidence
evidence/

# Generated configuration
role-trust.json
policy-healthy.json
policy-fault-put.json
policy-fault-get.json
s3-encryption.json
lab06-resources.env

# Test data
invoice.txt
downloaded-invoice.txt
*.bin

# Credentials and secrets
.env
.env.*
*.pem
*.key
*.log
EOF
```

---

## 12. Create Customer-Managed KMS Key

### Step 1 — Verify Alias Is Available

```bash
aws kms describe-key \
  --key-id "$KEY_ALIAS" \
  --region "$AWS_REGION"
```

In a fresh environment, the alias should not exist.

### Step 2 — Create Key

```bash
aws kms create-key \
  --description "Lab 06 - S3 SSE-KMS Troubleshooting" \
  --key-spec SYMMETRIC_DEFAULT \
  --key-usage ENCRYPT_DECRYPT \
  --tags "TagKey=Project,TagValue=$PROJECT_TAG" \
  --region "$AWS_REGION" \
  > evidence/kms-key-created.json
```

### Step 3 — Extract Key ID

```bash
export KEY_ID=$(jq -r \
  '.KeyMetadata.KeyId' \
  evidence/kms-key-created.json)
```

### Step 4 — Extract Key ARN

```bash
export KEY_ARN=$(jq -r \
  '.KeyMetadata.Arn' \
  evidence/kms-key-created.json)
```

### Step 5 — Create Alias

```bash
aws kms create-alias \
  --alias-name "$KEY_ALIAS" \
  --target-key-id "$KEY_ID" \
  --region "$AWS_REGION"
```

### Step 6 — Verify Key State

```bash
aws kms describe-key \
  --key-id "$KEY_ID" \
  --region "$AWS_REGION" \
  > evidence/kms-key-baseline.json
```

```bash
jq -e '
  .KeyMetadata.KeyState == "Enabled"
  and .KeyMetadata.KeyUsage == "ENCRYPT_DECRYPT"
' evidence/kms-key-baseline.json
```

Expected:

```text
true
```

### Step 7 — Save Key Policy

```bash
aws kms get-key-policy \
  --key-id "$KEY_ID" \
  --policy-name default \
  --query Policy \
  --output text \
  --region "$AWS_REGION" \
  > evidence/kms-key-policy-baseline.json
```

### Important

The default programmatic KMS key policy enables the account to delegate KMS permissions through IAM policies.

We will not change the key policy during this lab.

---

## 13. Create Private S3 Bucket

### Step 1 — Create Bucket

```bash
aws s3api create-bucket \
  --bucket "$BUCKET_NAME" \
  --region "$AWS_REGION"
```

For `us-east-1`, no separate location constraint is required in this command.

### Step 2 — Block Public Access

```bash
aws s3api put-public-access-block \
  --bucket "$BUCKET_NAME" \
  --public-access-block-configuration \
  BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
```

### Step 3 — Configure Bucket Ownership

```bash
aws s3api put-bucket-ownership-controls \
  --bucket "$BUCKET_NAME" \
  --ownership-controls \
  'Rules=[{ObjectOwnership=BucketOwnerEnforced}]'
```

### Step 4 — Tag Bucket

```bash
aws s3api put-bucket-tagging \
  --bucket "$BUCKET_NAME" \
  --tagging "TagSet=[{Key=Project,Value=$PROJECT_TAG}]"
```

### Step 5 — Verify Bucket

```bash
aws s3api head-bucket \
  --bucket "$BUCKET_NAME" \
  --region "$AWS_REGION"
```

### Step 6 — Save Public Access Configuration

```bash
aws s3api get-public-access-block \
  --bucket "$BUCKET_NAME" \
  --region "$AWS_REGION" \
  > evidence/bucket-public-access.json
```

### Step 7 — Verify Public Access Block

```bash
jq -e '
  .PublicAccessBlockConfiguration.BlockPublicAcls == true
  and .PublicAccessBlockConfiguration.IgnorePublicAcls == true
  and .PublicAccessBlockConfiguration.BlockPublicPolicy == true
  and .PublicAccessBlockConfiguration.RestrictPublicBuckets == true
' evidence/bucket-public-access.json
```

Expected:

```text
true
```

### Result

The dedicated S3 bucket is private and configured to block public access.

---

## 14. Configure Default SSE-KMS Encryption

### Step 1 — Generate Encryption Configuration

```bash
jq -n \
  --arg key "$KEY_ARN" \
  '{
    Rules: [
      {
        ApplyServerSideEncryptionByDefault: {
          SSEAlgorithm: "aws:kms",
          KMSMasterKeyID: $key
        },
        BucketKeyEnabled: false
      }
    ]
  }' > s3-encryption.json
```

### Step 2 — Apply Bucket Encryption

```bash
aws s3api put-bucket-encryption \
  --bucket "$BUCKET_NAME" \
  --server-side-encryption-configuration \
  file://s3-encryption.json \
  --region "$AWS_REGION"
```

### Step 3 — Retrieve Configuration

```bash
aws s3api get-bucket-encryption \
  --bucket "$BUCKET_NAME" \
  --region "$AWS_REGION" \
  > evidence/bucket-encryption-baseline.json
```

### Step 4 — Verify SSE-KMS

```bash
jq -e \
  --arg key "$KEY_ARN" '
  .ServerSideEncryptionConfiguration.Rules[0]
  | .ApplyServerSideEncryptionByDefault.SSEAlgorithm == "aws:kms"
    and .ApplyServerSideEncryptionByDefault.KMSMasterKeyID == $key
    and .BucketKeyEnabled == false
' evidence/bucket-encryption-baseline.json
```

Expected:

```text
true
```

### Encryption Configuration

| Setting | Value |
|---|---|
| Default algorithm | `aws:kms` |
| KMS key | Lab customer-managed key |
| Bucket Key | Disabled |
| Encryption scope | New objects without overriding encryption headers |

### Important

Default encryption applies when a new object upload does not specify another encryption method.

Do not assume that setting the bucket default encryption automatically rewrites encryption on previously stored objects.

---

## 15. Create IAM Application Role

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

This is a simplified same-account lab trust policy.

The setup identity must also be authorized to perform `sts:AssumeRole`.

Production trust policies should restrict access to approved application principals.

### Step 2 — Create Role

```bash
aws iam create-role \
  --role-name "$ROLE_NAME" \
  --assume-role-policy-document file://role-trust.json \
  --tags "Key=Project,Value=$PROJECT_TAG" \
  > evidence/iam-role-created.json
```

### Step 3 — Verify Role

```bash
aws iam get-role \
  --role-name "$ROLE_NAME" \
  > evidence/iam-role-baseline.json
```

### Step 4 — Inspect ARN

```bash
jq -r '.Role.Arn' \
  evidence/iam-role-baseline.json
```

Expected: the IAM role ARN stored in `$ROLE_ARN`.

---

## 16. Create Healthy S3 and KMS IAM Policy

### Step 1 — Generate Policy

```bash
jq -n \
  --arg bucket "$BUCKET_NAME" \
  --arg key "$KEY_ARN" \
  '{
    Version: "2012-10-17",
    Statement: [
      {
        Sid: "AllowLabObjectUploadDownload",
        Effect: "Allow",
        Action: [
          "s3:PutObject",
          "s3:GetObject"
        ],
        Resource: (
          "arn:aws:s3:::" + $bucket + "/invoices/*"
        )
      },
      {
        Sid: "AllowLabKMSOperations",
        Effect: "Allow",
        Action: [
          "kms:GenerateDataKey",
          "kms:Decrypt",
          "kms:DescribeKey"
        ],
        Resource: $key
      }
    ]
  }' > policy-healthy.json
```

### Step 2 — Attach Inline Policy

```bash
aws iam put-role-policy \
  --role-name "$ROLE_NAME" \
  --policy-name "$POLICY_NAME" \
  --policy-document file://policy-healthy.json
```

### Step 3 — Retrieve Policy

```bash
aws iam get-role-policy \
  --role-name "$ROLE_NAME" \
  --policy-name "$POLICY_NAME" \
  > evidence/iam-policy-baseline.json
```

### Step 4 — Inspect Statements

```bash
jq '.PolicyDocument.Statement' \
  evidence/iam-policy-baseline.json
```

### Step 5 — Verify Permissions

```bash
jq -e '
  any(.PolicyDocument.Statement[];
    .Sid == "AllowLabKMSOperations"
    and (.Action | index("kms:GenerateDataKey"))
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
| `s3:PutObject` | Upload invoices |
| `s3:GetObject` | Download invoices |
| `kms:GenerateDataKey` | Obtain keys for SSE-KMS uploads |
| `kms:Decrypt` | Decrypt SSE-KMS data keys |
| `kms:DescribeKey` | Inspect key metadata |

### Security Note

The application's S3 permissions are restricted to the `invoices/` prefix of the dedicated bucket.

Its KMS permissions are restricted to one customer-managed KMS key.

In production, KMS access can be restricted further using appropriate policy conditions, such as `kms:ViaService` and encryption-context conditions.

---

## 17. Assume Application Role

### Step 1 — Assume Role

```bash
aws sts assume-role \
  --role-arn "$ROLE_ARN" \
  --role-session-name KMSLab06Session \
  --duration-seconds 3600 \
  > evidence/assumed-role.json
```

Allow IAM changes to propagate if the new role cannot immediately be assumed.

### Step 2 — Create Application AWS Function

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
  > evidence/app-identity.json
```

### Step 4 — Inspect Role Session

```bash
jq -r '.Arn' \
  evidence/app-identity.json
```

Expected ARN pattern:

```text
arn:aws:sts::ACCOUNT_ID:assumed-role/kms-lab06-app-role/KMSLab06Session
```

### Important

The assumed-role credentials are stored in a Git-ignored directory.

Never publish them.

If the credentials expire, assume the role again.

---

## 18. Establish Healthy Baseline — PutObject

### Step 1 — Create Invoice

```bash
cat > invoice.txt <<'EOF'
Invoice ID: INV-6001
Customer: Test Customer
Amount: 250 USD
Environment: KMS Lab 06
Status: HEALTHY
EOF
```

### Step 2 — Upload Invoice

```bash
app_aws s3api put-object \
  --bucket "$BUCKET_NAME" \
  --key "invoices/healthy-invoice.txt" \
  --body invoice.txt \
  --region "$AWS_REGION" \
  > evidence/baseline-put.json
```

The upload does not specify an encryption header.

S3 applies the bucket's configured default SSE-KMS encryption.

### Step 3 — Inspect Upload Response

```bash
jq . evidence/baseline-put.json
```

### Step 4 — Inspect Object Metadata

Use the authorized setup identity.

```bash
aws s3api head-object \
  --bucket "$BUCKET_NAME" \
  --key "invoices/healthy-invoice.txt" \
  --region "$AWS_REGION" \
  > evidence/baseline-head-object.json
```

### Step 5 — Inspect Encryption

```bash
jq '{
  ServerSideEncryption,
  SSEKMSKeyId,
  BucketKeyEnabled,
  ContentLength
}' evidence/baseline-head-object.json
```

Expected relevant metadata:

```text
ServerSideEncryption = aws:kms
SSEKMSKeyId = customer-managed KMS key ARN
BucketKeyEnabled = false
```

### Step 6 — Verify Encryption Metadata

```bash
jq -e \
  --arg key "$KEY_ARN" '
  .ServerSideEncryption == "aws:kms"
  and .SSEKMSKeyId == $key
  and .BucketKeyEnabled == false
' evidence/baseline-head-object.json
```

Expected:

```text
true
```

### Result

The application successfully uploaded an invoice encrypted with the designated customer-managed KMS key.

---

## 19. Establish Healthy Baseline — GetObject

### Step 1 — Download Invoice

```bash
app_aws s3api get-object \
  --bucket "$BUCKET_NAME" \
  --key "invoices/healthy-invoice.txt" \
  downloaded-invoice.txt \
  --region "$AWS_REGION" \
  > evidence/baseline-get.json
```

### Step 2 — Compare Contents

```bash
cmp -s invoice.txt downloaded-invoice.txt \
  && echo "BASELINE PASSED"
```

Expected:

```text
BASELINE PASSED
```

### Step 3 — Verify Local File

```bash
cat downloaded-invoice.txt
```

Expected: the fabricated invoice data.

### Healthy Baseline Matrix

| Component | Expected Result |
|---|---|
| Bucket | Private |
| Public access | Blocked |
| Default encryption | SSE-KMS |
| KMS key | Enabled |
| Bucket Key | Disabled |
| Application identity | Correct |
| `s3:PutObject` | Allowed |
| `s3:GetObject` | Allowed |
| `kms:GenerateDataKey` | Allowed |
| `kms:Decrypt` | Allowed |
| Upload | Successful |
| Download | Successful |
| File comparison | Matched |

**Do not inject the faults until both PutObject and GetObject succeed.**

---

## 20. Fault Injection 1 — Remove GenerateDataKey

### Objective

Remove the application's `kms:GenerateDataKey` permission while preserving its S3 object permissions.

### Step 1 — Generate Faulty IAM Policy

```bash
jq '
  .Statement |= map(
    if .Sid == "AllowLabKMSOperations"
    then .Action -= ["kms:GenerateDataKey"]
    else .
    end
  )
' policy-healthy.json > policy-fault-put.json
```

### Step 2 — Inspect Faulty Policy

```bash
jq '.Statement' policy-fault-put.json
```

### Step 3 — Compare Policies

```bash
diff -u \
  policy-healthy.json \
  policy-fault-put.json
```

Expected: `kms:GenerateDataKey` is removed.

### Step 4 — Apply Faulty Policy

```bash
aws iam put-role-policy \
  --role-name "$ROLE_NAME" \
  --policy-name "$POLICY_NAME" \
  --policy-document file://policy-fault-put.json
```

### Step 5 — Retrieve Active Policy

```bash
aws iam get-role-policy \
  --role-name "$ROLE_NAME" \
  --policy-name "$POLICY_NAME" \
  > evidence/iam-policy-fault-put.json
```

### Step 6 — Verify GenerateDataKey Is Missing

```bash
jq -e '
  [
    .PolicyDocument.Statement[]
    | select(.Sid == "AllowLabKMSOperations")
    | .Action[]
    | select(. == "kms:GenerateDataKey")
  ]
  | length == 0
' evidence/iam-policy-fault-put.json
```

Expected:

```text
true
```

### Step 7 — Verify PutObject Remains Allowed

```bash
jq -e '
  any(.PolicyDocument.Statement[];
    .Sid == "AllowLabObjectUploadDownload"
    and (.Action | index("s3:PutObject"))
  )
' evidence/iam-policy-fault-put.json
```

Expected:

```text
true
```

Allow IAM changes to become effective.

### Fault Result

```text
IAM Application Role
        |
        v
s3:PutObject = ALLOW
        |
        v
kms:GenerateDataKey = MISSING
        |
        v
SSE-KMS Upload Cannot Complete
```

---

## 21. Reproduce and Investigate PutObject Failure

### Step 1 — Record Incident Timestamp

```bash
date -u '+%Y-%m-%dT%H:%M:%SZ' \
  > evidence/fault-put-start.txt
```

### Step 2 — Attempt Upload

```bash
app_aws s3api put-object \
  --bucket "$BUCKET_NAME" \
  --key "invoices/fault-upload.txt" \
  --body invoice.txt \
  --region "$AWS_REGION" \
  > evidence/fault-put-response.json \
  2> evidence/fault-put-error.txt
```

### Step 3 — Inspect Failure

```bash
cat evidence/fault-put-error.txt
```

Expected error classification:

```text
AccessDenied
```

### Step 4 — Check Error Details

```bash
grep -Ei "AccessDenied|GenerateDataKey|KMS" \
  evidence/fault-put-error.txt
```

The exact error text may vary.

### Step 5 — Verify Bucket Encryption

```bash
aws s3api get-bucket-encryption \
  --bucket "$BUCKET_NAME" \
  --region "$AWS_REGION" \
  > evidence/bucket-encryption-fault-put.json
```

### Step 6 — Verify KMS Key State

```bash
aws kms describe-key \
  --key-id "$KEY_ARN" \
  --region "$AWS_REGION" \
  > evidence/kms-key-during-fault.json
```

```bash
jq -r '.KeyMetadata.KeyState' \
  evidence/kms-key-during-fault.json
```

Expected:

```text
Enabled
```

### Step 7 — Verify Key Policy Is Unchanged

```bash
aws kms get-key-policy \
  --key-id "$KEY_ID" \
  --policy-name default \
  --query Policy \
  --output text \
  --region "$AWS_REGION" \
  > evidence/kms-key-policy-investigation.json
```

```bash
diff -u \
  evidence/kms-key-policy-baseline.json \
  evidence/kms-key-policy-investigation.json
```

Expected: no differences.

### Step 8 — Simulate GenerateDataKey

```bash
aws iam simulate-principal-policy \
  --policy-source-arn "$ROLE_ARN" \
  --action-names kms:GenerateDataKey \
  --resource-arns "$KEY_ARN" \
  --region "$AWS_REGION" \
  > evidence/iam-simulation-fault-put.json
```

### Step 9 — Inspect Simulation Result

```bash
jq '.EvaluationResults[] | {
  EvalActionName,
  EvalDecision
}' evidence/iam-simulation-fault-put.json
```

Expected identity-policy decision:

```text
implicitDeny
```

The IAM policy simulator is supporting evidence. Actual KMS authorization may also depend on other applicable policy controls.

### Investigation Matrix

| Component | Finding |
|---|---|
| S3 bucket | Exists |
| Bucket encryption | SSE-KMS |
| KMS key | Enabled |
| KMS key policy | Unchanged |
| Application IAM role | Correct |
| `s3:PutObject` | Allowed |
| `kms:GenerateDataKey` | Missing |
| Upload result | AccessDenied |
| Root cause | Missing KMS permission |

### Root Cause

The application cannot complete the SSE-KMS upload because it lacks `kms:GenerateDataKey` permission.

---

## 22. Remediate PutObject Failure

### Step 1 — Restore Healthy IAM Policy

```bash
aws iam put-role-policy \
  --role-name "$ROLE_NAME" \
  --policy-name "$POLICY_NAME" \
  --policy-document file://policy-healthy.json
```

### Step 2 — Verify Permission Restoration

```bash
aws iam get-role-policy \
  --role-name "$ROLE_NAME" \
  --policy-name "$POLICY_NAME" \
  > evidence/iam-policy-put-restored.json
```

```bash
jq -e '
  any(.PolicyDocument.Statement[];
    .Sid == "AllowLabKMSOperations"
    and (.Action | index("kms:GenerateDataKey"))
  )
' evidence/iam-policy-put-restored.json
```

Expected:

```text
true
```

### Step 3 — Retry Upload

```bash
app_aws s3api put-object \
  --bucket "$BUCKET_NAME" \
  --key "invoices/fault-upload.txt" \
  --body invoice.txt \
  --region "$AWS_REGION" \
  > evidence/recovery-put.json
```

### Step 4 — Verify Object Exists

```bash
aws s3api head-object \
  --bucket "$BUCKET_NAME" \
  --key "invoices/fault-upload.txt" \
  --region "$AWS_REGION" \
  > evidence/recovery-put-head.json
```

### Step 5 — Verify Object Encryption

```bash
jq -e \
  --arg key "$KEY_ARN" '
  .ServerSideEncryption == "aws:kms"
  and .SSEKMSKeyId == $key
' evidence/recovery-put-head.json
```

Expected:

```text
true
```

### Remediation Result

Restoring `kms:GenerateDataKey` allows the application to upload the SSE-KMS encrypted object successfully.

---

## 23. Fault Injection 2 — Remove Decrypt

### Objective

Remove the application's `kms:Decrypt` permission while preserving `s3:GetObject`.

### Step 1 — Generate Faulty Policy

```bash
jq '
  .Statement |= map(
    if .Sid == "AllowLabKMSOperations"
    then .Action -= ["kms:Decrypt"]
    else .
    end
  )
' policy-healthy.json > policy-fault-get.json
```

### Step 2 — Inspect Faulty Policy

```bash
jq '.Statement' policy-fault-get.json
```

### Step 3 — Verify Decrypt Is Missing

```bash
jq -e '
  [
    .Statement[]
    | select(.Sid == "AllowLabKMSOperations")
    | .Action[]
    | select(. == "kms:Decrypt")
  ]
  | length == 0
' policy-fault-get.json
```

Expected:

```text
true
```

### Step 4 — Verify GetObject Remains Allowed

```bash
jq -e '
  any(.Statement[];
    .Sid == "AllowLabObjectUploadDownload"
    and (.Action | index("s3:GetObject"))
  )
' policy-fault-get.json
```

Expected:

```text
true
```

### Step 5 — Apply Faulty Policy

```bash
aws iam put-role-policy \
  --role-name "$ROLE_NAME" \
  --policy-name "$POLICY_NAME" \
  --policy-document file://policy-fault-get.json
```

### Step 6 — Retrieve Active Policy

```bash
aws iam get-role-policy \
  --role-name "$ROLE_NAME" \
  --policy-name "$POLICY_NAME" \
  > evidence/iam-policy-fault-get.json
```

### Step 7 — Record Fault Timestamp

```bash
date -u '+%Y-%m-%dT%H:%M:%SZ' \
  > evidence/fault-get-start.txt
```

Allow IAM changes to become effective.

### Fault Result

```text
Application
     |
     v
s3:GetObject = ALLOW
     |
     v
SSE-KMS Encrypted Object
     |
     v
kms:Decrypt = MISSING
     |
     X
AccessDenied
```

---

## 24. Reproduce and Investigate GetObject Failure

### Step 1 — Verify Encrypted Object Metadata

Use the setup identity.

```bash
aws s3api head-object \
  --bucket "$BUCKET_NAME" \
  --key "invoices/healthy-invoice.txt" \
  --region "$AWS_REGION" \
  > evidence/object-during-get-fault.json
```

### Step 2 — Inspect Encryption

```bash
jq '{
  ServerSideEncryption,
  SSEKMSKeyId,
  ContentLength
}' evidence/object-during-get-fault.json
```

### Step 3 — Remove Old Local Download

```bash
rm -f downloaded-invoice.txt
```

### Step 4 — Attempt GetObject

```bash
app_aws s3api get-object \
  --bucket "$BUCKET_NAME" \
  --key "invoices/healthy-invoice.txt" \
  downloaded-invoice.txt \
  --region "$AWS_REGION" \
  > evidence/fault-get-response.json \
  2> evidence/fault-get-error.txt
```

### Step 5 — Inspect Error

```bash
cat evidence/fault-get-error.txt
```

Expected error classification:

```text
AccessDenied
```

### Step 6 — Simulate KMS Decrypt

```bash
aws iam simulate-principal-policy \
  --policy-source-arn "$ROLE_ARN" \
  --action-names kms:Decrypt \
  --resource-arns "$KEY_ARN" \
  --region "$AWS_REGION" \
  > evidence/iam-simulation-fault-get.json
```

### Step 7 — Inspect Simulation

```bash
jq '.EvaluationResults[] | {
  EvalActionName,
  EvalDecision
}' evidence/iam-simulation-fault-get.json
```

Expected identity-policy decision:

```text
implicitDeny
```

### Step 8 — Simulate S3 GetObject

```bash
aws iam simulate-principal-policy \
  --policy-source-arn "$ROLE_ARN" \
  --action-names s3:GetObject \
  --resource-arns \
    "arn:aws:s3:::$BUCKET_NAME/invoices/healthy-invoice.txt" \
  > evidence/iam-simulation-s3-get.json
```

### Step 9 — Inspect S3 Simulation

```bash
jq '.EvaluationResults[] | {
  EvalActionName,
  EvalDecision
}' evidence/iam-simulation-s3-get.json
```

Expected identity-policy decision:

```text
allowed
```

### Investigation Matrix

| Component | Finding |
|---|---|
| S3 object | Exists |
| Object encryption | SSE-KMS |
| KMS key | Enabled |
| `s3:GetObject` | Allowed |
| `kms:GenerateDataKey` | Allowed |
| `kms:Decrypt` | Missing |
| GetObject | AccessDenied |
| Root cause | Missing decrypt permission |

### Root Cause

The application cannot download the SSE-KMS encrypted object because the IAM role lacks `kms:Decrypt`.

---

## 25. Remediation and Final Recovery Verification

### Step 1 — Restore Healthy Policy

```bash
aws iam put-role-policy \
  --role-name "$ROLE_NAME" \
  --policy-name "$POLICY_NAME" \
  --policy-document file://policy-healthy.json
```

### Step 2 — Verify Permissions

```bash
aws iam get-role-policy \
  --role-name "$ROLE_NAME" \
  --policy-name "$POLICY_NAME" \
  > evidence/iam-policy-recovery.json
```

```bash
jq -e '
  any(.PolicyDocument.Statement[];
    .Sid == "AllowLabKMSOperations"
    and (.Action | index("kms:GenerateDataKey"))
    and (.Action | index("kms:Decrypt"))
  )
' evidence/iam-policy-recovery.json
```

Expected:

```text
true
```

### Step 3 — Verify Existing Object Download

```bash
app_aws s3api get-object \
  --bucket "$BUCKET_NAME" \
  --key "invoices/healthy-invoice.txt" \
  downloaded-invoice.txt \
  --region "$AWS_REGION" \
  > evidence/recovery-get.json
```

### Step 4 — Verify Downloaded Contents

```bash
cmp -s invoice.txt downloaded-invoice.txt \
  && echo "GETOBJECT RECOVERY SUCCESSFUL"
```

Expected:

```text
GETOBJECT RECOVERY SUCCESSFUL
```

### Step 5 — Upload a New Object

```bash
app_aws s3api put-object \
  --bucket "$BUCKET_NAME" \
  --key "invoices/recovery-invoice.txt" \
  --body invoice.txt \
  --region "$AWS_REGION" \
  > evidence/final-put.json
```

### Step 6 — Verify Encryption Metadata

```bash
aws s3api head-object \
  --bucket "$BUCKET_NAME" \
  --key "invoices/recovery-invoice.txt" \
  --region "$AWS_REGION" \
  > evidence/final-head.json
```

```bash
jq -e \
  --arg key "$KEY_ARN" '
  .ServerSideEncryption == "aws:kms"
  and .SSEKMSKeyId == $key
' evidence/final-head.json
```

Expected:

```text
true
```

### Step 7 — Download Recovery Object

```bash
app_aws s3api get-object \
  --bucket "$BUCKET_NAME" \
  --key "invoices/recovery-invoice.txt" \
  downloaded-invoice.txt \
  --region "$AWS_REGION" \
  > evidence/final-get.json
```

### Step 8 — Compare Contents

```bash
cmp -s invoice.txt downloaded-invoice.txt \
  && echo "LAB 06 RECOVERY SUCCESSFUL"
```

Expected:

```text
LAB 06 RECOVERY SUCCESSFUL
```

### Step 9 — Save Recovery Timestamp

```bash
date -u '+%Y-%m-%dT%H:%M:%SZ' \
  > evidence/recovery-completed.txt
```

### Final Verification Matrix

| Component | Baseline | Fault 1 | Fault 2 | Recovery |
|---|---|---|---|---|
| S3 bucket | Private | Private | Private | Private |
| Default encryption | SSE-KMS | SSE-KMS | SSE-KMS | SSE-KMS |
| KMS key | Enabled | Enabled | Enabled | Enabled |
| S3 PutObject | Allowed | Allowed | Allowed | Allowed |
| S3 GetObject | Allowed | Allowed | Allowed | Allowed |
| KMS GenerateDataKey | Allowed | Missing | Allowed | Allowed |
| KMS Decrypt | Allowed | Allowed | Missing | Allowed |
| Upload | Success | Failure | Not tested | Success |
| Download | Success | Not tested | Failure | Success |
| Data integrity | Matched | Not applicable | No plaintext returned | Matched |

### Recovery Conclusion

Restoring the appropriate KMS permissions resolves both production-style SSE-KMS access failures.

---

## 26. CloudTrail Investigation and Evidence Collection

### Important Event Classification

CloudTrail classifies KMS cryptographic activity as management events.

S3 object-level operations, such as `PutObject` and `GetObject`, are data events.

CloudTrail Event history can be used to investigate supported management events, but S3 object data events require separately configured collection and cannot be retrieved through ordinary Event history lookup.

### Step 1 — Query GenerateDataKey Events

```bash
aws cloudtrail lookup-events \
  --lookup-attributes \
    AttributeKey=EventName,AttributeValue=GenerateDataKey \
  --region "$AWS_REGION" \
  --max-results 50 \
  > evidence/cloudtrail-generate-data-key.json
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

### Step 3 — Query IAM Policy Updates

```bash
aws cloudtrail lookup-events \
  --lookup-attributes \
    AttributeKey=EventName,AttributeValue=PutRolePolicy \
  --region "$AWS_REGION" \
  --max-results 50 \
  > evidence/cloudtrail-iam-policy-changes.json
```

### Step 4 — Inspect KMS Events

```bash
for FILE in \
  evidence/cloudtrail-generate-data-key.json \
  evidence/cloudtrail-decrypt.json
do
  jq -r '.Events[]?.CloudTrailEvent' "$FILE" |
  jq -c '{
    eventTime,
    eventName,
    eventSource,
    errorCode,
    errorMessage,
    userIdentity
  }'
done
```

### Step 5 — Inspect IAM Changes

```bash
jq -r '.Events[]?.CloudTrailEvent' \
  evidence/cloudtrail-iam-policy-changes.json |
jq -c '{
  eventTime,
  eventName,
  userIdentity,
  requestParameters
}'
```

### Important CloudTrail Limitations

- Event delivery may be delayed.
- Event history is Region-specific.
- Log collection depends on the event type and logging setup.
- Some KMS activity may be excluded from configured trails.
- A failed S3 request does not guarantee a corresponding KMS event was generated.
- Verify event identities and resource identifiers before establishing causation.

### Production Incident Timeline

```text
Healthy S3 Upload and Download
              |
              v
IAM Policy Modified
              |
              v
GenerateDataKey Removed
              |
              v
PutObject Failed
              |
              v
GenerateDataKey Restored
              |
              v
PutObject Succeeded
              |
              v
Decrypt Permission Removed
              |
              v
GetObject Failed
              |
              v
Decrypt Permission Restored
              |
              v
GetObject Succeeded
```

### Evidence Matrix

| Evidence | Purpose |
|---|---|
| `kms-key-created.json` | Key identity |
| `kms-key-baseline.json` | Key state |
| `kms-key-policy-baseline.json` | Initial key policy |
| `bucket-public-access.json` | Public access settings |
| `bucket-encryption-baseline.json` | Default SSE-KMS configuration |
| `iam-policy-baseline.json` | Healthy permissions |
| `app-identity.json` | Application caller identity |
| `baseline-put.json` | Successful upload |
| `baseline-get.json` | Successful download |
| `baseline-head-object.json` | Object encryption metadata |
| `iam-policy-fault-put.json` | Missing GenerateDataKey |
| `fault-put-error.txt` | Upload failure |
| `iam-simulation-fault-put.json` | KMS permission simulation |
| `recovery-put.json` | Upload recovery |
| `iam-policy-fault-get.json` | Missing Decrypt |
| `fault-get-error.txt` | Download failure |
| `iam-simulation-fault-get.json` | KMS decrypt simulation |
| `iam-simulation-s3-get.json` | S3 read authorization simulation |
| `recovery-get.json` | Download recovery |
| `cloudtrail-iam-policy-changes.json` | IAM change audit |
| `cloudtrail-decrypt.json` | Available KMS events |

---

## 27. Root Cause Analysis and Prevention

### Five Whys — Upload Failure

**Why 1 — Why did PutObject fail?**

Amazon S3 could not complete the SSE-KMS-protected upload.

**Why 2 — Why couldn't S3 complete the encryption workflow?**

The application IAM role lacked `kms:GenerateDataKey`.

**Why 3 — Why was the permission missing?**

The lab's controlled IAM policy update removed it.

**Why 4 — Why did the S3 permission not solve the problem?**

S3 object permissions and KMS cryptographic permissions are evaluated separately.

**Why 5 — How can this be prevented?**

Review IAM policy changes and verify encrypted uploads during deployment testing.

### Five Whys — Download Failure

**Why 1 — Why did GetObject fail?**

The application could not retrieve the plaintext of the encrypted object.

**Why 2 — Why did decryption authorization fail?**

The IAM role lacked `kms:Decrypt`.

**Why 3 — Why was the permission missing?**

A controlled IAM policy update removed it.

**Why 4 — Why didn't `s3:GetObject` solve the problem?**

Permission to retrieve an object does not automatically grant permission to decrypt its KMS-protected data key.

**Why 5 — How can this be prevented?**

Validate both S3 and KMS authorization for encrypted uploads and downloads.

### Root Cause Summary

| Fault | Root Cause | Remediation |
|---|---|---|
| PutObject denied | Missing `kms:GenerateDataKey` | Restore data-key permission |
| GetObject denied | Missing `kms:Decrypt` | Restore decrypt permission |

### Security and Prevention Controls

**Least privilege:** Grant only the required S3 actions on the intended object prefix and KMS operations on the intended KMS key.

**KMS key policy review:** Verify that the KMS key policy supports the intended authorization path.

**IAM change management:** Review modifications before updating application permissions.

**Infrastructure as Code:** Manage IAM, S3 encryption, and KMS configuration using Terraform or CloudFormation.

**CloudTrail auditing:** Investigate changes to application IAM permissions and supported KMS events.

**S3 Bucket Keys:** Evaluate cost savings and encryption-context behavior for production workloads.

**Security testing:** Include SSE-KMS upload and download tests in deployment pipelines.

**Dependency management:** Identify applications that rely on each customer-managed KMS key.

### Production Lesson

Before changing a bucket policy or expanding application IAM permissions, identify whether the error originates from S3 authorization or KMS authorization.

---

## 28. Cost Management and Comprehensive Cleanup

### Resource Cost Considerations

| Resource | Potential Cost |
|---|---|
| S3 bucket | Storage and request charges |
| SSE-KMS encrypted objects | S3 storage and applicable KMS operations |
| Customer-managed KMS key | Key-related charges |
| KMS GenerateDataKey | API request charges |
| KMS Decrypt | API request charges |
| CloudTrail | Applicable logging/storage charges |
| IAM role | No separate IAM role charge |

### Step 1 — Save Resource Identifiers

```bash
cat > lab06-resources.env <<EOF
export AWS_REGION="$AWS_REGION"
export AWS_DEFAULT_REGION="$AWS_REGION"
export ACCOUNT_ID="$ACCOUNT_ID"
export BUCKET_NAME="$BUCKET_NAME"
export KEY_ID="$KEY_ID"
export KEY_ARN="$KEY_ARN"
export KEY_ALIAS="$KEY_ALIAS"
export ROLE_NAME="$ROLE_NAME"
export ROLE_ARN="$ROLE_ARN"
export POLICY_NAME="$POLICY_NAME"
export PROJECT_TAG="$PROJECT_TAG"
EOF

chmod 600 lab06-resources.env
```

Restore later with:

```bash
source lab06-resources.env
```

### Step 2 — Verify S3 Bucket Ownership

```bash
aws s3api get-bucket-tagging \
  --bucket "$BUCKET_NAME"
```

### Step 3 — Verify KMS Key Ownership

```bash
aws kms list-resource-tags \
  --key-id "$KEY_ID" \
  --region "$AWS_REGION"
```

### Step 4 — Verify IAM Role Ownership

```bash
aws iam list-role-tags \
  --role-name "$ROLE_NAME"
```

Confirm the project tag:

```text
KMS-Troubleshooting-Lab06
```

### Step 5 — List Lab S3 Objects

```bash
aws s3api list-objects-v2 \
  --bucket "$BUCKET_NAME" \
  --prefix invoices/ \
  --region "$AWS_REGION"
```

Verify the keys belong to the disposable lab.

### Step 6 — Delete Lab Objects

```bash
for OBJECT in \
  "invoices/healthy-invoice.txt" \
  "invoices/fault-upload.txt" \
  "invoices/recovery-invoice.txt"
do
  aws s3api delete-object \
    --bucket "$BUCKET_NAME" \
    --key "$OBJECT" \
    --region "$AWS_REGION"
done
```

### Step 7 — Verify Bucket Is Empty

```bash
aws s3api list-objects-v2 \
  --bucket "$BUCKET_NAME" \
  --query KeyCount \
  --output text \
  --region "$AWS_REGION"
```

Expected:

```text
0
```

This lab does not enable bucket versioning. If versioning was enabled outside this workflow, inspect and remove object versions and delete markers before deleting the bucket.

### Step 8 — Delete Bucket

```bash
aws s3api delete-bucket \
  --bucket "$BUCKET_NAME" \
  --region "$AWS_REGION"
```

### Step 9 — Delete IAM Inline Policy

```bash
aws iam delete-role-policy \
  --role-name "$ROLE_NAME" \
  --policy-name "$POLICY_NAME"
```

### Step 10 — Delete IAM Role

```bash
aws iam delete-role \
  --role-name "$ROLE_NAME"
```

### Step 11 — Delete KMS Alias

```bash
aws kms delete-alias \
  --alias-name "$KEY_ALIAS" \
  --region "$AWS_REGION"
```

### Step 12 — Schedule KMS Key Deletion

**Only schedule deletion after confirming that the key is disposable and no required data depends on it.**

```bash
aws kms schedule-key-deletion \
  --key-id "$KEY_ID" \
  --pending-window-in-days 7 \
  --region "$AWS_REGION" \
  > evidence/key-deletion-scheduled.json
```

### Step 13 — Verify Pending Deletion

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

### Important KMS Deletion Warning

AWS KMS enforces a mandatory waiting period before permanent deletion.

A key scheduled for deletion cannot be used for normal cryptographic operations.

Never schedule deletion of a production KMS key as part of a troubleshooting lab.

### Step 14 — Remove Local Test Files

```bash
rm -f invoice.txt

rm -f downloaded-invoice.txt

rm -f evidence/assumed-role.json
```

### Step 15 — Verify IAM Role Deletion

```bash
aws iam get-role \
  --role-name "$ROLE_NAME"
```

Expected: resource-not-found response.

### Cleanup Verification Matrix

| Resource | Expected State |
|---|---|
| Lab invoice objects | Deleted |
| S3 bucket | Deleted |
| IAM inline policy | Deleted |
| IAM application role | Deleted |
| KMS alias | Deleted |
| Customer-managed KMS key | PendingDeletion |
| Temporary AWS credentials | Deleted locally |
| Local invoice data | Deleted |
| Sanitized troubleshooting evidence | Retained privately if needed |

---

## 29. Interview Preparation — Questions and Answers

### Q1. What is SSE-KMS?

SSE-KMS is Amazon S3 server-side encryption using keys managed by AWS Key Management Service.

### Q2. What is the difference between SSE-S3 and SSE-KMS?

SSE-S3 uses encryption keys managed by Amazon S3. SSE-KMS uses AWS KMS and supports KMS-specific key management, access control, and auditing.

### Q3. What KMS permission is required for ordinary SSE-KMS uploads?

`kms:GenerateDataKey`.

### Q4. What KMS permission is required to download SSE-KMS encrypted objects?

`kms:Decrypt`.

### Q5. Why can PutObject fail even when s3:PutObject is allowed?

The upload may require KMS permission to generate an encryption data key.

### Q6. Why can GetObject fail even when s3:GetObject is allowed?

The requester may lack permission to decrypt the KMS-protected data key.

### Q7. What is envelope encryption?

A method where a data key encrypts the application data and another key protects the data key.

### Q8. What is a KMS data key?

A cryptographic key used to encrypt data, commonly protected by a KMS key.

### Q9. What is the purpose of kms:GenerateDataKey?

It authorizes the generation of data keys protected by a KMS key.

### Q10. What is the purpose of kms:Decrypt?

It authorizes decryption of ciphertext or encrypted data keys protected by an appropriate KMS key.

### Q11. What is an S3 Bucket Key?

An Amazon S3 feature that reduces the number of KMS requests required for supported SSE-KMS workloads.

### Q12. Why were S3 Bucket Keys disabled?

To make the KMS permission fault-injection behavior more predictable.

### Q13. How do you verify that an S3 object uses SSE-KMS?

Use `aws s3api head-object` and inspect `ServerSideEncryption` and `SSEKMSKeyId`.

### Q14. How do you verify bucket default encryption?

Use `aws s3api get-bucket-encryption`.

### Q15. Is s3:PutObject sufficient for an SSE-KMS upload?

No. The operation also requires applicable KMS authorization.

### Q16. Is s3:GetObject sufficient to download an SSE-KMS object?

No. The caller must also be authorized to use the relevant KMS key for decryption.

### Q17. What is the difference between S3 IAM permissions and KMS IAM permissions?

S3 permissions control access to S3 resources and operations. KMS permissions control authorized cryptographic operations involving KMS keys.

### Q18. Can a KMS key policy prevent S3 object access?

Yes. A key policy that does not authorize the required KMS operation can prevent an SSE-KMS workflow from succeeding.

### Q19. What happens if the KMS key is disabled?

Cryptographic operations requiring that key fail, potentially interrupting encrypted S3 access.

### Q20. Why use a customer-managed KMS key?

It provides control over key policies, key administration, and supported key lifecycle settings.

### Q21. How does CloudTrail help with this incident?

CloudTrail can provide evidence of IAM policy updates and available KMS cryptographic operations.

### Q22. Are S3 PutObject and GetObject CloudTrail management events?

No. S3 object-level PutObject and GetObject operations are data events.

### Q23. What permissions can multipart SSE-KMS uploads require?

Both `kms:GenerateDataKey` and `kms:Decrypt`.

### Q24. How can Terraform prevent this incident?

Terraform can manage S3 encryption, KMS keys, and IAM policies through reviewed, version-controlled infrastructure definitions.

### Q25. How would you explain this lab in a Cloud Security Engineering interview?

I created a private Amazon S3 bucket configured with SSE-KMS encryption using a customer-managed KMS key.

I created an application IAM role with S3 upload and download permissions and the required KMS cryptographic permissions.

I first verified that the application could upload and download encrypted invoices successfully.

Next, I deliberately removed `kms:GenerateDataKey` while preserving `s3:PutObject`.

The S3 upload failed with AccessDenied.

I investigated the IAM role, bucket encryption configuration, KMS key state, key policy, and policy simulation results.

After identifying the missing KMS permission, I restored it and verified successful uploads.

Then I removed `kms:Decrypt` while preserving `s3:GetObject`.

The application could no longer download the SSE-KMS encrypted invoice.

I verified that the object existed and that S3 permissions remained intact.

I restored `kms:Decrypt` and confirmed successful downloads.

Finally, I reviewed available CloudTrail evidence, verified recovery, deleted the S3 and IAM resources, and scheduled deletion of the disposable KMS key.

This demonstrated AWS S3 security, SSE-KMS authorization, IAM troubleshooting, controlled fault injection, root cause analysis, and least-privilege incident remediation.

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
│   ├── README.md
│   ├── .gitignore
│   ├── role-trust.json
│   ├── policy-healthy.json
│   ├── policy-fault-put.json
│   ├── policy-fault-get.json
│   ├── s3-encryption.json
│   ├── lab06-resources.env
│   ├── invoice.txt
│   ├── downloaded-invoice.txt
│   │
│   └── evidence/
│       ├── kms-key-created.json
│       ├── kms-key-baseline.json
│       ├── kms-key-policy-baseline.json
│       ├── bucket-public-access.json
│       ├── bucket-encryption-baseline.json
│       ├── iam-role-created.json
│       ├── iam-role-baseline.json
│       ├── iam-policy-baseline.json
│       ├── assumed-role.json
│       ├── app-identity.json
│       ├── baseline-put.json
│       ├── baseline-get.json
│       ├── baseline-head-object.json
│       ├── iam-policy-fault-put.json
│       ├── fault-put-start.txt
│       ├── fault-put-response.json
│       ├── fault-put-error.txt
│       ├── bucket-encryption-fault-put.json
│       ├── kms-key-during-fault.json
│       ├── kms-key-policy-investigation.json
│       ├── iam-simulation-fault-put.json
│       ├── iam-policy-put-restored.json
│       ├── recovery-put.json
│       ├── recovery-put-head.json
│       ├── iam-policy-fault-get.json
│       ├── fault-get-start.txt
│       ├── object-during-get-fault.json
│       ├── fault-get-response.json
│       ├── fault-get-error.txt
│       ├── iam-simulation-fault-get.json
│       ├── iam-simulation-s3-get.json
│       ├── iam-policy-recovery.json
│       ├── recovery-get.json
│       ├── final-put.json
│       ├── final-head.json
│       ├── final-get.json
│       ├── recovery-completed.txt
│       ├── cloudtrail-generate-data-key.json
│       ├── cloudtrail-decrypt.json
│       ├── cloudtrail-iam-policy-changes.json
│       ├── key-deletion-scheduled.json
│       └── key-pending-deletion.json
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
06-s3-sse-kms-permission-failure/
├── README.md
└── .gitignore
```

Generated IAM policies, credentials, local invoices, and private evidence are excluded from Git.

The README provides the complete AWS CLI workflow required to reproduce both incidents.

### Skills Demonstrated

- Amazon S3.
- AWS Key Management Service.
- SSE-KMS encryption.
- Customer-managed KMS keys.
- Envelope encryption.
- S3 default bucket encryption.
- S3 Block Public Access.
- S3 Bucket Keys.
- IAM application roles.
- AWS STS temporary credentials.
- IAM identity-based permissions.
- KMS key policies.
- `s3:PutObject`.
- `s3:GetObject`.
- `kms:GenerateDataKey`.
- `kms:Decrypt`.
- `kms:DescribeKey`.
- S3 encryption metadata investigation.
- AWS CLI v2.
- WSL2 Ubuntu.
- Bash scripting.
- jq JSON analysis.
- IAM policy simulation.
- CloudTrail investigation.
- Controlled IAM fault injection.
- Root cause analysis.
- Least-privilege remediation.
- Recovery verification.
- Safe AWS resource cleanup.

### Lessons Learned

This lab demonstrates that successful SSE-KMS encrypted object operations depend on both Amazon S3 and AWS KMS authorization.

We created a private S3 bucket and configured default SSE-KMS encryption with a customer-managed KMS key.

We established successful object uploads and downloads using a dedicated application IAM role.

Then we simulated two different authorization failures.

The first failure occurred when `kms:GenerateDataKey` was removed from the application role.

Although `s3:PutObject` remained allowed, the encrypted upload failed.

The second failure occurred when `kms:Decrypt` was removed.

Although `s3:GetObject` remained allowed, the application could not retrieve the encrypted object's plaintext.

We investigated the failures using IAM policy inspection, KMS key metadata, S3 encryption configuration, authorization simulation, and available CloudTrail evidence.

Finally, we restored the missing KMS permissions and verified successful uploads and downloads.

### Final Outcome

| Item | Expected Result |
|---|---|
| Incident ID | INC-KMS-006 |
| Scenario | S3 SSE-KMS Permission Failure |
| AWS Region | us-east-1 |
| S3 bucket | Private |
| Bucket encryption | SSE-KMS |
| KMS key | Customer-managed |
| Application role | kms-lab06-app-role |
| Baseline | Successful PutObject and GetObject |
| Fault 1 | Missing kms:GenerateDataKey |
| Fault 1 result | PutObject AccessDenied |
| Fault 2 | Missing kms:Decrypt |
| Fault 2 result | GetObject AccessDenied |
| Root causes | Missing KMS cryptographic permissions |
| Remediation | Restore least-privilege IAM policy |
| Recovery | Successful upload and download |
| Security | Bucket private; key access scoped |
| Cleanup | S3/IAM deleted; KMS deletion scheduled |
| Incident Status | Resolved after verification |

### Final Conclusion

SSE-KMS introduces an additional authorization layer between applications and encrypted Amazon S3 objects.

An application with S3 object permissions may still fail to upload or download objects if it lacks the corresponding KMS permissions.

Cloud Engineers and Cloud Security Engineers must understand how S3 and KMS work together to provide encrypted object storage.

**Key Takeaway: For SSE-KMS access failures, investigate both S3 authorization and KMS authorization. Standard encrypted uploads require `kms:GenerateDataKey`, and encrypted downloads require `kms:Decrypt`.**

---

## Official AWS Documentation

- [AWS KMS Developer Guide](https://docs.aws.amazon.com/kms/latest/developerguide/overview.html)
- [Using SSE-KMS with Amazon S3](https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingKMSEncryption.html)
- [Amazon S3 Default Encryption](https://docs.aws.amazon.com/AmazonS3/latest/userguide/default-bucket-encryption.html)
- [Troubleshooting S3 AccessDenied](https://docs.aws.amazon.com/AmazonS3/latest/userguide/troubleshoot-403-errors.html)
- [S3 Bucket Keys](https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucket-key.html)
- [AWS KMS Key Policies](https://docs.aws.amazon.com/kms/latest/developerguide/key-policies.html)
- [AWS KMS IAM Policies](https://docs.aws.amazon.com/kms/latest/developerguide/iam-policies.html)
- [CloudTrail S3 Events](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html)
- [CloudTrail KMS Logging](https://docs.aws.amazon.com/kms/latest/developerguide/logging-using-cloudtrail.html)
- [AWS CLI — PutObject](https://docs.aws.amazon.com/cli/latest/reference/s3api/put-object.html)
- [AWS CLI — GetObject](https://docs.aws.amazon.com/cli/latest/reference/s3api/get-object.html)
- [AWS CLI — PutBucketEncryption](https://docs.aws.amazon.com/cli/latest/reference/s3api/put-bucket-encryption.html)
- [AWS KMS Key Deletion](https://docs.aws.amazon.com/kms/latest/developerguide/deleting-keys.html)
- [AWS KMS Pricing](https://aws.amazon.com/kms/pricing/)
- [Amazon S3 Pricing](https://aws.amazon.com/s3/pricing/)