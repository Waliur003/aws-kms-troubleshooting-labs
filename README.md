# AWS KMS Troubleshooting Labs

**Production-Style AWS Cloud Engineering & Cloud Security Engineering Troubleshooting**

## Overview

This repository contains 10 hands-on AWS Key Management Service (AWS KMS) troubleshooting labs designed to simulate real-world cloud security incidents.

AWS KMS is a managed service used to create, manage, and control cryptographic keys that protect data across AWS services and applications.

Cloud Engineers and Cloud Security Engineers commonly work with AWS KMS when implementing encryption, managing key access, securing application data, investigating access-denied errors, and protecting services such as Amazon S3, Amazon EBS, Amazon RDS, and AWS Lambda.

However, encryption failures can occur because of incorrect IAM policies, KMS key policies, disabled keys, missing permissions, incorrect key identifiers, grants, or encryption context mismatches.

This repository focuses on investigating these failures using AWS CLI, Linux, IAM policy analysis, CloudTrail, and production-style incident response techniques.

Each lab follows a structured troubleshooting workflow:

1. Understand the production incident.
2. Build a healthy AWS environment.
3. Verify successful encryption or decryption.
4. Introduce a controlled failure.
5. Investigate the problem using AWS CLI.
6. Collect and analyze evidence.
7. Identify the root cause.
8. Implement least-privilege remediation.
9. Verify successful recovery.
10. Document security findings and safely clean up resources.

**Primary Goal:** Develop practical AWS KMS troubleshooting, encryption security, IAM authorization, and incident response skills for Cloud Engineer and Cloud Security Engineer roles.

---

## 01. Repository Objectives

This repository covers:

- AWS Key Management Service fundamentals.
- Symmetric KMS keys.
- KMS key IDs and ARNs.
- KMS aliases.
- IAM identity-based policies.
- KMS key policies.
- KMS grants.
- AWS KMS authorization.
- `kms:Encrypt`.
- `kms:Decrypt`.
- `kms:GenerateDataKey`.
- `kms:DescribeKey`.
- KMS key states.
- Disabled keys.
- Key rotation.
- Encryption contexts.
- Envelope encryption.
- Amazon S3 SSE-KMS integration.
- Cross-account KMS permissions.
- CloudTrail audit investigation.
- AWS CLI troubleshooting.
- Controlled fault injection.
- Root cause analysis.
- Least-privilege remediation.
- Secure resource cleanup.
- Production incident documentation.

---

## 02. Troubleshooting Labs

| Lab | Troubleshooting Scenario | Primary Focus |
|---|---|---|
| 01 | KMS Key AccessDenied | IAM and KMS permission troubleshooting |
| 02 | Incorrect Key Policy | Key policy authorization and remediation |
| 03 | KMS Decrypt Failure | Ciphertext and decryption investigation |
| 04 | Disabled KMS Key | Key state and service availability |
| 05 | KMS Key Not Found | Key IDs, aliases, ARNs, and Regions |
| 06 | S3 SSE-KMS Permission Failure | S3 and KMS service integration |
| 07 | Cross-Account KMS Access | Multi-account key authorization |
| 08 | KMS Grant Misconfiguration | Grant permissions and constraints |
| 09 | KMS Key Rotation Investigation | Rotation configuration and audit analysis |
| 10 | KMS Encryption Context Mismatch | Encryption context and authenticated decryption |

The labs progress from basic KMS permission failures to more advanced encryption and multi-account security scenarios.

---

## 03. Production Architecture

### General AWS KMS Architecture

```text
                  AWS Account
                       |
                       v
                IAM Principal
                       |
                       v
                AWS KMS Request
                       |
                       v
             Authorization Evaluation
                       |
          +------------+------------+
          |            |            |
          v            v            v
     IAM Policy    Key Policy    KMS Grant
          |            |            |
          +------------+------------+
                       |
                       v
               AWS KMS Key
                       |
                       v
             Cryptographic Operation
                       |
           +-----------+-----------+
           |                       |
           v                       v
        Encrypt                 Decrypt
           |                       |
           v                       v
    Encrypted Data          Authorized Access
                       |
                       v
                 CloudTrail
```

### Key Components

| Component | Responsibility |
|---|---|
| AWS KMS | Performs supported cryptographic operations |
| KMS Key | Protects cryptographic key material |
| IAM Policy | Controls identity permissions |
| KMS Key Policy | Controls access to a KMS key |
| KMS Grant | Delegates specific KMS operations |
| KMS Alias | Provides a friendly reference to a key |
| Encryption Context | Provides authenticated key-value metadata |
| CloudTrail | Audits supported KMS API activity |
| Amazon S3 | Uses KMS for SSE-KMS encryption |
| AWS CLI | Provides operational and diagnostic access |

---

## 04. Understanding AWS KMS Authorization

AWS KMS has a distinct authorization model.

Access to a customer-managed KMS key depends on the applicable permissions, which may include:

- KMS key policies.
- IAM identity-based policies.
- KMS grants.
- AWS Organizations service control policies.
- Other applicable security controls.

### IAM Policy

An IAM identity-based policy may grant permission such as:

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

However, an IAM permission by itself does not guarantee access.

The KMS key policy must also permit the access directly or permit the account to delegate access using IAM policies.

### KMS Key Policy

A KMS key policy is a resource-based policy attached to a KMS key.

It determines how the key can be administered and used.

### KMS Grants

A KMS grant allows an authorized principal to use a KMS key for specific operations.

Grants are commonly used by AWS services to access encrypted resources on behalf of applications.

### Security Principle

**Always investigate the KMS key policy, IAM permissions, grants, and applicable organizational restrictions before changing authorization.**

---

## 05. Standard Troubleshooting Workflow

Every lab uses the same production-style incident response process.

```text
Production Incident Detected
            |
            v
Identify Failed KMS Operation
            |
            v
Verify AWS Account and Region
            |
            v
Inspect KMS Key State
            |
            v
Inspect IAM Permissions
            |
            v
Inspect KMS Key Policy
            |
            v
Inspect Grants and Constraints
            |
            v
Review CloudTrail Events
            |
            v
Identify Root Cause
            |
            v
Apply Least-Privilege Remediation
            |
            v
Verify Successful Operation
            |
            v
Document Incident and Cleanup
```

### Investigation Questions

- Which AWS account is making the request?
- Which AWS Region contains the KMS key?
- Which IAM principal is making the request?
- Which KMS API operation failed?
- Is the KMS key enabled?
- Does the key policy authorize the operation?
- Does the IAM policy allow the operation?
- Is a KMS grant involved?
- Is an encryption context required?
- Is the request being made through another AWS service?
- Are there explicit denies?
- Are organizational policies restricting access?

---

## 06. Lab 01 — KMS Key AccessDenied

### Production Scenario

An application attempts to encrypt data using a customer-managed KMS key.

AWS KMS returns an authorization error.

### Example Error

```text
AccessDeniedException

User is not authorized to perform:
kms:Encrypt
```

### Troubleshooting Focus

- IAM principal identification.
- `kms:Encrypt` authorization.
- KMS key policy evaluation.
- IAM policy inspection.
- CloudTrail investigation.
- Least-privilege remediation.

### Expected Outcome

Identify the missing or restrictive authorization and restore permitted encryption.

**Folder:** `01-kms-key-accessdenied/`

---

## 07. Lab 02 — Incorrect Key Policy

### Production Scenario

A KMS key policy deployment removes or changes access required by an application or administrative role.

The authorized identity can no longer perform the intended KMS operation.

### Troubleshooting Focus

- `GetKeyPolicy`.
- `PutKeyPolicy`.
- Key policy statements.
- IAM principals.
- Key administrator permissions.
- Resource-based authorization.
- Policy comparison.
- Safe recovery.

### Expected Outcome

Identify the incorrect statement and restore the appropriate key policy without granting unnecessary permissions.

**Folder:** `02-incorrect-key-policy/`

---

## 08. Lab 03 — KMS Decrypt Failure

### Production Scenario

An application receives encrypted ciphertext but cannot decrypt it using AWS KMS.

### Possible Causes

- Missing `kms:Decrypt` permission.
- Incorrect KMS key.
- Invalid ciphertext.
- Incorrect encryption context.
- Disabled or unavailable key.
- Cross-account authorization restrictions.

### Troubleshooting Focus

- `kms:Decrypt`.
- Ciphertext handling.
- Key identification.
- Key state inspection.
- Authorization analysis.
- CloudTrail investigation.

### Expected Outcome

Identify the decryption failure and successfully recover the original test plaintext.

**Folder:** `03-kms-decrypt-failure/`

---

## 09. Lab 04 — Disabled KMS Key

### Production Scenario

An application relies on an encrypted resource protected by a KMS key.

The key is disabled, preventing cryptographic operations that require it.

### Example Error

```text
DisabledException
```

### Troubleshooting Focus

- `DescribeKey`.
- Key state.
- `DisableKey`.
- `EnableKey`.
- Application availability.
- CloudTrail key-state changes.
- Recovery verification.

### Expected Outcome

Identify the disabled key and restore its intended operational state.

**Folder:** `04-disabled-kms-key/`

---

## 10. Lab 05 — KMS Key Not Found

### Production Scenario

An application attempts to use a KMS key but AWS cannot locate the referenced key.

### Example Error

```text
NotFoundException
```

### Possible Causes

- Incorrect key ID.
- Incorrect key ARN.
- Incorrect alias.
- Wrong AWS Region.
- Wrong AWS account.
- Deleted key.
- Invalid application configuration.

### Troubleshooting Focus

- `ListKeys`.
- `ListAliases`.
- `DescribeKey`.
- Key ARN validation.
- Region investigation.
- Account verification.

### Expected Outcome

Identify the incorrect key reference and restore access using the valid KMS key identifier.

**Folder:** `05-kms-key-not-found/`

---

## 11. Lab 06 — S3 SSE-KMS Permission Failure

### Production Scenario

An application attempts to upload or retrieve objects from an Amazon S3 bucket using SSE-KMS.

The S3 request fails because the required KMS authorization is missing.

### Architecture

```text
Application
     |
     v
Amazon S3
     |
     v
SSE-KMS Encryption
     |
     v
Customer-Managed KMS Key
     |
     v
IAM and KMS Authorization
     |
     v
Encrypted S3 Object
```

### Troubleshooting Focus

- S3 SSE-KMS encryption.
- `kms:GenerateDataKey`.
- `kms:Decrypt`.
- S3 bucket encryption configuration.
- IAM policies.
- KMS key policies.
- AWS service integration.
- CloudTrail evidence.

### Expected Outcome

Restore the required KMS authorization and verify successful encrypted object operations.

**Folder:** `06-s3-sse-kms-permission-failure/`

---

## 12. Lab 07 — Cross-Account KMS Access

### Production Scenario

An application in Account A needs to use a customer-managed KMS key in Account B.

The KMS operation fails because cross-account access has not been configured correctly.

### Architecture

```text
          AWS Account A
     +----------------------+
     |                      |
     | Application Role     |
     |        |             |
     |        v             |
     | IAM Authorization    |
     |                      |
     +-----------|----------+
                 |
                 v
         Cross-Account KMS
                 |
                 v
          AWS Account B
     +----------------------+
     |                      |
     | KMS Key Policy       |
     |        |             |
     |        v             |
     | Customer-Managed Key |
     |        |             |
     |        v             |
     | KMS Operation        |
     |                      |
     +----------------------+
```

### Troubleshooting Focus

- Two AWS accounts.
- Cross-account IAM roles.
- KMS key resource policies.
- Cross-account authorization.
- Supported KMS operations.
- Key ARNs.
- CloudTrail investigation.
- Least-privilege remediation.

### Expected Outcome

Restore approved cross-account cryptographic access.

**Folder:** `07-cross-account-kms-access/`

---

## 13. Lab 08 — KMS Grant Misconfiguration

### Production Scenario

An AWS service or application relies on a KMS grant to perform a cryptographic operation.

The required operation is missing from the grant, or the grant constraints do not match the request.

### Troubleshooting Focus

- `CreateGrant`.
- `ListGrants`.
- `RevokeGrant`.
- `RetireGrant`.
- Grant operations.
- Grant constraints.
- Encryption context.
- Grant tokens.
- Service-integrated encryption.

### Expected Outcome

Identify the incorrect grant configuration and restore authorized cryptographic access.

**Folder:** `08-kms-grant-misconfiguration/`

---

## 14. Lab 09 — KMS Key Rotation Investigation

### Production Scenario

A security team investigates whether a customer-managed KMS key is configured for the expected rotation policy.

### Troubleshooting Focus

- Automatic key rotation.
- `GetKeyRotationStatus`.
- `EnableKeyRotation`.
- Rotation periods.
- Rotation eligibility.
- Key metadata.
- CloudTrail auditing.
- Security compliance.

### Expected Outcome

Determine the actual rotation configuration and remediate an incorrect rotation setting when supported.

### Important

Automatic rotation of supported AWS KMS key material does not change the logical KMS key ID or ARN.

Applications can continue using ciphertext encrypted under previous key-material versions while the key remains usable.

**Folder:** `09-kms-key-rotation-investigation/`

---

## 15. Lab 10 — KMS Encryption Context Mismatch

### Production Scenario

An application encrypts data using AWS KMS with an encryption context.

During decryption, the application supplies an incorrect encryption context.

AWS KMS cannot authenticate the ciphertext with the supplied context.

### Example

Encryption context:

```json
{
  "Application": "OrderService",
  "Environment": "Production"
}
```

Incorrect decryption context:

```json
{
  "Application": "OrderService",
  "Environment": "Development"
}
```

### Troubleshooting Focus

- Encryption context.
- Authenticated encryption.
- `kms:Encrypt`.
- `kms:Decrypt`.
- `InvalidCiphertextException`.
- Context comparison.
- Cryptographic integrity.
- Correct decryption parameters.

### Expected Outcome

Identify the context mismatch and successfully decrypt the test ciphertext with the original encryption context.

**Folder:** `10-kms-encryption-context-mismatch/`

---

## 16. Repository Structure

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
    └── README.md
```

Each individual lab README documents its own incident, architecture, fault injection, troubleshooting evidence, root cause, remediation, verification, and cleanup.

---

## 17. Prerequisites

### Required Environment

- AWS account with appropriate lab permissions.
- WSL2 Ubuntu.
- AWS CLI v2.
- Bash.
- jq.
- AWS IAM permissions for creating and managing designated KMS lab resources.

### Verify Tools

```bash
aws --version

jq --version

aws sts get-caller-identity
```

### Configure AWS Region

```bash
export AWS_REGION="us-east-1"

export AWS_DEFAULT_REGION="$AWS_REGION"

export AWS_PAGER=""
```

### Recommended AWS Skills

Before starting the labs, understand:

- Basic IAM policies.
- IAM roles.
- AWS CLI authentication.
- AWS Regions and accounts.
- JSON policy documents.
- Amazon S3 fundamentals.
- Encryption at rest.
- Linux command-line operations.

---

## 18. AWS KMS CLI Troubleshooting Commands

### Identify Current AWS Identity

```bash
aws sts get-caller-identity
```

### List KMS Keys

```bash
aws kms list-keys \
  --region us-east-1
```

### List Aliases

```bash
aws kms list-aliases \
  --region us-east-1
```

### Describe a KMS Key

```bash
aws kms describe-key \
  --key-id KEY_ID \
  --region us-east-1
```

### Retrieve Key Policy

```bash
aws kms get-key-policy \
  --key-id KEY_ID \
  --policy-name default \
  --region us-east-1
```

### List Grants

```bash
aws kms list-grants \
  --key-id KEY_ID \
  --region us-east-1
```

### Inspect Key Rotation

```bash
aws kms get-key-rotation-status \
  --key-id KEY_ID \
  --region us-east-1
```

### Inspect KMS Key State

```bash
aws kms describe-key \
  --key-id KEY_ID \
  --query 'KeyMetadata.KeyState' \
  --output text \
  --region us-east-1
```

Replace `KEY_ID` with the correct lab-specific KMS key ID or ARN.

---

## 19. Cloud Security Engineering Considerations

### Least Privilege

Grant only the KMS permissions required for each operation.

### Key Policy Security

Review key policies before modification.

Incorrect changes can remove administrative or application access.

### CloudTrail Auditing

Investigate key-policy changes, cryptographic API activity, grant changes, and key state modifications.

### Cross-Account Security

Use narrowly scoped IAM permissions and KMS key policies.

### Encryption Context

Use consistent encryption context metadata where required.

Do not treat encryption context values as secrets.

### Key Rotation

Monitor rotation settings for supported keys and investigate configuration drift.

### Key Availability

Monitor disabled keys and pending-deletion states.

### Infrastructure as Code

Use Terraform or CloudFormation to manage repeatable configurations.

### Security Monitoring

Consider AWS CloudTrail, Amazon CloudWatch, and AWS Config for auditing and compliance monitoring.

---

## 20. Cost and Cleanup Considerations

AWS KMS may charge for customer-managed keys, API requests, and certain key management capabilities.

Additional charges may apply for integrated AWS services such as Amazon S3 and CloudTrail log storage.

### Important KMS Cleanup Warning

Deleting an AWS KMS key is not immediate.

For customer-managed KMS keys, AWS generally requires a waiting period of **7 to 30 days** before permanent deletion.

Scheduled deletion is not the same as completed deletion.

Permanently deleting a KMS key can make data encrypted under that key unrecoverable.

### Lab Safety Rules

- Never schedule deletion of production keys.
- Never modify unrelated customer-managed keys.
- Use dedicated lab key aliases and tags.
- Verify key IDs and ARNs before modifying key states.
- Preserve necessary encryption evidence.
- Remove temporary S3 objects and other resources.
- Schedule deletion only for disposable lab keys after verifying they are no longer needed.
- Track keys that remain in a pending-deletion state.

### Cost Management

Use small test payloads and remove lab resources after completing each exercise.

---

## 21. Production Incident Documentation Standard

Each troubleshooting lab follows a consistent documentation structure.

### Incident Information

- Incident ID.
- Severity.
- AWS account and Region.
- Affected service.
- Business impact.
- Symptoms.
- Expected and actual behavior.

### Architecture

- Healthy architecture.
- Faulty architecture.
- Component responsibilities.
- Permission flow.

### Hands-On Lab

- Prerequisites.
- AWS CLI environment.
- Resource creation.
- Healthy baseline.
- Fault injection.
- Investigation.
- Evidence collection.
- Remediation.
- Verification.
- Cleanup.

### Root Cause Analysis

- Root cause summary.
- Five Whys.
- IAM and key-policy analysis.
- Security impact.
- Prevention recommendations.

### Interview Preparation

- KMS concepts.
- Production troubleshooting questions.
- AWS security considerations.
- Incident explanation.

---

## 22. Skills Demonstrated

### AWS Cloud Engineering

- AWS KMS.
- Amazon S3.
- AWS IAM.
- AWS CloudTrail.
- AWS CLI.
- Linux troubleshooting.
- AWS account and Region management.

### Cloud Security Engineering

- Encryption at rest.
- KMS key policies.
- Identity-based permissions.
- KMS grants.
- Cross-account authorization.
- Encryption context.
- Key rotation.
- Key state management.
- Least-privilege security.
- Cloud security incident response.

### Reliability Engineering

- Controlled fault injection.
- Root cause analysis.
- Recovery verification.
- Infrastructure troubleshooting.
- Operational observability.
- Secure cleanup.
- Production incident documentation.

---

## 23. Interview Preparation

### Q1. What is AWS KMS?

AWS Key Management Service is a managed service used to create and control cryptographic keys and perform supported encryption-related operations.

### Q2. What is the difference between IAM policies and KMS key policies?

IAM policies control permissions granted to identities. KMS key policies control access to specific KMS keys and can authorize the use of IAM policies.

### Q3. Why might `kms:Decrypt` return AccessDenied?

The principal may lack authorization through the applicable IAM policies, key policy, grants, or other access controls.

### Q4. What happens when a KMS key is disabled?

Cryptographic operations requiring that key generally fail until the key is enabled again.

### Q5. What is an encryption context?

A set of nonsecret key-value pairs used as additional authenticated data in supported KMS cryptographic operations.

### Q6. What is a KMS grant?

A mechanism that delegates specific operations on a KMS key to a principal.

### Q7. How do you troubleshoot cross-account KMS access?

Verify the calling principal, target key ARN, source IAM permissions, destination key policy, supported operation, and applicable restrictions.

### Q8. What is SSE-KMS?

Server-side encryption using AWS KMS keys, commonly used to protect objects stored in Amazon S3.

### Q9. Why is CloudTrail important for AWS KMS?

CloudTrail records supported KMS API activity and helps investigate key use, authorization problems, and administrative changes.

### Q10. How would you approach a production KMS incident?

I would identify the failed operation and principal, verify the key's account, Region, and state, inspect IAM and key policies, review grants and encryption context where relevant, examine CloudTrail events, then implement the smallest safe remediation and verify the operation.

---

## 24. Final Outcome

This repository provides hands-on experience with 10 realistic AWS KMS troubleshooting scenarios.

The labs focus on identifying permission failures, key policy problems, decryption errors, key availability issues, cross-account access restrictions, grants, rotation configuration, and encryption context mismatches.

By completing these labs, engineers can strengthen their ability to troubleshoot encryption-related incidents in AWS environments.

**Key Takeaway:** AWS KMS troubleshooting requires understanding not only cryptographic operations but also IAM authorization, key policies, grants, key states, encryption context, AWS service integration, and security auditing.

---

## Official AWS Documentation

- [AWS KMS Developer Guide](https://docs.aws.amazon.com/kms/latest/developerguide/overview.html)
- [AWS KMS Key Policies](https://docs.aws.amazon.com/kms/latest/developerguide/key-policies.html)
- [AWS KMS IAM Policies](https://docs.aws.amazon.com/kms/latest/developerguide/iam-policies.html)
- [AWS KMS Grants](https://docs.aws.amazon.com/kms/latest/developerguide/grants.html)
- [AWS KMS Key States](https://docs.aws.amazon.com/kms/latest/developerguide/key-state.html)
- [AWS KMS Key Rotation](https://docs.aws.amazon.com/kms/latest/developerguide/rotate-keys.html)
- [AWS KMS Encryption Context](https://docs.aws.amazon.com/kms/latest/developerguide/encrypt_context.html)
- [AWS KMS Troubleshooting](https://docs.aws.amazon.com/kms/latest/developerguide/troubleshooting.html)
- [AWS KMS Pricing](https://aws.amazon.com/kms/pricing/)
