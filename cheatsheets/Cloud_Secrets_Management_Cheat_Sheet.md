# Cloud Secrets Management Cheat Sheet

## Introduction

Cloud providers offer managed secrets services, such as [AWS Secrets Manager](https://docs.aws.amazon.com/secretsmanager/latest/userguide/intro.html), [Google Cloud Secret Manager](https://cloud.google.com/secret-manager/docs), and [Azure Key Vault](https://learn.microsoft.com/en-us/azure/key-vault/general/overview), that integrate with the platform's identity and access management (IAM) and audit logging. This cheat sheet covers four topics for secrets in the cloud:

- Choosing a secret management service
- Envelope and client-side encryption
- Identity and access management (IAM)
- API limits

For general guidance on secret lifecycle, rotation, auditing, and incident response, see the [Secrets Management Cheat Sheet](Secrets_Management_Cheat_Sheet.md). For pipeline secrets, see the [CI/CD Security Cheat Sheet](CI_CD_Security_Cheat_Sheet.md).

## Choosing a Secret Management Service

When selecting a secret management solution in cloud environments, prioritize designated secret management services over general-purpose configuration stores. Key capabilities to evaluate and require:

- **Granular access control**: Support for fine-grained, least-privilege IAM policies scoped to individual secrets or secret versions rather than account-wide access.
- **Automated rotation support**: Native lifecycle hooks or integration with automated functions to rotate credentials periodically and on demand, enabling phased or dual-credential rotation patterns to minimize service disruption. Prefer native provider rotation when suitable. When custom rotation functions are required, ensure the function's privileged execution role can only be assumed by that rotation function.
- **Strong encryption at rest and in transit**: Enforced TLS for all API communication and robust encryption at rest, including support for customer-managed keys (CMK) when policy requires organizational control over root keys.
- **Centralized audit logging**: Comprehensive logging of secret creation, read, modification, and access attempts integrated with organizational audit trails and alerting.
- **Version tracking and recovery capabilities**: Support for secret versioning to safely deploy and rotate credentials, alongside rollback and recovery options to prevent accidental data loss.

### Native Cloud Provider Services

Major cloud providers offer native managed secrets services designed to integrate directly with their platform identity and access management (IAM) and centralized audit logging infrastructure. When operating primarily within a single cloud provider, using these native services helps reduce operational complexity compared to running self-managed vault instances. However, native services vary in their feature sets, encryption models, and automation support. Teams should evaluate each provider offering against their security and operational requirements, distinguishing dedicated secrets managers from general configuration stores that may lack built-in rotation or default encryption:

- **Amazon Web Services (AWS)**: [AWS Secrets Manager](https://docs.aws.amazon.com/secretsmanager/latest/userguide/intro.html) provides dedicated secrets storage, fine-grained IAM scoping, and automated rotation (see [AWS Secrets Manager best practices](https://docs.aws.amazon.com/secretsmanager/latest/userguide/best-practices.html)), contrasted with [AWS Systems Manager Parameter Store](https://docs.aws.amazon.com/systems-manager/latest/userguide/systems-manager-parameter-store.html) for general configuration.
- **Google Cloud Platform (GCP)**: [Google Cloud Secret Manager](https://cloud.google.com/secret-manager/docs) provides centralized secrets management with IAM-based access control and versioning (see [Google Cloud Secret Manager best practices](https://cloud.google.com/secret-manager/docs/best-practices)).
- **Microsoft Azure**: [Azure Key Vault](https://learn.microsoft.com/en-us/azure/key-vault/general/overview) provides centralized secrets, keys, and certificate storage with Azure role-based access control (RBAC) integration (see [Azure Key Vault best practices](https://learn.microsoft.com/en-us/azure/key-vault/general/best-practices)).

### Hardware Security Modules (HSMs)

A [Hardware Security Module (HSM)](https://docs.aws.amazon.com/cloudhsm/latest/userguide/introduction.html) is a hardened, tamper-resistant physical device designed to securely generate, store, and manage cryptographic keys and perform cryptographic operations. HSMs protect cryptographic keys rather than managing application credential lifecycles, access leasing, or automated secret rotation; they complement, rather than replace, secrets management services. Cryptographic-module validation (such as Federal Information Processing Standard (FIPS) 140 validation) and dedicated single-tenant custody are distinct requirements. For example, AWS Key Management Service (KMS) uses FIPS 140-validated HSMs in its [standard key stores](https://docs.aws.amazon.com/kms/latest/developerguide/key-store-overview.html). AWS KMS [custom key stores](https://docs.aws.amazon.com/kms/latest/developerguide/key-store-overview.html) support requirements for dedicated HSM control, but introduce additional operational complexity. A dedicated HSM is only warranted when explicit regulatory, contractual, or security policies mandate single-tenant hardware custody or direct cryptographic domain control, as dedicated HSM appliances introduce substantial management, clustering, and disaster-recovery overhead compared to standard key stores.

### Confidential Computing and Enclaves

Confidential computing and enclave technologies provide hardware-isolated execution environments to protect secrets in memory during processing. Isolation boundaries and threat models vary by platform architecture: while certain hardware-enforced memory-encryption models isolate workloads from host administrators and adjacent tenants, other enclave models rely on the platform hypervisor for partitioning and isolation. Never release secrets or decryption keys to an isolated environment until cryptographic attestation has been verified. The relying party or key management system must, in accordance with approved appraisal policies, cryptographically verify evidence of the approved workload's identity and configuration and ensure that the evidence is fresh. Nonce-based freshness verification can help prevent replay attacks. For architectural patterns separating attesters, verifiers, and relying parties, see [RFC 9334, Section 2.3: Confidential Data Protection](https://datatracker.ietf.org/doc/html/rfc9334#section-2.3).

### Other clouds, Multi-cloud, and Cloud agnostic

Managing secrets across multiple cloud providers introduces distinct operational and security challenges: disparate APIs, varying access control models, inconsistent rotation mechanisms, and fragmented audit logging across providers.

To address these challenges and avoid vendor lock-in, consider using a cloud-agnostic secrets management solution that can operate across all your cloud environments (and on-premises). A centralized, cloud-agnostic solution allows you to:

- Standardize security policies and access controls across different platforms using least-privilege principles.
- Automate key and secret rotation consistently across environments rather than maintaining separate per-provider workflows.
- Centralize audit logging and monitoring to detect secret extraction or abnormal access patterns across all clouds.

There are open-source and commercial solutions available. Some examples are:

- [CyberArk Conjur](https://www.conjur.org/)
- [HashiCorp Vault](https://www.vaultproject.io/)
- [Pulumi ESC](https://www.pulumi.com/esc/)

## Envelope and Client-Side Encryption

This section covers how a secret is encrypted and how you can manage the keys for that encryption in the cloud.

### Client-side encryption versus server-side encryption

Server-side encryption of secrets ensures that the cloud provider takes care of the encryption of the secret in storage. The secret is then safeguarded against compromise while at rest. Encryption at rest often does not require additional work other than selecting the key to encrypt it with (see [Bring Your Own Key versus Cloud Provider Key](#bring-your-own-key-versus-cloud-provider-key)). However, when you submit the secret to another service, it will no longer be encrypted. It is decrypted before sharing with the intended service or human user.

Encrypt secrets at the producer so only the intended consumer can decrypt them. Where both endpoints support post-quantum Open Pretty Good Privacy (OpenPGP), use the composite ML-KEM encryption keys in [RFC 9980](https://www.rfc-editor.org/rfc/rfc9980.html). If either endpoint requires classical OpenPGP, assume recorded ciphertext can be retained for later decryption and deliver long-lived secrets through a post-quantum protected channel.

### Bring Your Own Key versus Cloud Provider Key

When you encrypt a secret at rest, the question is: which key do you want to use? The less trust you have in the cloud provider, the more you will want to manage yourself. Keep in mind that a key you manage or import still lives in the provider's key management service: with server-side encryption, the provider's secrets service decrypts the secret and handles the plaintext. If the provider must not be able to see a secret, use [client-side encryption](#client-side-encryption-versus-server-side-encryption) with decryption keys that you control outside the provider.

Often, you can either encrypt a secret with a key managed at the secrets management service or use a key management solution from the cloud provider to encrypt the secret. The key offered through the key management solution of the cloud provider is either provider-managed, where the provider controls its policy, rotation and lifecycle, or customer-managed (CMK), where you do. A CMK is usually generated inside the provider's KMS or a cloud HSM it supports. Only when you generate the key material yourself and import it is it "bring your own key" (BYOK), so a KMS-generated CMK does not satisfy a policy that requires externally generated key material.
You then use either the provider-managed key or your CMK to encrypt the data key of the secrets management solution. The data key, in turn, encrypts the secret. By managing the CMK, you have control over the data key at the secrets management solution.

While importing your own key material can generally be done with all providers ([AWS](https://docs.aws.amazon.com/kms/latest/developerguide/importing-keys.html), [Azure](https://docs.microsoft.com/en-us/azure/key-vault/keys/byok-specification), [GCP](https://cloud.google.com/kms/docs/key-import)), unless you know what you are doing and your threat model and policy require this, this is not a recommended solution due to its complexity and difficulty of use.

## Identity and Access Management (IAM)

IAM applies to both on-premises and cloud setups: to effectively manage secrets, you need to set up suitable access policies and roles. Setting this up goes beyond policies regarding secrets; it should include hardening the full IAM setup, as it could otherwise allow for privilege escalation attacks. Ensure you never allow open "pass role" privileges (see [AWS iam:PassRole](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_passrole.html)) or unrestricted IAM creation privileges, as these can use or create credentials that have access to the secrets. Next, make sure you tightly control what can impersonate a service account (see [Google Cloud service account impersonation](https://cloud.google.com/iam/docs/service-account-impersonation) and [best practices for using service accounts](https://cloud.google.com/iam/docs/best-practices-service-accounts)): are your machines' roles accessible by an attacker exploiting your server? Can service roles from the data-pipeline tooling access the secrets easily? Ensure you include IAM for every cloud component in your threat model (e.g., ask yourself: how can you do elevation of privileges with this component?).

Leverage the temporality of the IAM principals effectively: e.g., ensure that only specific roles and service accounts that require it can access the secrets. Monitor these accounts so that you can tell who or what used them to access the secrets.

Next, make sure that you scope access to your secrets: one should not be simply allowed to access all secrets. In GCP and AWS, you can create fine-grained access policies to ensure that a principal cannot access all secrets at once. For Azure Key Vault, use the recommended [Azure RBAC permission model](https://learn.microsoft.com/en-us/azure/key-vault/general/rbac-guide) with least-privilege roles. Azure RBAC supports role assignments at the scope of individual keys, secrets, and certificates for limited sharing scenarios, but Microsoft recommends [separate vaults per application and environment](https://learn.microsoft.com/en-us/azure/key-vault/general/secure-key-vault) as the primary security boundary.

## API Limits

Cloud services can generally provide a limited amount of API calls over a given period. You could potentially cause a denial of service (DoS) against yourself when you run into these limits. Most of these limits apply per account, project, or subscription, so spread workloads to limit your blast radius accordingly. Additionally, some services may support data key caching, preventing load on the key management service API (see, for example, [AWS data key caching](https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/data-key-caching.html)). Some services can leverage built-in data key caching. [S3 is one such example](https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucket-key.html).

## References

- [AWS Secrets Manager: Best practices](https://docs.aws.amazon.com/secretsmanager/latest/userguide/best-practices.html)
- [Google Cloud Secret Manager: Best practices](https://cloud.google.com/secret-manager/docs/best-practices)
- [Azure Key Vault: Best practices](https://learn.microsoft.com/en-us/azure/key-vault/general/best-practices)
