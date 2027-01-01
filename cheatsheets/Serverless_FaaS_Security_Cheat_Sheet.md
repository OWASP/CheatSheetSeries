# Serverless / FaaS Security Cheat Sheet

## Introduction

Serverless computing (Functions as a Service — FaaS) platforms such as AWS Lambda, Azure Functions, and Google Cloud Functions simplify application development and scaling.
However, the execution model (short-lived, event-driven functions running in managed environments) introduces unique security risks compared to traditional architectures.

This cheat sheet provides best practices to secure serverless applications and minimize attack surfaces.

## Key Risks

- Over-permissioned functions (broad IAM roles, `*` policies).
- Unvalidated event inputs (API Gateway, S3, Pub/Sub, IoT).
- Cold start data leakage (persistent state, side-channel timing).
- Function chaining abuse (compromised function invoking others).
- Shared environment risks (multi-tenant leakage, `/tmp` reuse).
- Hardcoded secrets in code or platform config.
- Excessive network access.

## Best Practices

Make these three decisions for each function, and test them in the deployed environment. Sections 1 to 3 give the related practices.

| Decision | What to restrict | How to verify |
|----------|------------------|---------------|
| What can the function access? | Give the function its own identity instead of a [shared default identity](https://docs.cloud.google.com/run/docs/securing/service-identity#default_service_account). Allow only the actions and resources it uses, without wildcards. | Using the function's identity, confirm that a required action succeeds. Confirm that a different action, and the same action on a different resource, are denied. |
| Where can the function connect? | Allow outbound traffic only to required destinations. Check the platform default: AWS Lambda functions [can reach the public internet](https://docs.aws.amazon.com/lambda/latest/dg/configuration-vpc.html#configuration-vpc-internet-access) unless you change this. | From the deployed function, confirm that a required destination is reachable and an unlisted one is not. |
| Who can invoke the function? | Allow only the intended callers and event sources. For JSON Web Tokens (JWTs), accept only an explicit [list of allowed algorithms](https://www.rfc-editor.org/rfc/rfc8725.html#section-3.1), and check the signature, expiry, [issuer](https://www.rfc-editor.org/rfc/rfc8725.html#section-3.8), [audience](https://www.rfc-editor.org/rfc/rfc8725.html#section-3.9), and the permission needed for the call. See the [JSON Web Token Cheat Sheet](JSON_Web_Token_Cheat_Sheet.md#issuer-and-audience-confusion). | Confirm that a valid call succeeds. Confirm that calls with a missing or expired token, an unexpected algorithm (including `none`), the wrong issuer or audience, or too few permissions are rejected. Repeat against the function's direct URL, if it has one, to check that the gateway cannot be bypassed. |

### 1. Principle of Least Privilege

- Assign minimal IAM permissions to each function.
- Use role-per-function (avoid shared high-privilege roles).
- Scope database/API keys to the smallest set of actions needed.

### 2. Environment Isolation

- Disable default network access unless required (e.g. outbound internet access).
- Place functions in private subnets with controlled egress.
- Isolate sensitive functions (e.g. payment, auth) from general-purpose ones.
- Separate production vs. staging environments with strict boundaries.

### 3. Secure Function Invocation

- Enforce authentication and authorization on all triggers (API Gateway, Pub/Sub, S3, IoT).
- Validate function-to-function calls with signed tokens or workload identities.
- Apply rate limiting and throttling to mitigate DoS and abuse.

### 4. Event Data Validation

- Treat all event payloads as untrusted input.
- Apply strong input validation & sanitization (length, type, format).
- Protect against common injection attacks (SQLi, XSS, JSON injection, deserialization).
- Strip unnecessary fields and metadata before processing.
- Handle parsing errors, then check type and length before format. For HTTP triggers, return a 4xx response when the body is missing, malformed, or unexpected.
- Match the whole value, not a prefix. In Python, use [`re.fullmatch`](https://docs.python.org/3/library/re.html#re.fullmatch), because `re.match` [checks only at the beginning of the string](https://docs.python.org/3/library/re.html#search-vs-match). Exclude line breaks explicitly: a negated class such as `[^@]` matches them. See [Regular Expressions](Input_Validation_Cheat_Sheet.md#regular-expressions-regex) and [Email Format Validation](Email_Validation_and_Verification_Cheat_Sheet.md#email-format-validation).

### 5. Cold Start & Execution Context Security

- Do not assume function runtime context is clean between invocations.
- Do not keep user data, event data, or per-request tokens in global or static variables, or write secrets to `/tmp`. Values in these variables and files in `/tmp` can [remain when the platform reuses the environment](https://docs.aws.amazon.com/lambda/latest/dg/lambda-runtime-environment.html#runtimes-lifecycle-shutdown). The function's own secrets may stay in memory between invocations only within the [cache limits in section 6](#6-secrets-management).
- Protect against side-channel leaks (timing differences, leftover files in /tmp).
- For sensitive workloads, enforce single-use execution environments if the platform supports it.

### 6. Secrets Management

This section covers what changes when a function's environment is reused. For access control, rotation design, and revocation, see the [Secrets Management Cheat Sheet](Secrets_Management_Cheat_Sheet.md).

**Fetch at runtime:**

- Where the target service supports it, use the function's [platform-managed identity](https://learn.microsoft.com/en-us/azure/azure-functions/security-concepts#identity-based-connections) or short-lived credentials, so there is no stored secret to fetch.
- Otherwise, read the secret from a secrets manager using the function's identity. Do not store its value in code, the deployment package, or [function environment variables](https://docs.aws.amazon.com/lambda/latest/dg/configuration-envvars.html).
- Prefer this over a platform feature that copies the secret into an environment variable at startup. Debug endpoints and dependencies that log the environment [can leak it](https://docs.cloud.google.com/secret-manager/docs/best-practices#coding-practices).
- If the platform [starts functions from a snapshot of initialized memory](https://docs.aws.amazon.com/lambda/latest/dg/snapstart.html), [fetch secrets after the restore](https://docs.aws.amazon.com/lambda/latest/dg/snapstart.html#snapstart-compatibility). Otherwise, the snapshot contains the secret, and new environments start with that old value.

**Limit cache lifetime:**

- Fetching on every invocation gives the freshest value. If latency, cost, or request limits rule that out, cache the secret in memory with a maximum age.
- Check the age each time the secret is used. Do not rely on a background timer, because the platform may [freeze the environment between invocations](https://docs.aws.amazon.com/lambda/latest/dg/lambda-runtime-environment.html#runtimes-lifecycle).
- If a refresh fails after the maximum age, return an error instead of continuing to use the expired value.
- A short maximum age limits how long an old value is used. It does not stop code running inside a compromised function from reading the secret.

**Plan for rotation:**

Rotate secrets automatically. How the function receives a secret determines when it sees a rotated value:

| Delivery method | When a rotated value is used |
|-----------------|------------------------------|
| Fetched on every invocation | On the next invocation |
| In-memory cache or caching extension | After the maximum age. The [AWS Lambda extension](https://docs.aws.amazon.com/lambda/latest/dg/with-secrets-manager.html#lambda-secrets-manager-rotation) caches secrets for 300 seconds by default. |
| Secret reference in application settings | When the platform refreshes the reference. Azure can take [up to 24 hours](https://learn.microsoft.com/en-us/azure/app-service/app-service-key-vault-references#-understand-rotation) if no version is specified. |
| Environment variable filled from a secrets manager | When a new instance starts, as on [Google Cloud Run](https://docs.cloud.google.com/run/docs/configuring/services/secrets) |
| File on a mounted secret volume | When the function next reads the file, if the platform [fetches the value on each read](https://docs.cloud.google.com/run/docs/configuring/services/secrets) |

These timings assume that the function requests the current version. If it uses a [fixed version](https://docs.cloud.google.com/secret-manager/docs/rotation-recommendations), rotation also needs a new deployment or configuration change.

- Each environment can have [its own cache](https://docs.aws.amazon.com/systems-manager/latest/userguide/ps-integration-lambda-extensions.html#ps-integration-lambda-extensions-how-it-works), so old and new values are in use at the same time after a rotation. Keep the old credential valid for longer than the delivery or refresh delay in the table, plus any additional cache lifetime, plus the longest function run. If the secret is delivered in an environment variable, replace all instances that hold the old value before the overlap ends. See [rotation patterns](Secrets_Management_Cheat_Sheet.md#241-architectural-patterns-for-automated-rotation).
- If the target service rejects a cached credential, fetch the current value without using the cache and retry once. If the cache cannot be bypassed, calls [can fail until it refreshes](https://docs.aws.amazon.com/systems-manager/latest/userguide/ps-integration-lambda-extensions.html#ps-integration-lambda-extensions-how-it-works).
- If a secret is compromised, [revoke it](Secrets_Management_Cheat_Sheet.md#27-secret-lifecycle) at the target service immediately. Do not wait for caches to expire.
- Test rotation under load. Confirm that calls keep succeeding, and that no function still uses the old credential when the overlap ends.

### 7. Monitoring & Logging

- Use centralized logging (CloudWatch, Azure Monitor, GCP Logging).
- Mask secrets and PII.
- Log an allowlist of fields, such as request ID, route, and outcome, instead of a redacted copy of the event. An [API Gateway event](https://github.com/aws/aws-lambda-go/blob/41118539f90fa1989458560031d82a16b3686722/events/apigw.go#L117-L131) carries the request body as a string and credentials in nested headers, so masking top-level keys does not remove them. See [Data to exclude](Logging_Cheat_Sheet.md#data-to-exclude).

### 8. Supply Chain Security

- Scan dependencies (`npm audit`, `pip-audit`, `safety`).
- Use minimal deployment packages.
- Follow the [code signing guidance](Software_Supply_Chain_Security_Cheat_Sheet.md#enforce-code-signing) to sign deployment packages and verify signatures against an approved publisher before deployment. A checksum alone does not authenticate the publisher.

For AWS Lambda, use [code signing configurations](https://docs.aws.amazon.com/lambda/latest/dg/configuration-codesigning.html) with allowed signing profiles and `UntrustedArtifactOnDeployment` set to `Enforce`; the default `Warn` setting allows deployments that fail expiry, publisher, or revocation checks. Layers added to functions with code signing enabled must also be signed by an allowed profile.

## Do’s and Don’ts

**Do**:

- Enforce least privilege per function.
- Validate all event inputs.
- Fetch secrets from vaults, not platform config.
- Restrict network egress.
- Monitor invocations and logs.

**Don’t**:

- Hardcode secrets in code or configs.
- Assume clean runtime between invocations.
- Give `*` IAM permissions.
- Leave user data in globals, write secrets to `/tmp`, or cache secrets without a maximum age.
- Trust event sources blindly.

## References

- [AWS Lambda: Best practices](https://docs.aws.amazon.com/lambda/latest/dg/best-practices.html)
- [Azure Functions: Security concepts](https://learn.microsoft.com/en-us/azure/azure-functions/security-concepts)
- [Google Cloud Run: Security](https://docs.cloud.google.com/run/docs/securing/security)
