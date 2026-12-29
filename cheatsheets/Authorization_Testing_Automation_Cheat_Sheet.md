# Authorization Testing Automation Cheat Sheet

## Introduction

Authorization flaws often appear after initial development when new endpoints are added or existing features change without updating access control checks. [Broken Access Control](https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/) remains the top web application security risk, making manual one-off reviews insufficient for catching regressions.

Automating authorization tests against a central **authorization matrix** lets teams verify access rules on every release. This cheat sheet covers:

- Building a language-agnostic authorization matrix covering roles, actions, resources, and ownership.
- Turning each matrix row into a repeatable integration test.
- Reporting expected-versus-actual mismatches and updating the matrix when permissions change.

For guidance on designing access controls, see the [Authorization Cheat Sheet](Authorization_Cheat_Sheet.md). For CI/CD pipeline gating and OpenAPI contract checks, see the [Authorization Regression Testing Cheat Sheet](Authorization_Regression_Testing_Cheat_Sheet.md).

## Building an Authorization Matrix

An authorization matrix maps who can perform which action on which resource, as outlined in the [OWASP Web Security Testing Guide: Testing for Authorization](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/05-Authorization_Testing/). Keep the matrix independent of any specific language or framework by defining four core columns:

- **Role:** The logical role or authentication state of the caller (such as anonymous, standard user, or administrator).
- **Action:** The operation attempted (such as read, create, update, or delete).
- **Target Resource:** The endpoint or object being accessed, explicitly distinguishing between a user's own record and another user's record to cover [Insecure Direct Object Reference (IDOR)](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References) risks.
- **Expected Decision:** Whether the system should allow or deny the request.

| Role | Action | Target Resource | Expected Decision |
| --- | --- | --- | --- |
| Anonymous | Read | Public announcement | Allow |
| Anonymous | Read | User A's message | Deny |
| User A (Standard) | Read | User A's own message | Allow |
| User A (Standard) | Read | User B's message | Deny |
| User A (Standard) | Update | User B's message | Deny |
| User A (Standard) | Delete | User A's own message | Deny |
| Admin | Delete | User B's message | Allow |

Store this matrix in a structured, version-controlled format (such as JSON, YAML, or CSV) so your test runner can load test cases directly without duplicating rules in code.

## Turning Matrix Rows into Integration Tests

Each row in the matrix should map to a repeatable, data-driven integration test executed against your application's real authorization layer:

1. **Seed isolated test fixtures:** Provision distinct test accounts (for example, `User A`, `User B`, and `Admin`) and known records owned by each account before tests run. Reset or isolate test data between runs so results do not depend on test order.
2. **Authenticate as the row's role:** Attach valid credentials or a session token for the specified role, or send an unauthenticated request for anonymous rows.
3. **Execute the action against the target resource:** Invoke the operation using the target resource identifier from the row.
4. **Verify allowed operations:** Confirm the request succeeds and returns or modifies only the intended resource.
5. **Verify denied operations thoroughly:** Confirm the server rejects the request (for example, returning [`403 Forbidden`](https://www.rfc-editor.org/rfc/rfc9110#section-15.5.4) or `404 Not Found` to avoid leaking existence). Do not rely on the status code alone:
    - **Check that protected data stays private:** Inspect the response body and headers to verify no sensitive fields or target record contents are returned.
    - **Check that no unauthorized change occurred:** Re-read the target record after denied create, update, or delete attempts to confirm its state and ownership remain unchanged.

For additional patterns on preventing object-level access flaws, see the [Insecure Direct Object Reference Prevention Cheat Sheet](Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.md).

## Reporting Mismatches and Maintaining the Matrix

Automated authorization tests are only useful if failures are easy to diagnose and the matrix stays accurate over time:

- **Report mismatches by matrix row:** When an actual outcome differs from the expected decision, fail the test with a clear message showing the **role**, **action**, **target resource**, **expected decision**, and **actual outcome** (such as the status code received, leaked data, or unexpected state change). Pinpointing the exact row lets developers fix the broken check immediately.
- **Update the matrix when permissions change:** Keep the matrix in the same repository as the application code. Whenever a change adds an endpoint, introduces a role, or modifies ownership rules, update the matrix in the same pull request and require peer or security review of the matrix diff.
- **Run tests continuously:** Execute the authorization matrix suite alongside functional integration tests in CI on every change, following [OWASP SAMM: Security Testing](https://owaspsamm.org/model/verification/security-testing/), so access control regressions are caught before merge.

## References

- [OWASP Top 10:2025 - A01 Broken Access Control](https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/)
- [OWASP Web Security Testing Guide: Testing for Authorization](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/05-Authorization_Testing/)
- [OWASP SAMM: Security Testing](https://owaspsamm.org/model/verification/security-testing/)
