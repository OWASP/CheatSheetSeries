# Authorization Testing Automation Cheat Sheet

## Introduction

New endpoints and changes to existing features can introduce authorization flaws. [Broken Access Control](https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/) ranks first in the OWASP Top 10 for 2025.

Automating authorization tests against a central **authorization matrix** lets teams verify access rules on every release. This cheat sheet covers:

- Building a language-agnostic authorization matrix covering roles, actions, resources, and ownership.
- Turning each matrix row into a repeatable integration test.
- Reporting expected-versus-actual mismatches and updating the matrix when permissions change.

For guidance on designing access controls, see the [Authorization Cheat Sheet](Authorization_Cheat_Sheet.md). For continuous integration (CI) and OpenAPI contract checks, see the [Authorization Regression Testing Cheat Sheet](Authorization_Regression_Testing_Cheat_Sheet.md).

## Building an Authorization Matrix

An authorization matrix maps who can perform which action on which resource, based on the [permissions defined during design](Authorization_Cheat_Sheet.md#enforce-least-privileges). Keep the matrix independent of any specific language or framework by defining four core columns:

- **Caller and Role:** The account and its role, or anonymous access. Use distinct accounts with the same role to test ownership.
- **Action:** The operation attempted (such as read, create, update, or delete).
- **Target Resource:** The endpoint or object being accessed, explicitly distinguishing between a user's own record and another user's record to cover [Insecure Direct Object Reference (IDOR)](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References) risks.
- **Expected Decision:** Whether the system should allow or deny the request.

The following example assumes that only administrators can delete messages. Adapt the decisions to your application’s policy.

| Caller and Role | Action | Target Resource | Expected Decision |
| --- | --- | --- | --- |
| Anonymous | Read | Public announcement | Allow |
| Anonymous | Read | User A's message | Deny |
| User A (Standard) | Read | User A's own message | Allow |
| User A (Standard) | Read | User B's message | Deny |
| User A (Standard) | Update | User A's own message | Allow |
| User A (Standard) | Update | User B's message | Deny |
| User A (Standard) | Delete | User A's own message | Deny |
| Admin | Delete | User B's message | Allow |

Store this matrix in a structured, version-controlled format (such as JSON, YAML, or CSV) so your test runner can load test cases directly without duplicating rules in code.

## Turning Matrix Rows into Integration Tests

Each row in the matrix should map to a repeatable, data-driven integration test executed against your application's real authorization layer:

1. **Seed isolated test fixtures:** Provision distinct test accounts (for example, `User A`, `User B`, and `Admin`) and known records owned by each account before tests run. Isolate or reset fixtures for each row. Before testing access to an existing record, verify that it exists and has the intended owner.
2. **Use the specified identity:** Authenticate as the account named in the row. Send anonymous requests without credentials.
3. **Execute the action against the target resource:** Use the resource identifier from the row. Where policy allows, pair each denial with a successful request to the same route using the same method, equivalent fixtures, and valid input. This helps distinguish an authorization decision from a missing route or invalid request.
4. **Verify allowed operations:** Confirm the request succeeds and returns or modifies only the intended resource.
5. **Verify denied operations thoroughly:** Confirm the server rejects the request (for example, `401 Unauthorized` for missing credentials, [`403 Forbidden`](https://www.rfc-editor.org/rfc/rfc9110#section-15.5.4) for insufficient permissions, or `404 Not Found` to conceal the resource). Do not rely on the status code alone:
    - **Check that protected data stays private:** Inspect the response body and headers to verify no sensitive fields or target record contents are returned.
    - **Check that no unauthorized change occurred:** After a denied create, verify that no record was created. After a denied update or delete, verify that the record, its contents, and its owner are unchanged.

For additional patterns on preventing object-level access flaws, see the [Insecure Direct Object Reference Prevention Cheat Sheet](Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.md).

## Reporting Mismatches and Maintaining the Matrix

Automated authorization tests are only useful if failures are easy to diagnose and the matrix stays accurate over time:

- **Report mismatches by matrix row:** When an actual outcome differs from the expected decision, fail the test with a clear message showing the **caller and role**, **action**, **target resource**, **expected decision**, and **actual outcome** (such as the status code or the name of a failed assertion). Use fixture identifiers and keep credentials and protected response data out of test logs.
- **Update the matrix when permissions change:** Keep the matrix in the same repository as the application code. Whenever a change adds an endpoint, introduces a role, or modifies ownership rules, update the matrix in the same pull request and require peer or security review of the matrix diff.
- **Run tests continuously:** Execute the authorization matrix suite alongside functional integration tests in CI on every change. [OWASP SAMM](https://owaspsamm.org/model/verification/security-testing/) recommends integrating automated security tests into the build and deployment process.

## References

- [OWASP Top 10:2025 - A01 Broken Access Control](https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/)
- [OWASP Web Security Testing Guide: Testing for Insecure Direct Object References](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References)
- [OWASP SAMM: Security Testing](https://owaspsamm.org/model/verification/security-testing/)
