# Error Handling Cheat Sheet

## Introduction

Error messages help attackers when they expose stack traces, file paths, software versions, or database queries. Such details can [reveal internal APIs, connected services, and component versions](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/08-Testing_for_Error_Handling/01-Testing_For_Improper_Error_Handling/) and help refine an attack.

This cheat sheet explains what callers should see when a request fails, what belongs in protected logs, and how to test that boundary. The examples use HTTP APIs, but the same split applies to HTML error pages.

## Decide What Callers See

Use a [4xx status code](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.5) when the client appears to have made an error. Use a [5xx status code](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.6) when the server encounters an error or cannot fulfill an apparently valid request.

|  | Validation error | Unexpected server failure |
|---|---|---|
| **Example** | `quantity` is `-1` | The database connection fails |
| **HTTP status** | [400](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.5.1), or [422](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.5.21) for well-formed content that breaks a rule | [500](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.6.1) |
| **Safe response** | Name the field and the rule: "`quantity` must be between 1 and 100." | Use fixed text and a reference: "The request could not be completed. Reference: `7f3c9a`." |
| **Diagnostic information (logs only)** | Request reference, route, field name, and failed rule | Request reference, route, exception type, stack trace, and failing component |

Specific validation messages are not always safe. Login, registration, and password recovery errors can reveal whether an account exists, so follow the [Authentication Cheat Sheet](Authentication_Cheat_Sheet.md#authentication-and-error-messages) for those.

## Handle Unexpected Failures Centrally

Handle expected errors, such as failed validation, where you can give a useful answer. Let everything else reach one central handler that [catches all unhandled exceptions](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md#v165-error-handling). The diagram shows the response side: different internal failures all produce the same generic response.

![System, I/O, and other errors pass through one handler and produce a generic response](../assets/Error_Handling_Cheat_Sheet_Overview.png)

The central handler should:

1. Record the exception and a request reference in the server-side logs.
2. Return a 5xx status and a fixed message that is not built from the exception.
3. Stay simple. [Error-handling code can also throw exceptions](https://learn.microsoft.com/en-us/aspnet/core/fundamentals/error-handling#exception-handling-code), so keep a static fallback response.

A central handler has limits:

- **It does not undo work or make a failed check safe.** If a security check throws an exception, deny the request. Roll back incomplete transactions. [Never continue processing after validation logic fails](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md#v165-error-handling).
- **It may not see every failure.** Background work can fall outside it; for example, Jakarta Servlet applications must [handle errors in the threads they create](https://jakarta.ee/specifications/servlet/6.1/jakarta-servlet-spec-6.1#error-pages). Web servers, proxies, and gateways also produce their own error pages, so configure those separately.
- **It cannot replace a response that has already started.** Once the headers are sent, [the status code can no longer change](https://learn.microsoft.com/en-us/aspnet/core/fundamentals/error-handling#response-headers). Log the error, then end the response or close the connection.

For implementation details, use the official documentation:

- [ASP.NET Core](https://learn.microsoft.com/en-us/aspnet/core/fundamentals/error-handling)
- [ASP.NET Web API 2](https://learn.microsoft.com/en-us/aspnet/web-api/overview/error-handling/web-api-global-error-handling)
- [Django](https://docs.djangoproject.com/en/stable/topics/http/views/#customizing-error-views)
- [Express](https://expressjs.com/en/guide/error-handling/)
- [Jakarta Servlet](https://jakarta.ee/specifications/servlet/6.1/jakarta-servlet-spec-6.1#error-pages)
- [Spring MVC](https://docs.spring.io/spring-framework/reference/web/webmvc/mvc-ann-rest-exceptions.html)

## Keep Internal Details Out of Responses

- **Never return exception text.** Exception messages can contain [file paths and query logic](https://cwe.mitre.org/data/definitions/209.html). Map known errors to messages you wrote, and use the generic message for the rest.
- **Turn off debug output in production.** Features such as the [ASP.NET Core developer exception page](https://learn.microsoft.com/en-us/aspnet/core/fundamentals/error-handling#developer-exception-page) and [Django's `DEBUG` mode](https://docs.djangoproject.com/en/stable/ref/settings/#debug) display detailed errors.
- **Do not forward errors from databases or other services.** Log them, then return your own message.
- **Use a standard format for API errors.** [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457.html) defines problem details for HTTP APIs. A standard format does not make its content safe: [Section 5](https://www.rfc-editor.org/rfc/rfc9457.html#section-5) requires careful review of the details in each problem and warns against exposing stack dumps, including through links to more information.
- **Write `detail` for the caller.** It should [help the client correct the problem](https://www.rfc-editor.org/rfc/rfc9457.html#section-3.1.4), not provide debugging information.
- **Return an opaque reference.** Generate a random identifier for each failure and log it with the exception, so support staff can find the entry. The RFC 9457 [`instance` member](https://www.rfc-editor.org/rfc/rfc9457.html#section-3.1.5) can carry it as a URI. Do not let the reference give callers access to the log entry.

## Keep Diagnostics in Protected Logs

Moving details from the response to the logs does not make them harmless. Restrict who can read the logs, and [never save highly sensitive information such as passwords to them](https://cwe.mitre.org/data/definitions/209.html). Exception messages, request bodies, and headers can all carry secrets, so filter them before logging.

See the Logging Cheat Sheet for [data to exclude](Logging_Cheat_Sheet.md#data-to-exclude), [log protection](Logging_Cheat_Sheet.md#protection), and [log injection](Logging_Cheat_Sheet.md#log-injection).

Monitor 5xx responses and investigate increases. They can indicate a fault, or someone probing for inputs that the application does not handle.

## Verification Checklist

Run these checks in a test environment that uses the production error settings. They build on the [OWASP testing guidance for improper error handling](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/08-Testing_for_Error_Handling/01-Testing_For_Improper_Error_Handling/).

- [ ] Request missing and forbidden paths, and send malformed HTTP requests. No response reveals server versions or default error pages.
- [ ] Send malformed JSON or XML and values that violate the field's documented rules. Expect a 4xx response without parser or exception details. Verify that [valid input](Input_Validation_Cheat_Sheet.md#allowlist-vs-denylist), such as a name containing an apostrophe, still succeeds.
- [ ] Simulate a dependency failure. If the request cannot be fulfilled, expect a generic 5xx response. If the application [uses a fallback](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md#v165-error-handling), verify that it preserves authorization and data integrity. In either case, check for unauthorized actions and partial updates.
- [ ] Throw a test exception from a route, middleware, and a background task. Each one is logged, and the HTTP responses are generic.
- [ ] Check the status, headers, and body of every error. No error is hidden in a 200 response or a redirect.
- [ ] Use the reference from a 5xx response to find its log entry. The entry has the stack trace and no passwords or tokens.

## References

- [OWASP WSTG: Testing for Improper Error Handling](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/08-Testing_for_Error_Handling/01-Testing_For_Improper_Error_Handling/)
- [OWASP ASVS 5.0: V16 Security Logging and Error Handling](https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x25-V16-Security-Logging-and-Error-Handling.md)
- [RFC 9457: Problem Details for HTTP APIs](https://www.rfc-editor.org/rfc/rfc9457.html)
