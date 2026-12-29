# Bean Validation Cheat Sheet

## Introduction

Jakarta Bean Validation lets you declare input constraints once on a Java model and apply them wherever that model is validated. Check authorization and business rules separately, even when input passes [validation](Input_Validation_Cheat_Sheet.md). The [Jakarta Bean Validation specification](https://jakarta.ee/specifications/bean-validation/3.0/jakarta-bean-validation-spec-3.0.html) defines the portable constraint API.

### Typical Validation

![Typical](../assets/Bean_Validation_Cheat_Sheet_Typical.png)

### Bean Validation

![JSR](../assets/Bean_Validation_Cheat_Sheet_JSR.png)

## Setup

The examples assume [Java 17 or later and Spring Boot 3 or later](https://github.com/spring-projects/spring-boot/wiki/Spring-Boot-3.0-Migration-Guide) and use the `jakarta.validation` namespace. Add [`spring-boot-starter-validation`](https://docs.spring.io/spring-boot/reference/io/validation.html) and let Spring Boot manage the API and provider versions together. Outside Spring Boot, choose a [provider compatible with your Jakarta Validation API version](https://docs.hibernate.org/validator/8.0/reference/en-US/html_single/).

## Choosing built-in constraints

The portable built-in constraints are defined in **jakarta.validation.constraints**. The table summarizes commonly used constraints and their supported values under the specification. [Jakarta Bean Validation built-in constraints](https://jakarta.ee/specifications/bean-validation/3.0/jakarta-bean-validation-spec-3.0.html#builtinconstraints)

| Constraint | Checks and accepted values | Use it when |
| --- | --- | --- |
| **@NotNull** | Any type; rejects null. Empty strings and collections are allowed. | A value must be present. |
| **@NotBlank** | CharSequence; rejects null, empty, and whitespace-only text. | Required human-readable text must contain a non-whitespace character. |
| **@NotEmpty** | CharSequence, Collection, Map, or array; rejects null and zero length. A whitespace-only string is not empty. | Text or a container must contain at least one element or character. |
| **@Size(min, max)** | CharSequence, Collection, Map, or array; checks inclusive size bounds. Null is valid. | An optional value has length or size limits. |
| **@Pattern(regexp)** | CharSequence; checks the value against a regular expression. Null is valid. | A present string must follow a format. |
| **@Email** | CharSequence; checks an email-like syntax. Null is valid; it does not verify that an address exists or belongs to the user. | A present value should look like an email address. |
| **@Digits(integer, fraction)** | BigDecimal, BigInteger, CharSequence, and supported integral numeric types; limits the number of integer and fraction digits. Null is valid. | A number has explicit precision limits. |
| **@Min(value) / @Max(value)** | Supported integral numeric types, BigDecimal, and BigInteger; checks inclusive numeric bounds. Null is valid. | A number must stay within a lower or upper bound. |
| **@Past / @Future** | Supported date and time types, including java.time.LocalDate; null is valid. | A date or time must be before or after now. |

**@Size** and **@Pattern** deliberately accept null; they validate size or format, not presence. Combine them with **@NotNull** when any value is required. For required text, use **@NotBlank**. If your application requires specific Unicode whitespace rules, test them with your provider. For example, [Hibernate Validator 8.0.6](https://github.com/hibernate/hibernate-validator/blob/8.0.6.Final/engine/src/main/java/org/hibernate/validator/internal/constraintvalidators/bv/NotBlankValidator.java#L31-L36) uses [`String.trim()`](https://docs.oracle.com/en/java/javase/17/docs/api/java.base/java/lang/String.html#trim()), which only removes characters up to U+0020.

## Combining constraints and applying validation

Combine constraints on a record component to express independent rules. Use a date/time type supported by the constraint rather than validating a date string; **LocalDate** is appropriate for a calendar date. [Jakarta Bean Validation constraints](https://jakarta.ee/specifications/bean-validation/3.0/jakarta-bean-validation-spec-3.0.html#builtinconstraints)

~~~java
import java.time.LocalDate;

import jakarta.validation.constraints.Future;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

record AppointmentRequest(
    @NotBlank @Size(max = 120) String patientName,
    @NotNull @Future LocalDate scheduledDate,
    @NotBlank @Pattern(regexp = "[A-Z0-9-]{1,20}") String reference
) {}
~~~

In Spring MVC, put **@Valid** and **@RequestBody** on the request object parameter to validate it after JSON is deserialized. If validation fails and there is no adjacent **Errors** or **BindingResult** parameter, Spring returns HTTP 400 by default with a **MethodArgumentNotValidException**. With built-in method validation in Spring Framework 6.1 or later, Spring may instead raise **HandlerMethodValidationException**; centralized error handling should account for both. [Spring MVC request body validation](https://docs.spring.io/spring-framework/reference/7.0/web/webmvc/mvc-controller/ann-methods/requestbody.html), [Spring MVC validation](https://docs.spring.io/spring-framework/reference/7.0/web/webmvc/mvc-controller/ann-validation.html)

## Cascading validation

Use **@Valid** on a nested object or container element when its own constraints must also run. Cascading validation is recursive, and null nested references are skipped, so combine **@Valid** with **@NotNull** if the nested object is required. For a collection, annotate the element type, as in `List<@Valid Address>`, to validate each element. [Jakarta Bean Validation graph validation](https://jakarta.ee/specifications/bean-validation/3.0/jakarta-bean-validation-spec-3.0.html#constraintdeclarationvalidationprocess-validationroutine-graphvalidation)

## Handling validation errors

Centralize request validation responses in **@ControllerAdvice**, for example with Spring's **ResponseEntityExceptionHandler**, and use RFC 9457 **ProblemDetail** responses for REST APIs. Map failures to stable, public error codes and field identifiers that help callers correct input. Do not include rejected values or internal object paths in the response, and keep the detail text safe for the data being validated. [Spring MVC error responses and Problem Details](https://docs.spring.io/spring-framework/reference/7.0/web/webmvc/mvc-ann-rest-exceptions.html)

## Provider-specific and custom constraints

Prefer Jakarta's built-in constraints when they express the rule, so the model remains portable across providers. Hibernate Validator also provides provider-specific constraints such as **@CreditCardNumber**, **@Length**, **@Range**, **@ScriptAssert**, and **@URL**; check the selected provider before using them. For a rule that cannot be expressed with built-ins, define a custom constraint and validator. [Hibernate Validator additional constraints](https://docs.hibernate.org/validator/8.0/reference/en-US/html_single/#validator-defineconstraints-hv-constraints)

## References

- [Jakarta Bean Validation 3.0 Specification](https://jakarta.ee/specifications/bean-validation/3.0/jakarta-bean-validation-spec-3.0.html)
- [Spring MVC error responses](https://docs.spring.io/spring-framework/reference/7.0/web/webmvc/mvc-ann-rest-exceptions.html)
- [Hibernate Validator 8.0 Reference Guide](https://docs.hibernate.org/validator/8.0/reference/en-US/html_single/)
