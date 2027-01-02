# DOM based XSS Prevention Cheat Sheet

## Introduction

DOM-based Cross-Site Scripting (XSS) happens when client-side code takes untrusted data from a **source** and passes it to a **sink** that [runs it as code](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/11-Client-side_Testing/01-Testing_for_DOM-based_Cross_Site_Scripting/). The Document Object Model (DOM) is the browser's representation of the page that this code reads and changes.

This cheat sheet explains how to choose safe sinks, handle data that must reach a riskier one, and enforce those choices. It extends the [XSS Prevention Cheat Sheet](Cross_Site_Scripting_Prevention_Cheat_Sheet.md), which covers output encoding in server-side templates.

The main rules are:

- Treat untrusted data as text, never as markup or code.
- Fix the sink instead of trying to encode data for an unsafe one.
- Sanitize only when the feature must render user-supplied HTML.
- Enforce the rules with Trusted Types where browsers support them.

## Trace Data From Source to Sink

Review each path from a source to a sink. The data is untrusted even when it arrives through your own code or API.

Common sources include:

- The page URL, including the query string and fragment, and `document.referrer`.
- Messages from other windows. [Verify the sender's origin and the message syntax](https://developer.mozilla.org/en-US/docs/Web/API/Window/postMessage#security_concerns), as described in [Web Messaging](HTML5_Security_Cheat_Sheet.md#web-messaging).
- Cookies and browser storage.
- API responses and page content that contain data from users or third parties.

Server-side controls can miss these paths. The browser [handles the URL fragment itself](https://www.rfc-editor.org/rfc/rfc3986.html#section-3.5) and does not send it in the HTTP request, so server-side filters and logs do not see it. Stored data can also be harmless in an API response and become dangerous only when the client renders it.

[Injection sinks](https://w3c.github.io/trusted-types/dist/spec/#dom-xss-injection-sinks) fall into three groups:

- **HTML parsing:** `innerHTML`, `outerHTML`, `insertAdjacentHTML()`, `document.write()`, and the `srcdoc` attribute. Library functions can wrap these sinks; for example, [jQuery methods that accept an HTML string](https://api.jquery.com/html/) can execute code.
- **Code execution:** `eval()`, the `Function` constructor, string arguments to `setTimeout()` and `setInterval()`, event-handler attributes, and the text of a `script` element.
- **URLs that load or run code:** a script's `src`, and navigation to `javascript:` URLs through links, forms, frames, or `location`.

## Choose a Safe Sink

Start with what the feature needs to do, then use the matching approach:

| Goal | Use | Avoid |
|---|---|---|
| Show text | [`textContent`](https://developer.mozilla.org/en-US/docs/Web/API/Node/textContent#differences_from_innerhtml) on an ordinary element, or your framework's default text binding | HTML parsing sinks |
| Build page structure | `createElement()` with fixed element names, then add text and attributes separately | Joining strings into markup |
| Set an attribute | A fixed name for an ordinary text attribute, such as `title` | Attribute names chosen by untrusted data |
| Respond to an event | `addEventListener()` with a function you wrote | Event-handler attributes built from strings |
| Render user-supplied HTML | A maintained sanitizer immediately before the HTML sink | Custom filters or regular expressions |
| Parse JSON | `JSON.parse()` | `eval()` |

`textContent` is not safe on every element. On a `script` element, [`textContent`, `text`, and `innerText` all set executable code](https://developer.mozilla.org/en-US/docs/Web/API/HTMLScriptElement/textContent#security_considerations). Never place untrusted data there.

Framework defaults stop applying when code uses an escape hatch or changes the DOM directly. See [Framework Security](Cross_Site_Scripting_Prevention_Cheat_Sheet.md#framework-security) for common examples.

## Handle Riskier Contexts

Some features cannot treat a value as plain text. Apply the control for the context that receives it.

### HTML

If plain text is enough, use `textContent`. [Blocking `<script>` elements is not sufficient](https://developer.mozilla.org/en-US/docs/Web/API/Element/innerHTML#security_considerations), because other markup, such as an image with an error handler, can run code.

When users must supply formatting, sanitize the HTML with a maintained library such as DOMPurify. Insert the result without changing it, because [modifying sanitized HTML can undo the protection](https://github.com/cure53/DOMPurify#is-there-any-foot-gun-potential). A sanitizer filters markup. It does not make untrusted JavaScript safe to run. See [HTML Sanitization](Cross_Site_Scripting_Prevention_Cheat_Sheet.md#html-sanitization).

### Attributes

`setAttribute()` treats the value according to the attribute it sets. Some attributes [interpret their values as code, HTML, or script URLs](https://developer.mozilla.org/en-US/docs/Web/API/Element/setAttribute#security_considerations), including `onclick`, `srcdoc`, and a script's `src`. Keep attribute names fixed, and never let untrusted data set these attributes.

### Event Handlers and Code

Do not pass untrusted data to a sink that compiles strings, even if the data is encoded. JavaScript [allows Unicode escapes in identifiers](https://tc39.es/ecma262/multipage/ecmascript-language-lexical-grammar.html#sec-names-and-keywords), so an escaped function name still refers to the same function.

Pass a function to timers and event listeners, and give it the untrusted value as an argument. If users choose an action, look up their input in a fixed list of allowed actions.

### URLs

URL encoding protects a value inside a URL, such as one query parameter. It does not make a complete URL safe. For a link or redirect target, parse the URL and allow only the schemes and destinations that the feature needs:

```text
url = parse(untrusted value, relative to the current page)
if parsing fails, or url.scheme is not "https", or url.origin is not in allowed origins:
    use a fixed default destination
else:
    navigate to the parsed url
```

Do not search the raw string for `javascript:`. The browser's [URL parser removes tabs and newlines](https://url.spec.whatwg.org/#concept-basic-url-parser), so a string check and the browser can disagree. If the feature must link to any website, allow only the `http` and `https` schemes and treat the destination as untrusted. See [Validating URLs](Unvalidated_Redirects_and_Forwards_Cheat_Sheet.md#validating-urls).

Never let untrusted data choose the URL of a script.

### CSS

Prefer switching between fixed class names. If a value must be dynamic, set one fixed property with [`style.setProperty()`](https://developer.mozilla.org/en-US/docs/Web/API/CSSStyleDeclaration/setProperty) and check the value against an allowlist. Do not build style sheets or `style` attributes from strings. Properties that load resources, such as `background-image`, also need the URL checks above.

### Property Names

Untrusted data used as a property name can select a sink or [change an object's prototype](https://developer.mozilla.org/en-US/docs/Web/Security/Attacks/Prototype_pollution). Map the input to a fixed set of names, or store untrusted keys in a `Map`. See the [Prototype Pollution Prevention Cheat Sheet](Prototype_Pollution_Prevention_Cheat_Sheet.md).

## Encode for the Parser That Receives the Value

Encoding is needed when a value is placed into source text that a parser will read. [Choose the encoder for that parser](https://github.com/OWASP/owasp-java-encoder/blob/main/docs/contexts.md#encode-for-the-parser-that-receives-the-value), and use a maintained library.

- **Do not encode data for safe sinks.** `textContent` and ordinary text attributes do not decode HTML entities, so users would see text such as `&amp;`.
- **Do not assume encoding lasts.** The HTML parser decodes entities in a server-rendered page. A value that was encoded in the page source is raw again when a script reads it from a form field or attribute.
- **Keep server data out of inline scripts.** Return it as JSON from a separate endpoint, or place it in an HTML attribute with attribute encoding, then read it and use a safe sink.
- **Count the parsers in legacy templates.** If a template writes a value into a JavaScript string and the script assigns that string to `innerHTML`, two parsers read the value. Encode for HTML first, then for the JavaScript string. Replace this pattern with `textContent` when you can.

`JSON.stringify()` is not an output encoder. JSON placed in an inline script needs an encoder that also protects the [surrounding script element](https://html.spec.whatwg.org/multipage/scripting.html#restrictions-for-contents-of-script-elements), including `</script` sequences.

## Enforce Safe Sinks

Reviews can miss a sink, so add controls that block unsafe use:

- **Trusted Types:** The Content Security Policy (CSP) directive [`require-trusted-types-for 'script'`](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/require-trusted-types-for) makes covered sinks reject plain strings. Values must come from a policy that you define. Keep policies few and small, and make them sanitize or reject input; a policy that returns its input unchanged provides no protection. Start in report-only mode to find existing uses.
- **Strict CSP:** A [nonce- or hash-based policy](Content_Security_Policy_Cheat_Sheet.md#strict-csp) can stop many injected scripts from running. Do not add `'unsafe-eval'` or `'unsafe-inline'` to make old code work.
- **Static analysis:** Fail the build on new uses of the sinks listed above, and review each exception.

These controls have limits. Trusted Types [does not address injection into server-generated markup](https://w3c.github.io/trusted-types/dist/spec/#non-goals) or decide whether a link destination is trustworthy. CSP is a second layer and does not replace fixing the sink.

## Verification Checklist

Use these checks with the [OWASP testing guidance for DOM-based XSS](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/11-Client-side_Testing/01-Testing_for_DOM-based_Cross_Site_Scripting/). Test in a browser, because server responses do not show what client-side code does.

- [ ] Put markup, such as an image with an error handler, in the query string, fragment, stored fields, and messages. It appears as text and does not run.
- [ ] Enter text containing `&`, `<`, and quotes. It appears exactly as typed, without visible entities.
- [ ] Supply `javascript:` URLs, including mixed case and embedded tabs or newlines, wherever users control a link or redirect. They are rejected.
- [ ] Send a message from an origin that is not allowed. The page ignores it.
- [ ] Submit disallowed markup to each feature that accepts HTML. The sanitizer removes it, and allowed formatting still works.
- [ ] Assign a plain string to an HTML sink with Trusted Types enforced in a supporting browser. The browser blocks it.

## References

- [OWASP WSTG: Testing for DOM-Based Cross Site Scripting](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/11-Client-side_Testing/01-Testing_for_DOM-based_Cross_Site_Scripting/)
- [W3C: Trusted Types](https://w3c.github.io/trusted-types/dist/spec/)
- [MDN: Cross-site scripting (XSS)](https://developer.mozilla.org/en-US/docs/Web/Security/Attacks/XSS)
