# OAuth 2.0 Protocol Cheatsheet

This cheatsheet describes the best current security practices for [OAuth 2.0](https://www.rfc-editor.org/rfc/rfc6749.html) as derived from its RFC. OAuth became the standard for API protection and the basis for federated login using OpenID Connect. OpenID Connect 1.0 is a simple identity layer on top of the OAuth 2.0 protocol. It enables clients to verify the identity of the end user based on the authentication performed by an authorization server, as well as to obtain basic profile information about the end user in an interoperable and REST-like manner.

**Note:** OAuth 2.0 supports different token types to address various security and implementation requirements. **Bearer tokens** ([RFC 6750](https://www.rfc-editor.org/rfc/rfc6750.html)) provide simplicity and broad adoption. **Proof of Possession (PoP) tokens** offer advanced security through cryptographic binding between tokens and clients. The appropriate token type depends on your application's security requirements, threat model, and implementation constraints.

## Terminology

- **Client**: Generally refers to an application making protected resource requests on behalf of the resource owner and with its authorization. The term "client" does not imply any particular implementation characteristics (e.g., whether the application executes on a server, a desktop, or other devices).
- **Authorization Server (AS)**: Refers to the server issuing access tokens to the client after successfully authenticating the resource owner and obtaining consent from the resource owner.
- **Resource Owner (RO)**: Refers to an entity capable of granting access to a protected resource. When the resource owner is a person, it is referred to as an end user. It can also be an organization or system.
- **Resource Server (RS)**: Refers to the server hosting the protected resources, capable of accepting and responding to protected resource requests using access tokens.

- **Access Tokens**: Provide an abstraction, replacing different authorization constructs (e.g., username and password, assertion) by a single token understood by the resource server. This abstraction enables issuing access tokens valid for a short period, as well as removing the resource server's need to understand a wide range of authentication schemes. The most common type is the **bearer token** (RFC 6750), which is straightforward to implement and integrate, requiring only the token value for API access. Since anyone possessing a bearer token can use it, bearer tokens should be audience-restricted, preferably to a single Resource Server, to limit the impact of token leakage.
- **Refresh Tokens** are credentials used to obtain access tokens. These are issued to the client by the authorization server and are used to obtain a new access token when the current access token becomes invalid or expires or to obtain additional access tokens with identical or narrower scope (access tokens may have a shorter lifetime and fewer permissions than authorized by the resource owner). Refresh tokens should be protected using sender-constraining mechanisms (DPoP or mTLS) or refresh token rotation.

- **Proof of Possession (PoP) tokens**: Access tokens or refresh tokens that are cryptographically bound to clients through mechanisms like DPoP (RFC 9449) or mTLS-bound access tokens (RFC 8705). These tokens are bound to a private key owned by the client and the client must demonstrate possession of this private key in order to use the token. This approach provides additional protection in scenarios where token interception is a concern, with additional implementation requirements for key management and proof generation.

## OAuth 2.0 Essential Basics

1. Authorization servers must compare requested redirect URIs with pre-registered URIs using exact string matching, except for the port in loopback redirect URIs of native applications, such as `http://127.0.0.1:{port}/callback` ([RFC 9700 Section 2.1](https://www.rfc-editor.org/rfc/rfc9700.html#section-2.1), [RFC 8252 Section 7.3](https://www.rfc-editor.org/rfc/rfc8252.html#section-7.3)). Clients and authorization servers must not expose URLs that forward the user's browser to arbitrary URIs obtained from a query parameter ("open redirectors"), because they can expose authorization codes and access tokens.
2. Clients may rely on PKCE for CSRF protection only after confirming that the authorization server supports PKCE. In OpenID Connect flows, the `nonce` parameter provides CSRF protection. Otherwise, clients must use a one-time CSRF token in the `state` parameter and securely bind it to the user agent ([RFC 9700 Section 2.1](https://www.rfc-editor.org/rfc/rfc9700.html#section-2.1)).
3. Clients that use multiple authorization servers must prevent [mix-up attacks](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.4.2). For each authorization request, store the expected issuer and bind it to the initiating user agent. Before exchanging the code, check the decoded `iss` parameter or the `iss` claim of an OpenID Connect ID Token returned in the authorization response. Reject the response if either value differs from the stored issuer. Reject a response without the `iss` parameter if the client's configuration indicates that the expected server supports it ([RFC 9207 Section 2.4](https://www.rfc-editor.org/rfc/rfc9207.html#section-2.4)).
4. If issuer identification in authorization responses is unavailable, clients may instead [register a distinct redirect URI for each issuer](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.4.2.2). Before exchanging the code, verify that the response arrived at the redirect URI assigned to the stored issuer. Reject any mismatch.
5. An Authorization Server avoids forwarding or redirecting a request potentially containing user credentials accidentally.

## PKCE - Proof Key for Code Exchange Mechanism

Proof Key for Code Exchange (PKCE, pronounced "pixy") protects the Authorization Code Grant against authorization code interception and injection attacks ([RFC 9700 Section 4.5.3.1](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.5.3.1)).

PKCE was originally designed to protect native applications, but [RFC 9700 Section 2.1.1](https://www.rfc-editor.org/rfc/rfc9700.html#section-2.1.1) applies its guidance to every OAuth client type, including web applications. PKCE binds an authorization code to a client-generated `code_verifier`, so an attacker cannot redeem an intercepted code without the verifier. The same binding also detects authorization code injection.

6. All clients must prevent authorization code injection. Public clients, including most [native applications](https://www.rfc-editor.org/rfc/rfc8252.html#section-8.4) and single-page applications that run the OAuth client in the browser, must use PKCE. Confidential clients should also use PKCE because it protects against misuse and injection of authorization codes ([RFC 9700 Section 2.1.1](https://www.rfc-editor.org/rfc/rfc9700.html#section-2.1.1)). With the additional precautions in [RFC 9700 Section 4.5.3.2](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.5.3.2), confidential OpenID Connect clients may instead use the `nonce` parameter and the corresponding claim in the ID Token. The `nonce` does not protect the authorization codes of public clients. The client must validate the `nonce` in the ID Token returned from the token endpoint and must not use any issued token until validation succeeds. The PKCE challenge or OpenID Connect `nonce` must be specific to the transaction and securely bound to the client and user agent that started it. **Note:** PKCE protects authorization codes; use sender-constrained tokens to protect access and refresh tokens.
7. Use `S256` for PKCE. Never fall back to `plain`, which exposes the verifier in the authorization request ([RFC 7636 Section 7.2](https://www.rfc-editor.org/rfc/rfc7636.html#section-7.2)). Authorization servers must support PKCE and provide a way for clients to detect that support. They should publish the supported methods in the `code_challenge_methods_supported` element of [Authorization Server Metadata](https://www.rfc-editor.org/rfc/rfc8414.html#section-2).
8. If a Client sends a valid PKCE "code_challenge" parameter in the authorization request, the authorization server enforces the correct usage of "code_verifier" at the token endpoint.
9. Authorization Servers are mitigating PKCE Downgrade Attacks by ensuring a token request containing a "code_verifier" parameter is accepted only if a "code_challenge" parameter is present in the authorization request.

## Implicit Grant (DEPRECATED — DO NOT USE)

The Implicit Grant (`response_type=token`) is **deprecated** by [RFC 9700 §2.1.2](https://datatracker.ietf.org/doc/html/rfc9700#section-2.1.2) and removed from OAuth 2.1. It exposes access tokens in the URL fragment, which can be retained in [browser history](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.3.2) and is accessible to [scripts running on the response page](https://www.rfc-editor.org/rfc/rfc9110.html#section-17.11); these tokens cannot be sender-constrained. Major identity providers have either disabled it or marked it for removal.

10. Do not use the Implicit Grant. Use the Authorization Code Grant (`response_type=code`) and follow item 6 for PKCE. Existing applications using the Implicit Grant must migrate. [RFC 10017 Section 7.2](https://www.rfc-editor.org/rfc/rfc10017.html#section-7.2) forbids the Implicit Grant for browser-based applications. For other clients, this advice is deliberately stricter than [RFC 9700 Section 2.1.2](https://www.rfc-editor.org/rfc/rfc9700.html#section-2.1.2), which says they should not use it. The hybrid `code id_token` response type may be used only when an OpenID Connect ID Token is required at the authorization endpoint; access tokens must still be obtained via the token endpoint and never via the front channel.

## Token Replay Prevention

Token security is a critical aspect of OAuth 2.0 implementations. Sender-constrained tokens establish a binding between the token and the client. Proof of Possession (PoP) tokens are a specific type of sender-constrained token that use cryptographic binding through a private key owned by the client. This binding requires the client to demonstrate possession of the private key when using the token, adding a layer of security through client authentication at the token usage level.

### PoP Mechanisms Comparison

**DPoP (Demonstration of Proof of Possession - RFC 9449):**

- The client generates a public-private key pair. The Authorization Server binds each DPoP access token to this public key. For JWT access tokens, the Authorization Server represents the binding using the `cnf` (confirmation) claim with a JWK thumbprint (`jkt`), as specified in [RFC 9449 Section 6.1](https://www.rfc-editor.org/rfc/rfc9449.html#section-6.1). For opaque tokens, the Resource Server can obtain the same binding through [token introspection](https://www.rfc-editor.org/rfc/rfc9449.html#section-6.2). For each API request, the client includes a proof-of-possession of its private key taking the form of a JWT signed with this private key that includes a hash of the access token. The Resource Server validates both the access token and the DPoP proof (including the token hash) to ensure the request originates from the legitimate token holder. Select DPoP proof algorithms using the [JWT signature guidance](JSON_Web_Token_Cheat_Sheet.md#public-key-signatures).
- It does not require mutual TLS authentication; proof is provided via the DPoP HTTP headers; suitable for various client types including browsers and mobile applications; requires additional cryptographic operations per request.

**Mutual TLS Certificate-Bound Access Tokens (RFC 8705):**

- The client authenticates using a TLS client certificate during the TLS handshake (mutual TLS authentication, mTLS). The Authorization Server binds the access token to the client certificate's thumbprint via the `cnf` claim. The Resource Server validates that the certificate presented during the TLS handshake matches the certificate bound to the access token.
- It operates at the transport layer; leverages existing TLS infrastructure; can use PKI or self-signed certificates for certificate management; authentication occurs during connection establishment; no per-request proof generation needed.

### When to Use PoP Tokens

Proof of Possession tokens are particularly valuable in scenarios requiring enhanced token security properties. Consider PoP tokens for:

- APIs where sender-constraining can limit replay of a leaked access token. Both bearer and PoP tokens should be [audience-restricted](https://www.rfc-editor.org/rfc/rfc9700.html#section-2.3), preferably to a single Resource Server
- APIs handling sensitive data (financial, healthcare, personal information, etc.) where additional security layers are beneficial
- High-value transactions (payments, critical operations, etc.) where cryptographic client binding adds assurance
- Long-lived tokens where extended validity periods warrant additional protection mechanisms
- Cross-organizational access (B2B integrations) involving multiple security domains
- Mobile and native applications where the client environment may present additional security considerations
- Distributed architectures where tokens traverse multiple network boundaries

The selection of token security approach should consider the application's security requirements, existing infrastructure, client capabilities, and operational resources.

11. For advanced protection against token replay scenarios, Authorization and Resource Servers may implement mechanisms for sender-constraining access tokens, such as Mutual TLS for OAuth 2.0 (mTLS - RFC 8705) or Demonstration of Proof of Possession (DPoP - RFC 9449). These mechanisms cryptographically bind tokens to specific clients through proof-of-possession of the private key.
12. Refresh tokens are sender-constrained (using DPoP or mTLS) or use refresh token rotation (issuing new refresh tokens and invalidating old ones immediately to detect replay attempts). **Note:** Combining PoP-constrained refresh tokens with rotation provides defense-in-depth.

## Access Token Privilege Restriction

13. The privileges associated with an access token should be restricted to the minimum required for the particular application or use case. This prevents clients from exceeding the privileges authorized by the Resource Owner. It also prevents users from exceeding their privileges authorized by the respective security policy. Privilege restrictions also help to reduce the impact of access token leakage. **Combine with sender-constrained tokens for defense-in-depth.**
14. Access tokens are restricted to certain Resource Servers (audience restriction), preferably to a single Resource Server. The Authorization Server should associate the access token with certain Resource Servers and every Resource Server is obliged to verify, for every request, whether the access token sent with that request was meant to be used for that particular Resource Server. If not, the Resource Server must refuse to serve the respective request. Clients and Authorization Servers may utilize the parameters "scope" and "resource", respectively to determine the Resource Server they want to access.
15. Access tokens are restricted to certain resources and actions on Resource Servers or resources. The Authorization Server should associate the access token with the respective resource and actions and every Resource Server is obliged to verify, for every request, whether the access token sent with that request was meant to be used for that particular action on the particular resource. If not, the Resource Server must refuse to serve the respective request. Clients and Authorization Servers may utilize the parameters "scope" and "authorization_details" to determine those resources and/or actions.

## Resource Owner Password Credentials Grant

16. The Resource Owner password credentials grant is not used. This grant type insecurely exposes the credentials of the Resource Owner to the client, increasing the attack surface of the application.

## Device Authorization Grant and Cross-Device Flows

The Device Authorization Grant ([RFC 8628](https://www.rfc-editor.org/rfc/rfc8628.html)) lets a device with no browser or keyboard, such as a TV or a command-line tool, get tokens after the user signs in on a second device with a short user code. Nothing ties the two devices together, so an attacker can start the flow on their own machine and send the code and the genuine sign-in page to a victim, then receive the tokens once the victim signs in. This device code phishing is used in real campaigns, for example [Storm-2372](https://www.microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign/). [RFC 10027](https://www.rfc-editor.org/rfc/rfc10027.html), Best Current Practice (BCP) 247, describes these attacks and the mitigations for all cross-device flows.

17. The Device Authorization Grant is enabled only for clients that are actually input-constrained and blocked for all others, for example with conditional access policies. This reduces the attack surface but does not stop phishing through the clients that are still allowed, because an attacker can start the flow with any of them. Before offering any cross-device flow, implementers perform a risk assessment and avoid the flow if its risks cannot be sufficiently mitigated ([RFC 10027 Section 2](https://www.rfc-editor.org/rfc/rfc10027.html#section-2)).
18. User codes are short-lived and rate-limited, and have enough entropy that brute forcing is infeasible within those limits ([RFC 8628 Section 5.1](https://www.rfc-editor.org/rfc/rfc8628.html#section-5.1)), for example 8 characters from the base 20 character set `BCDFGHJKLMNPQRSTVWXZ` ([RFC 8628 Section 6.1](https://www.rfc-editor.org/rfc/rfc8628.html#section-6.1)) with a strict limit on attempts. Each code can be used only once, or a few times at most ([RFC 10027 Section 6.1.3](https://www.rfc-editor.org/rfc/rfc10027.html#section-6.1.3)). Their lifetime is long enough for the user to switch devices but short enough to limit codes sent by email or text message. A short lifetime does not stop an attacker who starts a fresh flow while interacting with the victim in real time ([RFC 8628 Section 5.4](https://www.rfc-editor.org/rfc/rfc8628.html#section-5.4)).
19. The verification page tells the user that they are authorizing a device, shows the client and device details, and asks the user to confirm that the device is in their possession ([RFC 8628 Section 5.4](https://www.rfc-editor.org/rfc/rfc8628.html#section-5.4)). When `verification_uri_complete` is used, the user no longer types the code, so the page displays it and asks the user to check that it matches the code shown on the device. These prompts reduce the risk but do not prevent device code phishing when an attacker sends the victim both the genuine link and the matching code.
20. Tokens issued through cross-device flows are limited to the scopes the client needs ([RFC 10027 Section 6.1.9](https://www.rfc-editor.org/rfc/rfc10027.html#section-6.1.9)) and are short-lived, including refresh tokens ([RFC 10027 Section 6.1.10](https://www.rfc-editor.org/rfc/rfc10027.html#section-6.1.10)). This reduces the impact of a successful attack but does not prevent it. Sender-constrained tokens (see [Token Replay Prevention](#token-replay-prevention)) do not prevent it either, because the attacker holds the key on their own device; they only stop the tokens from being moved to another device ([RFC 10027 Section 6.1.12](https://www.rfc-editor.org/rfc/rfc10027.html#section-6.1.12)).
21. Where possible, the flow establishes that the two devices are close to each other, which makes it harder to phish remote victims with codes started elsewhere ([RFC 10027 Section 6.1.1](https://www.rfc-editor.org/rfc/rfc10027.html#section-6.1.1)). How much this helps depends on how proximity is established: IP address or geolocation comparisons alone do not prove that the devices are physically close. The protocol is chosen following the guidance in [RFC 10027 Section 6.2](https://www.rfc-editor.org/rfc/rfc10027.html#section-6.2).

## Client Authentication

22. Authorization Servers are using client authentication if possible. It is recommended to use asymmetric (public-key based) methods for client authentication such as mTLS or "private_key_jwt" (OpenID Connect). When asymmetric methods for client authentication are used, Authorization Servers do not need to store sensitive symmetric keys, making these methods more robust against several attacks. For `private_key_jwt`, follow the [JWT signature guidance](JSON_Web_Token_Cheat_Sheet.md#public-key-signatures). For mTLS, follow the [TLS certificate migration guidance](Transport_Layer_Security_Cheat_Sheet.md#use-strong-keys-and-protect-them).

## Other Recommendations

23. Authorization Servers do not allow clients to influence their "client_id" or "sub" value or any other Claim that can be confused with a genuine Resource Owner. It is recommended to use end-to-end TLS.
24. Authorization responses are not transmitted over unencrypted network connections. Authorization Servers must not allow redirect URIs that use the "http" scheme except for native clients that use Loopback Interface Redirection.

## References

- [RFC 9700: Best Current Practice for OAuth 2.0 Security](https://www.rfc-editor.org/rfc/rfc9700.html)
- [RFC 9449: OAuth 2.0 Demonstrating Proof of Possession (DPoP)](https://www.rfc-editor.org/rfc/rfc9449.html)
- [RFC 8705: OAuth 2.0 Mutual-TLS Client Authentication and Certificate-Bound Access Tokens](https://www.rfc-editor.org/rfc/rfc8705.html)
- [RFC 8628: OAuth 2.0 Device Authorization Grant](https://www.rfc-editor.org/rfc/rfc8628.html)
- [RFC 10027: Best Current Practice for Security of Cross-Device Flows](https://www.rfc-editor.org/rfc/rfc10027.html)
