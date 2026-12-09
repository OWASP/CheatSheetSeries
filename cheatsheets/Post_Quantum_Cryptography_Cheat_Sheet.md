# Post-Quantum Cryptography Cheat Sheet

## Introduction

A sufficiently powerful quantum computer, called a cryptographically relevant quantum computer (CRQC), [could break](https://www.rfc-editor.org/rfc/rfc9794.html#section-1) RSA, Diffie-Hellman, and elliptic curve cryptography, affecting public-key encryption, key exchange, and digital signatures. Post-quantum cryptography (PQC) uses algorithms designed to resist attacks from both classical and quantum computers.

Start migrating now, especially for confidentiality. An attacker can record encrypted traffic today and decrypt it once a CRQC exists ("harvest now, decrypt later", HNDL).

Separately from the quantum threat, this series treats P-256 as broken today and deprecates standalone X25519, X448 and EdDSA. See [Stage 2](#stage-2-prioritize-migration-work).

## Affected Primitives

Quantum computers primarily threaten traditional public-key cryptography (through Shor's algorithm):

| Affected primitives | Usage | Algorithms |
| --- | --- | --- |
| RSA | Encryption | RSAES-PKCS1-v1_5, RSAES-OAEP |
| | Signature | RSASSA-PKCS1-v1_5, RSASSA-PSS |
| Finite Field Diffie-Hellman | Key agreement | DH |
| Elliptic Curve Cryptography | Key agreement | ECDH, X25519, X448 |
| | Signature | ECDSA, EdDSA (Ed25519, Ed448) |

Symmetric cryptography and hash functions [face a lower risk](https://www.rfc-editor.org/rfc/rfc9958.html#section-3.1) (through Grover's algorithm). Appropriate key sizes and hash output lengths mitigate it. PQC algorithms therefore replace or complement traditional public-key cryptography, not symmetric cryptography.

## Migration Priority

The [timelines differ](https://www.rfc-editor.org/rfc/rfc9958.html#name-timeline-for-transition) for confidentiality and authentication.

The first priority is confidentiality: key establishment and public-key encryption.

- Upgrading these mechanisms reduces the amount of data exposed to HNDL attacks.
- For secure transport protocols, peers often negotiate post-quantum key exchange automatically when both support it. Upgrading the implementations may be enough.
- This covers traditional public-key encryption (RSAES) and most uses of Diffie-Hellman key agreement (finite field and elliptic curve).

The second priority is long-lived authentication, meaning traditional digital signatures (RSASSA, ECDSA, EdDSA):

- Signatures are not exposed to HNDL attacks.
- Long-lived signatures, such as PKI trust anchors, software signatures, and Secure Boot signatures, are hard to upgrade, so start early.
- The transition usually requires provisioning new long-term keys.

Short-lived authentication and confidentiality for data with a short sensitivity lifetime can follow in a third phase. This does not apply to P-256 or ES256, which this series [retires now, even for short-lived tokens](#stage-2-prioritize-migration-work).

## PQC Primitives

### Key Establishment

A post-quantum key encapsulation mechanism (KEM) can replace:

- traditional Diffie-Hellman key agreement (finite field and elliptic curve);
- traditional public-key encryption, in a KEM-DEM (Key Encapsulation Mechanism, Data Encapsulation Mechanism) construction.

| Primitive | Standard | Variants | NIST security category |
| --- | --- | --- | ---: |
| ML-KEM | [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) | ML-KEM-512 | 1 |
| | | ML-KEM-768 | 3 |
| | | ML-KEM-1024 | 5 |

[NIST recommends ML-KEM-768](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf) as the default.

In practice, post-quantum KEMs are usually deployed in a hybrid scheme combined with a traditional one, such as the [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) TLS groups:

- X25519 with ML-KEM-768 (`X25519MLKEM768`);
- ECDH P-384 with ML-KEM-1024 (`SecP384r1MLKEM1024`).

### Digital Signatures

Post-quantum signature schemes replace traditional signature schemes to provide post-quantum authentication.

| Primitive | Standard | Variants | NIST security category |
| --- | --- | --- | ---: |
| ML-DSA | [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) | ML-DSA-44 | 2 |
| | | ML-DSA-65 | 3 |
| | | ML-DSA-87 | 5 |
| SLH-DSA | [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) | SLH-DSA-SHA2-128[s,f] | 1 |
| | | SLH-DSA-SHA2-192[s,f] | 3 |
| | | SLH-DSA-SHA2-256[s,f] | 5 |

The [NCSC recommends ML-DSA-65](https://www.ncsc.gov.uk/paper/next-steps-in-preparing-for-post-quantum-cryptography) for most use cases. [SP 800-208](https://csrc.nist.gov/pubs/sp/800/208/final) also specifies stateful hash-based signatures (LMS/HSS and XMSS/XMSS^MT), which suit firmware signing when the signer can protect its state.

Post-quantum signatures can be combined with a traditional signature in a [hybrid scheme](https://www.rfc-editor.org/rfc/rfc9955.html), producing a composite signature. Examples consistent with this series' curve policy:

- ECDSA P-384 with ML-DSA-65;
- ECDSA P-384 with ML-DSA-87;
- RSA-PSS with ML-DSA-65;
- Ed448 with ML-DSA-87.

## Affected Applications and Protocols

Examples of affected protocols, applications and technologies:

- TLS (including and Encrypted Client Hello) and QUIC, for example HTTPS (key establishment and authentication);
- SSH, where [OpenSSH](https://www.openssh.org/pq.html) already defaults to hybrid key exchange (key establishment and authentication);
- VPNs, IPsec, IKE (key establishment and authentication);
- PKI (certificate signatures);
- JWT/JOSE (for example, OpenID Connect ID tokens), CWT/COSE, XML signatures;
- DNSSEC (digital signatures);
- DKIM (digital signatures);
- S/MIME, OpenPGP (public-key encryption and digital signatures);
- code signing (package managers, firmware and operating system updates, Secure Boot);
- cryptographic hardware (TPMs, HSMs, smart cards);
- WebAuthn, FIDO2, passkeys (digital signatures);
- backup solutions;
- QR-code-based certificates (digital signatures).

## PQC Migration Planning

This section turns [PQC migration planning](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines) into stages for application developers: inventory dependencies, prioritize work, adopt supported implementations, test, and roll out. Start the preparation stages even when a dependency cannot yet migrate.

### Stage 1: Inventory cryptographic dependencies

Create a [cryptographic inventory](https://pages.nist.gov/nccoe-migration-post-quantum-cryptography/FAQ/index.html#what-is-a-cryptographic-inventory) with one entry per use of cryptography. Include dependencies managed by your platform or service provider, not just direct calls in application code.

| Record | Include |
| --- | --- |
| Purpose and lifetime | Transport, stored data, key protection, or signatures; how long confidentiality or trust must last. |
| Implementation | Protocol, algorithms and parameters, library or service version, key and certificate identifiers. Store metadata, never secret key material. |
| Dependencies | Clients, servers, proxies, signing and verification services, key management services, hardware security modules, and backups. |
| Ownership | Responsible team or supplier, supported upgrade path, and components that cannot be updated. |

Map each transport connection separately, including connections from a gateway to the application. Trace how stored data's encryption keys are protected and recovered. Inventory signature verifiers as well as signers.

**Complete when:** each dependency has an owner and an identified migration path or a recorded blocker.

### Stage 2: Prioritize migration work

**Retire P-256 now.** This series treats P-256 (`secp256r1`, `prime256v1`) as broken for elliptic-curve Diffie-Hellman (ECDH) key exchange and Elliptic Curve Digital Signature Algorithm (ECDSA) signatures. Replace P-256 certificate authority (CA) and endpoint keys, and retire ES256 even for short-lived tokens. [Bruce Schneier](https://www.schneier.com/blog/archives/2026/12/nsa-urging-transition-to-post-quantum-cryptography.html) reports hearing from a source that P-256 is weaker than expected. The practical impact is unknown. [Filippo Valsorda](https://words.filippo.io/nsa-advisory/) infers a classical weakness that might also affect Curve25519.

[NSA advisory PP-26-4956 (AHA copy)](https://www.aha.org/system/files/media/file/2026/12/national-security-agency-cybersecurity-advisory-immediate-actions-to-push-toward-post-quantum-december-2026.pdf) addresses national security systems, the Department of War and the Defense Industrial Base. Its inventory prioritizes algorithms outside its approved suites, including DSA, ECDH or ECDSA on curves other than P-384 or P-521, EdDSA, deprecated Diffie-Hellman groups and pairing-based cryptography. Its Commercial National Security Algorithm Suite (CNSA) appendix specifies P-384 for classical ECC and ML-KEM-1024 for post-quantum key establishment.

This series deprecates standalone X25519, X448 and EdDSA (including Ed25519 and Ed448). Use P-384 as the classical fallback, or P-521 where supported. NSA points to [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) for hybrid TLS. This series accepts `X25519MLKEM768` and `SecP384r1MLKEM1024` for key establishment. A hybrid shared secret remains protected while either component holds, but this series does not accept P-256 even as a hybrid component, so do not use `SecP256r1MLKEM768`.

Under [NIST IR 8547, Tables 2 and 4](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf), NIST standards and guidance deprecate quantum-vulnerable signatures and key establishment after 2030 and disallow them after 2035. Earlier deadlines may apply to your deployment. [NIST says](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security) it will publish a more aggressive timeline. Assign an owner and target date to each migration.

- **Long-lived confidentiality:** prioritize exposed connections and stored data whose keys depend on RSA or elliptic curve cryptography. Updating encryption later cannot protect copies an adversary has already collected.
- **Long-lived trust:** plan early for software and firmware verification, trust anchors, and signed records that must remain trustworthy for years. Include the time needed to update every verifier.
- **Blocked dependencies:** request a supported release and migration plan from the supplier. Record the remaining exposure, a review date, and whether replacement is necessary.

Prefer AES-256 for additional quantum security margin, consistent with the [Cryptographic Storage Cheat Sheet](Cryptographic_Storage_Cheat_Sheet.md#algorithms). Use a secure encryption mode. AES-128 remains permitted: [NIST's PQC FAQ](https://csrc.nist.gov/Projects/post-quantum-cryptography/faqs) allows continued use of AES-128, AES-192, and AES-256. Check the public-key protection of encryption keys even when the data itself uses AES.

**Complete when:** the backlog separates confidentiality and signature work, with explicit decisions for dependencies that cannot yet migrate.

### Stage 3: Adopt supported implementations

Upgrade maintained libraries and platform services to implementations of standardized algorithms. Select parameters through the supported protocol and your security requirements. Algorithm support alone does not establish protocol interoperability.

| Use case | Developer action |
| --- | --- |
| Key establishment | Use a supported integration of [ML-KEM (FIPS 203)](https://csrc.nist.gov/pubs/fips/203/final). [NIST IR 8547, Section 4.1.2](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf) recommends ML-KEM-768 by default. It establishes a shared secret for symmetric encryption. Authenticate the peer separately. |
| Transport | Enable hybrid exchange where you control both peers. Pilot with external peers whose support is uncertain. Offer [`X25519MLKEM768` for TLS 1.3](Transport_Layer_Security_Cheat_Sheet.md#set-the-appropriate-diffie-hellman-groups) first ([RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html), enabled by default in [Go 1.24](https://go.dev/doc/go1.24)). Keep certificate and hostname validation enabled. [OpenSSH](https://www.openssh.org/pq.html) defaults to `mlkem768x25519-sha256` from 10.0 and warns about classical-only exchange from 10.1. |
| Signatures | Choose a format and verifier that support [ML-DSA](https://csrc.nist.gov/pubs/fips/204/final) or [SLH-DSA](https://csrc.nist.gov/pubs/fips/205/final). For firmware, [LMS/XMSS](https://csrc.nist.gov/pubs/sp/800/208/final) is also an option when the signer can protect one-time signing state against reuse. Upgrade verifiers before signers, including [JWT verifiers](JSON_Web_Token_Cheat_Sheet.md#public-key-signatures). |
| Stored data | Use your provider's supported migration process for public-key protection of data keys, including existing wrapped keys. Follow the [key rotation and existing-data guidance](Key_Management_Cheat_Sheet.md#cryptoperiods-and-rotation) and retain recovery access during migration. |

A hybrid construction combines classical and post-quantum algorithms. Use the protocol's implementation rather than constructing your own combination. [RFC 9794, Section 5](https://www.rfc-editor.org/rfc/rfc9794.html#section-5) distinguishes hybrid confidentiality from authentication: a hybrid TLS key exchange does not make classical certificate signatures quantum-resistant.

For X.509, distinguish [ML-DSA signatures](https://www.rfc-editor.org/rfc/rfc9881.html) and [composite ML-DSA signatures](https://www.rfc-editor.org/rfc/rfc10073.html) from [ML-KEM key establishment](https://www.rfc-editor.org/rfc/rfc9935.html). For OpenPGP, [RFC 9980](https://www.rfc-editor.org/rfc/rfc9980.html) combines ML-KEM with ECDH for encryption and ML-DSA with EdDSA for signatures. It also defines standalone SLH-DSA signatures. Retired curves can remain components of these standardized schemes when the implementation enforces the full combination. Where a composite certificate profile offers a choice, prefer a P-384, P-521 or RSA-3072 or larger component.

For certificate-based authentication, check the public-key and signature algorithms in the end-entity (leaf) and intermediate certificates, the configured [trust anchor's public-key algorithm](https://www.rfc-editor.org/rfc/rfc5280.html#section-6.1.1), and the runtime's certificate-validation support. [A hybrid leaf certificate alone does not guarantee hybrid authentication of the sender's identity](https://www.rfc-editor.org/rfc/rfc9794.html#section-6).

Where a supported dual-signature scheme requires both signatures, enforce both verifications. Accepting either one permits classical-only acceptance; [NIST describes dual-signature verification](https://csrc.nist.gov/Projects/post-quantum-cryptography/faqs) as requiring all component signatures to succeed. Do not append a custom signature field to an existing token or certificate format.

For signed records needing long-term proof, validate them and preserve evidence through a supported [archive timestamp and renewal process](https://www.rfc-editor.org/rfc/rfc4998.html#section-1.1) before the protecting algorithms become weak. Retaining an old verifier alone does not preserve that proof.

**Complete when:** a supported migration works in a test environment, and the team has documented which security properties it provides.

### Stage 4: Test the full application path

Test with the actual algorithms and parameter sets you will deploy. [NIST's crypto agility guidance, Sections 3.2 and 6.2](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.39-upd1.pdf) calls out larger cryptographic objects and protecting algorithm negotiation.

- Exercise real clients, proxies, gateways, and backend connections. Verify the negotiated key exchange for new connections. For [resumed TLS sessions](https://datatracker.ietf.org/doc/html/rfc9846#section-4.3.9), check the resumption mode and how the original connection and resumption secrets were protected.
- Measure handshake and verification costs under expected load. Check certificate, signature, message, and database field limits. Keep size limits explicit when increasing them.
- Validate complete certificate paths using the deployed runtime and trust configuration. Test rejection of invalid signatures, untrusted certificates, and disallowed algorithms. If both signatures are required, either missing or invalid signature must cause rejection.
- Decide where classical fallback is temporarily allowed. For paths requiring PQC, verify that failures cannot silently trigger a classical-only retry.
- Test existing data, older signed artifacts, backup restoration, and key recovery before retiring old keys or formats.

**Complete when:** compatibility, rejection behavior, recovery, and rollback tests pass for the intended deployment policy.

### Stage 5: Roll out and retire temporary exceptions

Deploy to a small group of services or clients, then expand using the tests and monitoring results. Keep an approved rollback plan and explicit criteria for ending classical-only support, as recommended by the [NCSC migration guidance](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines).

- Record negotiated algorithms and verification outcomes without logging secrets. Alert on unexpected classical-only use and verification failures.
- Treat a rollback to classical-only protection as a security exception with an owner and expiry date. Where PQC is required, pause the affected operation instead of silently weakening the policy.
- Track library security updates and applicable standards. Remove temporary fallback only after required peers and recovery workflows have migrated. Preserve required access to older data and signed records under an explicit legacy policy. For artifact exceptions, follow the [code signing guidance](Software_Supply_Chain_Security_Cheat_Sheet.md#enforce-code-signing).

**Complete when:** required paths demonstrably use the intended protection, and remaining exceptions have owners and retirement dates. Keep the inventory current as dependencies change.

## References

- [NCSC: Timelines for migration to post-quantum cryptography](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines)
- [NIST CSWP 39-upd1: Considerations for Achieving Crypto Agility](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.39-upd1.pdf)
- [NIST IR 8547: Transition to Post-Quantum Cryptography Standards](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf)
