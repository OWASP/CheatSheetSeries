# Post-Quantum Cryptography Cheat Sheet

## Introduction

Quantum computers are actively being developed. By leveraging quantum effects, they would be able to perform certain computations much more efficiently than traditional computers. A sufficiently powerful quantum computer (Cryptographically relevant quantum computer, CRQC) [could be able to break](https://www.rfc-editor.org/rfc/rfc9794.html#section-1) major cryptographic primitives such as RSA, Diffie-Hellman, and elliptic curve cryptography, affecting public-key encryption, key exchange, and digital signatures.

Post-quantum cryptography (PQC) incorporates cryptographic primitives designed to resist attacks from both classical computers and quantum computers.

Applications, systems, protocols and hardware must be migrated to use post-quantum cryptography in order to be protected against future CRQCs. It is important to start this migration as soon as possible. This is especially important for data confidentiality (encryption) because data transferred today using traditional cryptography could be stored in encrypted form today and decrypted later when a CRQC becomes available ("harvest now, decrypt later", HNDL).

## Affected Primitives

The impact of quantum computers is primarily relevant to traditional public-key cryptography primitives (through Shor's algorithm):

| Affected primitives         | Usage         | Algorithms                   |
|-----------------------------|---------------|------------------------------|
| RSA                         | Encryption    | RSAES-PKCS1-v1_5 |
|                             | Signature     | RSASSA-PKCS1-v1_5, RSASSA-PSS |
| Finite Field Diffie Hellman | Key agreement | |
| Elliptic Curve Cryptography | Key agreement | ECDH, X25519, X448 |
|                             | Signature     | ECDSA, EdDSA (Ed25519, Ed448) |

Symmetric cryptographic primitives and hash functions [are also affected](https://www.rfc-editor.org/info/rfc9958/#section-3.1) (through Grover's algorithm); however, the impact is more limited than for public-key cryptography. Appropriate security parameters (symmetric key size, hash output lengths), can mitigate the impact of quantum attacks.

For this reason, PQC algorithms are developed to replace or complement traditional public-key cryptography (and not symmetric cryptography).

## Migration Priority

The [top priority](https://www.rfc-editor.org/info/rfc9958/#name-timeline-for-transition) is to upgrade all affected mechanisms providing data confidentiality (key establishment and public-key encryption mechanisms):

- As explained previously, an attacker could collect encrypted data (e.g. in-transit data) today in the hope of being able to decrypt it later when CRQCs become available ("harvest now, decrypt later", HNDL). Upgrading the affected mechanisms reduces the amount of data potentially exposed to HNDL attacks.
- For secure transport protocols, post-quantum key exchange mechanisms are often negotiated automatically when both peers support them. In some cases, simply upgrading the implementations might be enough to benefit of post-quantum algorithms.
- This applies to traditional public-key encryption schemes (RSAES) as well as most usages of Diffie-Hellman key agreements (both finite field and elliptic curve).

The second priority is to upgrade all long-lifetime affected authentication schemes i.e. traditional digital signatures schemes:

- This applies to RSA signatures (RSASSA) and elliptic curve signatures (ECDSA, EdDSA).
- These usages are not vulnerable to HNDL attacks.
- However long-lifetime signatures (such as PKI trust anchors, software signatures, Secure Boot signatures) are difficult to upgrade. The transition must therefore be done in advance.
- The transition usually involves the provisioning of new long-term keys.

Short-lived authentication mechanisms and confidentiality mechanisms protecting data with a short sensitivity lifetime are lower migration priorities and can be migrated in a third phase.

## PQC Primitives

### Key Establishment

Post-quantum key establishment mechanisms (KEMs) can be used:

- as a replacement for traditional Diffie-Hellman key agreement mechanisms (both finite-field and elliptic-curve);
- as a replacement for traditional public-key encryption schemes, in a KEM-DEM (Key Encapsulation Mechanism – Data Encapsulation Mechanism) construct.

| Primitive | Standard   | Variants    | NIST security |
|-----------|------------|-------------|--------------:|
| ML-KEM    | FIPS 203   | ML-KEM-512  | 1             |
|           |            | ML-KEM-768  | 3             |
|           |            | ML-KEM-1024 | 5             |

ML-KEM-768 is currently the recommended [by NIST](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf) as the default choice.

In practice, post-quantum KEMs are very often deployd in a hybrid scheme i.e. combined with a traditional scheme. For example:

* ECDH X25519 with ML-KEM-768;
* ECDH P-384 with ML-KEM-1024.

### Digital Signatures

Post-quantum digital signature mechanisms can be used as replacements for traditional digital signature schemes to provide post-quantum authentication.

| Primitive     | Standard   | Variants                | NIST security   |
|---------------|------------|-------------------------|----------------:|
| ML-DSA        | FIPS 204   | ML-DSA-44               | 2               |
|               |            | ML-DSA-65               | 3               |
|               |            | ML-DSA-87               | 5               |
| SLH-DSA       | FIPS 205   | SLH-DSA-SHA2-128[s,f]   | 1               |
|               |            | SLH-DSA-SHA2-192[s,f]   | 3               |
|               |            | SLH-DSA-SHA2-256[s,f]   | 5               |
| LMS, HSS      | SP800-208  | With SHA-256/192        | 3               |
|               |            | With SHA-256            | 5               |
| XMSS, XMSS ST | SP800-208  | With SHA-256/192        | 3               |
|               |            | With SHA-256            | 5               |

ML-DSA-65 is currently [considered a good default choice](https://www.ncsc.gov.uk/paper/next-steps-in-preparing-for-post-quantum-cryptography).

Post-quantum digital signatures can be used in a [hybrid scheme](https://www.rfc-editor.org/info/rfc9955/), producing a composite signature with a traditional digital signature. For example:

* ECDSA P-384 with ML-DSA-65;
* Ed25519 with ML-DSA-65;
* RSA-PSS with ML-DSA-65;
* ECDSA P-384 with ML-DSA-87;
* Ed448 with ML-DSA-87.

## Affected applications and protocols

Some examples of affected protocols, applications and technologies:

- TLS and QUIC, e.g. for HTTPS (key establishment and authentication);
- SSH (key establishment and authentication);
- VPNs, IPSec, IKE (key establishment and authentication);
- PKI (certificate signatures);
- JWTs/JOSE (e.g. OpenID Token ID tokens), CWT/COSE, XML signatures;
- DNSSEC (digital signatures);
- DKIM (digital signatures);
- S/MIME, OpenPGP (public-key encryption and digital signatures);
- Code signing (package managers, firmware updates, operating-system updates, Secure Boot, signed firmwares);
- Cryptographic hardware (TPMs, HSMs, smart cards, etc.);
- WebAuthn, FIDO2, Passkeys (digital signatures);
- backup solutions;
- QR-code-based certificates (digital signatures).

## PQC migration planning

This section [PQC migration planning](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines) into stages for application developers: inventory dependencies, prioritize work, adopt supported implementations, test, and roll out. Start the preparation stages even when a dependency cannot yet migrate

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

Prioritize data that must stay confidential for years and systems that will be difficult to update later, following the [NCSC migration planning guidance](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines). Assign an owner and target date to each migration item.

- **Long-lived confidentiality:** prioritize exposed connections and stored data whose keys depend on RSA or elliptic curve cryptography. Updating encryption later cannot protect copies an adversary has already collected.
- **Long-lived trust:** plan early for software and firmware verification, trust anchors, and signed records that must remain trustworthy for years. Include the time needed to update every verifier.
- **Blocked dependencies:** request a supported release and migration plan from the supplier. Record the remaining exposure, a review date, and whether replacement is necessary.

Prefer AES-256 for additional quantum security margin, consistent with the [Cryptographic Storage Cheat Sheet](Cryptographic_Storage_Cheat_Sheet.md#algorithms). Use a secure encryption mode. AES-128 remains permitted: [NIST's PQC FAQ](https://csrc.nist.gov/Projects/post-quantum-cryptography/faqs) allows continued use of AES-128, AES-192, and AES-256. Check the public-key protection of encryption keys even when the data itself uses AES.

**Complete when:** the backlog separates confidentiality and signature work, with explicit decisions for dependencies that cannot yet migrate.

### Stage 3: Adopt supported implementations

Upgrade maintained libraries and platform services to implementations of standardized algorithms. Select parameters through the supported protocol and your security requirements. Algorithm support alone does not establish protocol interoperability.

| Use case | Developer action |
| --- | --- |
| Key establishment | Use a supported integration of the Module-Lattice-Based Key-Encapsulation Mechanism, [ML-KEM (FIPS 203)](https://csrc.nist.gov/pubs/fips/203/final). It establishes a shared secret for symmetric cryptography; it does not directly encrypt application data or authenticate the peer. |
| Transport | Support hybrid (traidional, PQC) exchanges, such as [X25519MLKEM768](https://www.rfc-editor.org/rfc/rfc10024.html), following the [Transport Layer Security (TLS) Cheat Sheet](Transport_Layer_Security_Cheat_Sheet.md#set-the-appropriate-diffie-hellman-groups). Keep certificate and hostname validation enabled. |
| Signatures | Plan a separate migration using a supported signature format and verifier, such as an integration of the Module-Lattice-Based Digital Signature Algorithm (ML-DSA, [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) or (Stateless Hash-Based Digital Signature Algorithm (SLH-DSA ,[FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)). Coordinate signer and verifier upgrades; follow the [JSON Web Token (JWT) guidance](JSON_Web_Token_Cheat_Sheet.md#public-key-signatures) for tokens. |
| Stored data | Use your provider's supported migration process for public-key protection of data keys, including existing wrapped keys. Follow the [key rotation and existing-data guidance](Key_Management_Cheat_Sheet.md#cryptoperiods-and-rotation) and retain recovery access during migration. |

A hybrid construction combines classical and post-quantum algorithms. Use the protocol's implementation rather than constructing your own combination. [RFC 9794, Section 5](https://www.rfc-editor.org/rfc/rfc9794.html#section-5) distinguishes hybrid confidentiality from authentication: a hybrid TLS key exchange does not make classical certificate signatures quantum-resistant.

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
- Track library security updates and applicable standards. Remove temporary fallback only after required peers and recovery workflows have migrated. Preserve required access to older data and signed records under an explicit legacy policy. Once PQC verification is required, restrict classical-only exceptions to identified legacy artifacts; do not use them to accept new artifacts.

**Complete when:** required paths demonstrably use the intended protection, and remaining exceptions have owners and retirement dates. Keep the inventory current as dependencies change.

## References

- [NCSC: Timelines for migration to post-quantum cryptography](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines)
- [NIST CSWP 39-upd1: Considerations for Achieving Crypto Agility](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.39-upd1.pdf)
- [RFC 9794: Terminology for Post-Quantum Traditional Hybrid Schemes](https://www.rfc-editor.org/rfc/rfc9794.html)
- [RFC 9958: Post-Quantum Cryptography for Engineers](https://www.rfc-editor.org/info/rfc9958/)
* [RFC 9955: Hybrid Signature Spectrums](https://www.rfc-editor.org/info/rfc9955/)
* [NIST IR 8547, Transition to Post-Quantum Cryptography Standards](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf)
