# SSH Security Cheat Sheet

## Introduction

Secure Shell (SSH) provides remote login and file transfer. SSH access often gives full control of a machine. This cheat sheet covers [OpenSSH](https://man.openbsd.org/ssh) for interactive administration and Git access. Unattended automation needs a separate credential policy.

The algorithm advice follows the migration policy of this series. See the [Post-Quantum Cryptography Cheat Sheet](Post_Quantum_Cryptography_Cheat_Sheet.md) for the shared background. Recommendations may change as OpenSSH releases add support.

Before you change anything on a server:

- Debian's default `sshd_config` starts with an `Include` line for `/etc/ssh/sshd_config.d/*.conf`. OpenSSH uses the first value it reads for most settings. Check the effective configuration with `sudo sshd -T`.
- Put `Match` blocks at the end of `sshd_config` because each block scopes the directives that follow it up to the next `Match` or the end of the file, and a misplaced directive can pass `sshd -t` if it is allowed in the block. [Server Match rules](https://man.openbsd.org/sshd_config#Match).
- Test the server configuration with `sudo sshd -t` and keep a second session open when you reload `sshd`, so a mistake does not lock you out. Use `sshd -T -C` with connection parameters to check the server's effective settings, and `ssh -G -F` with a configuration file and hostname to check the client's. [Server test modes](https://man.openbsd.org/sshd), [client configuration check](https://man.openbsd.org/ssh#G).
- After reloading, keep the existing session open and select the intended key with `ssh -S none -v -o IdentitiesOnly=yes -i path/to/key user@host`. In the verbose output, match its fingerprint to the offered key and confirm the server accepts it and login succeeds. [`-S none`](https://man.openbsd.org/ssh#S) only prevents connection reuse. Test each [`ProxyJump` host](https://man.openbsd.org/ssh_config#ProxyJump) separately.

## Key Exchange

Key exchange decides how the parties agree on an SSH session's encryption keys. Prioritize it in your migration. In a "harvest now, decrypt later" attack, an attacker records a session today and decrypts its contents later if they can break the key exchange. [OpenSSH post-quantum guidance](https://www.openssh.org/pq.html).

Post-quantum key exchange protects against later decryption of recorded traffic. You still need host verification and user authentication. See [Authentication: User Keys](#authentication-user-keys).

### Recommended

- Use `mlkem768x25519-sha256`. It combines ML-KEM-768 (Module-Lattice-Based Key-Encapsulation Mechanism) with X25519 to protect the session secret even if an attacker breaks X25519. OpenSSH added it in 9.9 and made it the preferred default in 10.0. [RFC 10042 (Informational), Section 2.3.3](https://www.rfc-editor.org/rfc/rfc10042.html#section-2.3.3), [OpenSSH 9.9 release notes](https://www.openssh.org/txt/release-9.9), [OpenSSH 10.0 release notes](https://www.openssh.org/txt/release-10.0).
- Use `mlkem1024nistp384-sha384` only where policy requires P-384 (a standard elliptic curve) and both peers support it. Check support with `ssh -Q kex`. OpenSSH 10.6p2 lacks support for this method.
- Set `KexAlgorithms` explicitly. OpenSSH's default list still includes classical-only methods such as `curve25519-sha256` and `ecdh-sha2-nistp256`, so the defaults do not fail closed.
- Where post-quantum confidentiality is required, offer only [approved hybrids](https://www.openssh.org/pq.html). If policy requires ML-KEM, offer only the [two ML-KEM methods](https://www.rfc-editor.org/rfc/rfc10042.html#section-2.3) above. If the other end cannot negotiate one, [the connection fails](https://www.rfc-editor.org/rfc/rfc4253.html#section-7.1). Upgrade or reconfigure that endpoint instead of falling back.

### Exceptions

- If policy permits, allow the [`sntrup761x25519-sha512` hybrid](https://www.rfc-editor.org/rfc/rfc9941.html#section-3) for an older host that lacks ML-KEM. Give the exception an [owner and expiry date](Post_Quantum_Cryptography_Cheat_Sheet.md#stage-5-roll-out-and-retire-temporary-exceptions). Some older peers require the alias `sntrup761x25519-sha512@openssh.com`.
- Where post-quantum confidentiality is optional, allow classical `ecdh-sha2-nistp384` only as a per-host exception with a named owner and an expiry date.
- Scope each exception to [the affected host](https://man.openbsd.org/ssh_config#Host) in the client configuration. [Upgrade the server](https://www.openssh.org/pq.html) before the exception expires.
- A server cannot make the same exception for only some clients: `sshd_config` does not allow `KexAlgorithms` inside a `Match` block, so offering a classical method on the server offers it to every client.
- Recorded traffic from sessions using classical-only key exchange may be vulnerable to [future quantum decryption](https://www.openssh.org/pq.html).

### Do not use

- Classical-only methods in the global list.
- [`mlkem768nistp256-sha256`](https://www.rfc-editor.org/rfc/rfc10042.html#section-2.3.1) uses P-256, which the [series migration policy](Post_Quantum_Cryptography_Cheat_Sheet.md#stage-2-prioritize-migration-work) excludes even in hybrid key exchange.
- Legacy Diffie-Hellman methods.

### Example configuration

Client (`~/.ssh/config`). The first value found for each option wins, so put exceptions first:

```text
# Exception: owner: ops-team, expires: 2027-06-30
Match host legacy-db.example.com
    KexAlgorithms ecdh-sha2-nistp384

Host *
    KexAlgorithms mlkem768x25519-sha256
```

Server (`/etc/ssh/sshd_config`):

```text
KexAlgorithms mlkem768x25519-sha256
```

### Verify

- List what your build supports: `ssh -Q kex`
- Show a server's effective setting: `sudo sshd -T | grep -i kexalgorithms`
- Show what a client will offer for a host: `ssh -G example.com | grep -i kexalgorithms`
- Check the negotiated key exchange algorithm in the verbose output of `ssh -S none -v user@host`.
- Keep the warning about non-post-quantum key exchange enabled on OpenSSH 10.1 and later. Silence it only per host, with `WarnWeakCrypto no-pq-kex`. [OpenSSH 10.1 release notes](https://www.openssh.org/txt/release-10.1), [OpenSSH post-quantum guidance](https://www.openssh.org/pq.html).

## Authentication: User Keys

Authentication proves who is logging in. Classical login keys remain vulnerable to a sufficiently powerful quantum computer even when post-quantum key exchange protects against later decryption of recorded traffic. See [Key Exchange](#key-exchange).

### Recommended

- Generate a non-exportable P-384 key on a hardware token. Require a personal identification number (PIN) and a touch for use. The private key stays on the token, where malware cannot copy it. Malware can still request signatures while the token's policy permits them.
- Use FIDO (Fast Identity Online) P-384 when the client, server, and authenticator all support it. On OpenSSH 10.6p2, use a PIV (Personal Identity Verification) P-384 key through Public-Key Cryptography Standards #11 (PKCS#11). Set PIN and touch policy on the token with the vendor's tool when generating PIV or hardware-backed RSA keys.
- Fallback: a hardware-generated Rivest-Shamir-Adleman (RSA) key of 3072 bits or more, signing with `rsa-sha2-256` or `rsa-sha2-512`. Keep `ssh-rsa` (Secure Hash Algorithm 1, SHA-1) disabled.
- Always pass the key type to `ssh-keygen`. Without `-t`, OpenSSH 10.6p2 creates an Ed25519 key.

### Existing keys

- FIDO P-256 and Ed25519 keys already in use: no new enrollment.
- Any exception needs a named owner and an expiry date.
- Test the replacement login before revoking the old key.

### FIDO touch and user verification

On the server, use both `touch-required` and `verify-required` in `PubkeyAuthOptions` wherever you allow FIDO keys. Separate the options with spaces. The first requires user presence and prevents an `authorized_keys` entry from waiving it. The second requires the signature to attest user verification, such as by PIN. Keys that can only attest touch will be refused. These options apply only to FIDO keys. Pass `-O verify-required` to `ssh-keygen` at enrollment so the key requires verification for each signature. Without that option, a signature may attest only touch. Omit `-O no-touch-required`, which removes the requirement for user presence. [Server options](https://man.openbsd.org/sshd_config#PubkeyAuthOptions), [FIDO enrollment options](https://man.openbsd.org/ssh-keygen#FIDO_AUTHENTICATOR).

### Do not use

- This sheet's [signing key policy](#authentication-user-keys) excludes [`ssh-mldsa44-ed25519`](https://www.openssh.org/txt/release-10.6) because the classical signing component must be P-384 or RSA (at least 3072 bits). The separate [key exchange policy](#key-exchange) accepts X25519 in [`mlkem768x25519-sha256`](https://www.rfc-editor.org/rfc/rfc10042.html#section-2.3.3).
- Software keys, even `ssh-keygen -t ecdsa -b 384`, for new enrollment: the private key is a file that can be copied.
- `ssh-rsa` (SHA-1 signatures) and RSA keys under 3072 bits.

### Watch for

- Watch for `ssh-mldsa87-p384` in a release after 10.6p2.

### OpenSSH 10.6p2: PIV (P-384) and RSA keys

Server (`/etc/ssh/sshd_config`):

```text
PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384,rsa-sha2-512,rsa-sha2-256
RequiredRSASize 3072
```

[`PubkeyAcceptedAlgorithms`](https://man.openbsd.org/sshd_config#PubkeyAcceptedAlgorithms) limits signature algorithms and [`RequiredRSASize`](https://man.openbsd.org/sshd_config#RequiredRSASize) sets a minimum RSA key size. Neither proves that a private key stays on a token, cannot be exported or requires a PIN or touch. Enforce these requirements through managed enrollment and token policy. For example, see Yubico's [PIV attestation](https://docs.yubico.com/yesdk/users-manual/application-piv/attestation.html) and [PIN and touch policies](https://docs.yubico.com/yesdk/users-manual/application-piv/pin-touch-policies.html). For [FIDO keys](#fido-touch-and-user-verification), use [`PubkeyAuthOptions`](https://man.openbsd.org/sshd_config#PubkeyAuthOptions).

This list rejects plain Ed25519 and FIDO keys. Migrate and test existing users before applying it. To keep existing FIDO P-256 and FIDO Ed25519 keys working for a named user for a limited time, use a `Match` block. The keywords in a `Match` block override the global values:

```text
# Exception for existing FIDO keys. Owner: ops-team. Expires: 2027-06-30.
Match User alice
    PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384,rsa-sha2-512,rsa-sha2-256,sk-ecdsa-sha2-nistp256@openssh.com,sk-ssh-ed25519@openssh.com
    PubkeyAuthOptions touch-required verify-required
```

With `verify-required` set, existing FIDO P-256 and Ed25519 keys enrolled without `-O verify-required` can be refused if their signatures attest only touch. Test each user's key before applying this list. If a key fails for lack of user verification, re-enroll it with `-O verify-required` on an authenticator that supports it.

Write the full list in the `Match` block. A list starting with `+` extends OpenSSH's defaults, which include Ed25519 and P-256. Checks with `sshd -T -C` on 10.6p2 confirmed that Alice gets the exception list and other users keep the global list.

If you use SSH certificates, see [SSH Certificates](#ssh-certificates) for the algorithm variants to add.

Client (`~/.ssh/config`), PIV token:

```text
Host example.com
    PKCS11Provider /path/to/pkcs11-library.so
```

Replace `/path/to/pkcs11-library.so` with the path to the PKCS#11 library for your token.

### FIDO P-384 on supported builds

Before adding the algorithm, check that `ssh -Q key` lists `sk-ecdsa-sha2-nistp384@openssh.com` on both the client and the server. On supported builds with a compatible authenticator, enroll with `ssh-keygen -t ecdsa384-sk -O verify-required`. The examples below were not run on OpenSSH 10.6p2 because it rejects this algorithm with `Bad key types`.

FIDO P-384 uses a distinct algorithm name. Add it to every applicable `PubkeyAcceptedAlgorithms` list, including the global list and each applicable `Match` list. A matching list replaces the global list. Apply the [FIDO touch and user verification settings](#fido-touch-and-user-verification) wherever a list allows FIDO keys, and set `PubkeyAuthOptions` in a user's `Match` block if their FIDO keys would otherwise lack those requirements. A `Match` block that sets only `PubkeyAcceptedAlgorithms` leaves the global `PubkeyAuthOptions` in effect. [Key types](https://man.openbsd.org/ssh-keygen#t), [accepted algorithms](https://man.openbsd.org/sshd_config#PubkeyAcceptedAlgorithms), [Match settings](https://man.openbsd.org/sshd_config#Match).

To allow FIDO P-384 for all users, set the global allowlist and options as follows:

```text
PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384,rsa-sha2-512,rsa-sha2-256,sk-ecdsa-sha2-nistp384@openssh.com
PubkeyAuthOptions touch-required verify-required
```

If Alice has an existing exception, update her allowlist and keep the options explicit in her block:

```text
# Exception for existing FIDO keys. Owner: ops-team. Expires: 2027-06-30.
Match User alice
    PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384,rsa-sha2-512,rsa-sha2-256,sk-ecdsa-sha2-nistp256@openssh.com,sk-ssh-ed25519@openssh.com,sk-ecdsa-sha2-nistp384@openssh.com
    PubkeyAuthOptions touch-required verify-required
```

### Verify

- Supported key types: `ssh -Q key`
- Supported signature algorithms: `ssh -Q sig`
- Public keys on a PKCS#11 token: `ssh-keygen -D /path/to/pkcs11-library.so`
- Server's effective values: `sudo sshd -T | grep -iE 'pubkeyaccepted|requiredrsasize'`

## Host Keys and Host Verification

Host keys let a client check that it is talking to the intended server. A client that accepts an unknown or changed host key can be redirected to an attacker's server, which then sees the user's session.

### Host key type

- Prefer `ecdsa-sha2-nistp384` for host keys. For compatibility, allow RSA keys of at least 3072 bits with `rsa-sha2-256` or `rsa-sha2-512`. Exclude `ssh-mldsa44-ed25519` for host and user keys.
- On OpenSSH 10.6p2, `ssh-keygen -A` creates a P-256 Elliptic Curve Digital Signature Algorithm (ECDSA) host key when the ECDSA host key file is missing. Generate the P-384 key at a new path with `ssh-keygen -t ecdsa -b 384 -f /etc/ssh/ssh_host_ecdsa_p384_key -N ""` and follow the [staged rotation steps](#rotating-host-keys). List the allowed key files with `HostKey` and restrict what the server offers with `HostKeyAlgorithms`. [Server configuration manual](https://man.openbsd.org/sshd_config#HostKey).
- Keep private host key files owned by root with no group or world access (mode `0600`). sshd refuses a private host key file that is group or world accessible.
- Do not accept a host key type that your policy excludes just because it is the default. The server's default `HostKeyAlgorithms` list contains Ed25519, P-256 and `ssh-mldsa44-ed25519` entries. Check what your client will accept with `ssh -G host | grep -i hostkeyalgorithms`.
- After authenticating the server with an already trusted plain key from `UserKnownHostsFile`, the client can add the server's other host keys. Look for `Learned new hostkey` in verbose output. OpenSSH 10.6p2 filters additional keys against the client's `HostKeyAlgorithms` list before accepting them. Set `UpdateHostKeys no` only if you distribute host keys another way, because you must then distribute new host keys manually and skip any rotation steps that rely on clients learning the new key. [Client configuration manual](https://man.openbsd.org/ssh_config#UpdateHostKeys).

### Verifying a host

- Do not accept a fingerprint you were not given through a trusted channel. Get the fingerprint from the server itself (`ssh-keygen -l -f /etc/ssh/ssh_host_ecdsa_p384_key.pub`) or from your provider's console, and compare it with what the client shows.
- Set `StrictHostKeyChecking yes` for production hosts. For plain-key verification, add the host key to `known_hosts` through a verified channel before the first connection, or it will fail. The default, `ask`, depends on each user answering the prompt correctly, and `accept-new` accepts any key on first connection.
- Never set `StrictHostKeyChecking no`. It lets a client continue after a host key has changed (with some restrictions).
- Investigate unexpected host key changes. Confirm the new fingerprint through a trusted channel before updating `known_hosts`.
- `HashKnownHosts yes` stores hashes instead of plaintext hostnames in new `known_hosts` entries. Guessed names can still be tested, and hashing can break hostname completion.
- Generate SSH fingerprint (SSHFP) records with `ssh-keygen -r host.example.com. -f /etc/ssh/ssh_host_ecdsa_p384_key.pub` and publish only [SHA-256 records (digest type `2`)](https://www.rfc-editor.org/rfc/rfc6594.html#section-3.1.1). OpenSSH has [announced SHA-1 deprecation](https://www.openssh.org/txt/release-10.1) for SSHFP. `dig -t SSHFP host.example.com` only [looks up the records](https://bind9.readthedocs.io/en/v9.20.23/manpages.html#dig-dns-lookup-utility).
- With `VerifyHostKeyDNS yes`, the client trusts a matching fingerprint without a prompt, even with `StrictHostKeyChecking yes`, if the resolver reports that DNS Security Extensions (DNSSEC) validated it. Use a trusted local validating resolver or an authenticated connection to a trusted validating resolver. Otherwise, use `VerifyHostKeyDNS ask` with `StrictHostKeyChecking yes` and a verified `known_hosts` entry, or use host certificates. [OpenSSH 10.6p2 host key verification](https://github.com/openssh/openssh-portable/blob/d449e662b6b8b8cb20e852d8084c269af1c5e8f1/sshconnect.c#L1576-L1598), [client configuration manual](https://man.openbsd.org/ssh_config#VerifyHostKeyDNS), [SSHFP trust requirements](https://www.rfc-editor.org/rfc/rfc4255.html#section-2.4).
- `VisualHostKey yes` shows an ASCII picture of the host key at each login. A different picture signals a changed key, but similar pictures are not proof that the key is the same.
- List the fingerprints and pictures of all known hosts with `ssh-keygen -lv -f ~/.ssh/known_hosts`.

### Rotating host keys

- Add the new host key first and keep the old one for a while. With `UpdateHostKeys` enabled, a client can learn the new key before you remove the old one. It defaults to off if you override `UserKnownHostsFile` or enable `VerifyHostKeyDNS`.
- `UpdateHostKeys` does not work when the host authenticated with a certificate or via `GlobalKnownHostsFile`. In those cases, ship the new key or certificate through your normal distribution.
- Distribute and verify the new key before removing the old one. Clients that lack a trusted key may warn or refuse to connect. Finish host key migration before narrowing `HostKeyAlgorithms` to the final list.

### Revoking host keys

- Use `RevokedHostKeys` on the client with a file or Key Revocation List (KRL). If that file is missing or unreadable, host authentication is refused for all hosts, so deploy it atomically and monitor it.

### Example configuration

Server (`/etc/ssh/sshd_config`):

```text
HostKey /etc/ssh/ssh_host_ecdsa_p384_key
HostKeyAlgorithms ecdsa-sha2-nistp384
```

Client (`~/.ssh/config`):

`RequiredRSASize 3072` makes the client refuse RSA host keys smaller than 3072 bits.

```text
Host *
    StrictHostKeyChecking yes
    HostKeyAlgorithms ecdsa-sha2-nistp384,rsa-sha2-512,rsa-sha2-256
    RequiredRSASize 3072
```

### Verify

- Host key types your build supports: `ssh -Q HostKeyAlgorithms`
- Server's effective setting: `sudo sshd -T | grep -iE 'hostkey'`
- Fingerprint of a host key file: `ssh-keygen -l -f /etc/ssh/ssh_host_ecdsa_p384_key.pub`
- Check the host key in the verbose output of `ssh -S none -v user@host`.

## SSH Certificates

### Recommended

- An OpenSSH certificate binds a public key to an identity, principals, and usage options under a certificate authority (CA) signature. Trust the CA to verify many keys. OpenSSH uses its own certificate format, distinct from X.509. [Certificate manual](https://man.openbsd.org/ssh-keygen#CERTIFICATES).
- Keep the CA private key off ordinary servers. Anyone who can sign with a trusted CA key can issue credentials within that CA's trust scope. Sign using a CA key on a PKCS#11 token (`ssh-keygen -D`) or in a dedicated `ssh-agent` (`ssh-keygen -U`). With either option, pass the CA public key to `-s`. Keep signing access limited. Post-quantum key exchange leaves classical CA signatures vulnerable to a sufficiently powerful quantum computer. [Certificate signing](https://man.openbsd.org/ssh-keygen#CERTIFICATES), [OpenSSH post-quantum guidance](https://www.openssh.org/pq.html).
- Prefer a P-384 CA key. If issuing certificates with an RSA CA key, require at least 3072 bits at issuance. `CASignatureAlgorithms` controls the signature algorithms only. Set `CASignatureAlgorithms ecdsa-sha2-nistp384,rsa-sha2-512,rsa-sha2-256` on the server for user certificates and on the client for host certificates. [Server option](https://man.openbsd.org/sshd_config#CASignatureAlgorithms), [client option](https://man.openbsd.org/ssh_config#CASignatureAlgorithms).

### Example configuration

Issue short-lived certificates. Set an explicit expiry with `ssh-keygen -V` based on the access window or renewal schedule. Set the maximum lifetime for your deployment. [Validity option in ssh-keygen(1)](https://man.openbsd.org/ssh-keygen#V).

Give each certificate a principal (`-n`), an ID for audit (`-I`), and a distinct serial number per CA (`-z`). Use `-h` for a host certificate. Start user certificates with `-O clear` and enable only the permissions needed. `verify-required` and `no-touch-required` apply only to FIDO keys. The lifetimes below are illustrative. [Certificate signing options](https://man.openbsd.org/ssh-keygen#CERTIFICATES).

```text
ssh-keygen -s ca -I alice-access -n alice -V +1h -z 1 -O clear -O permit-pty user.pub
ssh-keygen -s ca -I example-host -h -n example.com -V +1d -z 2 host.pub
```

- **Trust user certificates.** Point `TrustedUserCAKeys` at a file containing the public keys of trusted user CAs, one per line. For these CAs, if you configure an `AuthorizedPrincipalsFile`, at least one certificate principal must appear in that account's file. With no principals file or command configured, the login username must appear in the certificate. Audit `cert-authority` entries in `authorized_keys` and use `principals=` on those entries to restrict their CAs separately. Where trust must be centrally managed, keep the authorized keys files and their parent directories unwritable by users. [Trusted user CAs](https://man.openbsd.org/sshd_config#TrustedUserCAKeys), [authorized principals](https://man.openbsd.org/sshd_config#AuthorizedPrincipalsFile), [authorized keys format](https://man.openbsd.org/sshd#AUTHORIZED_KEYS_FILE_FORMAT).
- **Trust host certificates.** Set `HostCertificate` to the host certificate file and make sure its public key matches a configured `HostKey`. In the client's `known_hosts`, use an `@cert-authority` entry with the permitted hostnames or patterns and the CA public key. If `StrictHostKeyChecking` is off, the client can continue after an `@revoked` match (observed on OpenSSH 10.6p2). For fail-closed revocation, use `RevokedHostKeys` with an atomically replaced file. [Known hosts format](https://man.openbsd.org/sshd#SSH_KNOWN_HOSTS_FILE_FORMAT), [client revocation setting](https://man.openbsd.org/ssh_config#RevokedHostKeys).
- **Allow the certificate algorithms.** Add permitted certificate variants, such as `ecdsa-sha2-nistp384-cert-v01@openssh.com`, to the `PubkeyAcceptedAlgorithms` lists in [Authentication](#authentication-user-keys), including applicable user `Match` lists, and to the client and server `HostKeyAlgorithms` lists in [Host Keys](#host-keys-and-host-verification). Exclude `ssh-mldsa44-ed25519-cert`. [Server user algorithms](https://man.openbsd.org/sshd_config#PubkeyAcceptedAlgorithms), [server host algorithms](https://man.openbsd.org/sshd_config#HostKeyAlgorithms), [client host algorithms](https://man.openbsd.org/ssh_config#HostKeyAlgorithms).

Place `HostCertificate`, `TrustedUserCAKeys`, `AuthorizedPrincipalsFile` and `RevokedKeys` before the first `Match` block to apply them globally. `HostCertificate` is rejected inside `Match`.

```text
# Server: /etc/ssh/sshd_config
TrustedUserCAKeys /etc/ssh/user_ca.pub
AuthorizedPrincipalsFile /etc/ssh/auth_principals/%u
RevokedKeys /etc/ssh/revoked.krl
HostCertificate /etc/ssh/ssh_host_ecdsa_p384_key-cert.pub

# Client: ~/.ssh/known_hosts
@cert-authority example.com ecdsa-sha2-nistp384 <base64-ca-public-key>
```

### Revoke certificates

Use a KRL. In `ssh-keygen`, use `-k` to create a KRL and `-k -u` to update a staging copy. To revoke a certificate by serial number or key ID, specify its CA public key with `-s` and supply a file with a `serial:` or `id:` entry. Distribute the KRL through `RevokedKeys` on servers and `RevokedHostKeys` on clients. Replace the configured file atomically. If it is unreadable, server public-key authentication fails for all users, or client host authentication fails for all hosts. Keep lifetimes short to limit how long a certificate can be used if revocation distribution fails. [KRL manual](https://man.openbsd.org/ssh-keygen#KEY_REVOCATION_LISTS), [server revocation setting](https://man.openbsd.org/sshd_config#RevokedKeys), [client revocation setting](https://man.openbsd.org/ssh_config#RevokedHostKeys).

### Verify

Inspect the certificate's principals, validity, serial, and extensions. Query the certificate itself to verify a serial-based revocation. Query the public key to check whether the underlying key was revoked.

```text
ssh-keygen -L -f user-cert.pub
ssh-keygen -Q -f krl user-cert.pub
ssh-keygen -Q -f krl user.pub
```

## Hardening

### Server

- Before disabling password or root login or enabling `AllowGroups`, verify a key-based login in a new session as a non-root user in an allowed group. Keep the existing session open until the new settings work.
- Allow only key-based login. Set `PasswordAuthentication no` and `KbdInteractiveAuthentication no` on both the server and client. On the server, pluggable authentication modules (PAM) can still prompt for an account password through keyboard-interactive authentication. Disable both methods to enforce key-only login. [Server configuration manual](https://man.openbsd.org/sshd_config#KbdInteractiveAuthentication).
- Set `AuthenticationMethods publickey` so that no other method is offered.
- Disable direct root login with `PermitRootLogin no`. The default is `prohibit-password`, which still allows root to log in with a key.
- Limit who can log in with `AllowUsers` or `AllowGroups`. For example, before setting `AllowGroups ssh-users`, create the group and add your account. If the group is missing or empty, no one can log in.
- Set `LogLevel VERBOSE` for more detailed server logs. [Server log levels](https://man.openbsd.org/sshd_config#LogLevel).
- For example, set [`ClientAliveInterval 100`](https://man.openbsd.org/sshd_config#ClientAliveInterval) (default `0`) and keep [`ClientAliveCountMax 3`](https://man.openbsd.org/sshd_config#ClientAliveCountMax) (the default). This disconnects unresponsive clients. An idle user's client can still reply and stay connected.
- Forwarding: if nobody needs it, set `DisableForwarding yes`. It turns off X11, agent, TCP and Unix-socket forwarding in one setting. TCP and agent forwarding are allowed by default, and the tested Debian package sets `X11Forwarding yes` in its default configuration. Keep `PermitTunnel no` (the default) to disable tunnel device forwarding separately. This option is allowed in `Match`. Before OpenSSH 10.0, `DisableForwarding` failed to disable X11 and agent forwarding, so also set `X11Forwarding no` and `AllowAgentForwarding no` unless your distribution backported the fix. [OpenSSH 10.0 release notes](https://www.openssh.org/txt/release-10.0).
- For restricted accounts, limit shell access as well. Users with a shell can run their own forwarders.
- Check what is in effect with `sudo sshd -T`, because a drop-in file in `/etc/ssh/sshd_config.d/` can override the main file.

### Agent forwarding

- Keep `ForwardAgent no` (the default). Anyone who can access the forwarded agent socket on the remote host can use the loaded identities, subject to confirmation and destination constraints.
- Use `ProxyJump` to reach a host through a jump host. The jump host forwards the TCP connection, and your client handles target authentication locally. [SSH client manual](https://man.openbsd.org/ssh#J).
- If you automatically add file-based keys to your agent, use `AddKeysToAgent confirm` to require approval for each use. Add a lifetime, as in `AddKeysToAgent confirm 1h`, to remove the key after that interval. [Client configuration manual](https://man.openbsd.org/ssh_config#AddKeysToAgent).

### Port and X11 forwarding

- Keep `GatewayPorts no` (the default) on the server to restrict remote TCP listeners to loopback. The client setting of the same name defaults to `no` for local listeners.
- If forwarding is needed for some users, limit it per user in a `Match` block. `PermitOpen host:port` limits where TCP forwardings may connect, `PermitListen` limits where remote forwardings may listen, and `none` for either prohibits all of that kind. `DisableForwarding` is also allowed in `Match`.
- Close idle forwarded TCP channels with `ChannelTimeout direct-tcpip=5m forwarded-tcpip=5m`. This closes the idle channels. The client can still open another forwarding channel.
- Set `Compression no` on the server and client unless you need it. The [server configuration manual](https://man.openbsd.org/sshd_config#Compression) recommends keeping compression off when trusted and untrusted traffic share a connection because compression can reveal information about session contents. The server default is `yes` after authentication, and the client default is `no`. OpenSSH 10.6 disabled LZ77 dictionary compression to mitigate leaks between channels sharing a connection. Set `Compression` globally outside `Match` blocks on the server. [OpenSSH 10.6 release notes](https://www.openssh.org/txt/release-10.6).
- Keep `ForwardX11 no` on the client (the default). Debian sets `ForwardX11Trusted yes`. If you need X11 forwarding, set `ForwardX11Trusted no` to limit remote applications' access to the local display. This is the upstream default. [Client configuration manual](https://man.openbsd.org/ssh_config#ForwardX11Trusted).

### Verify

- Client's effective settings for a host: `ssh -G host.example.com`
- Server's effective settings: `sudo sshd -T`
- Test a configuration file before using it: `sudo sshd -t`

## Network Exposure and Login Limits

### Network access

[Keep SSH off the public internet](https://docs.cloud.google.com/compute/docs/connect/ssh-best-practices/network-access?hl=en#reduce-network-exposure). Connect through a [virtual private network (VPN)](https://docs.cloud.google.com/compute/docs/connect/ssh-using-vpn) or a [bastion](https://docs.cloud.google.com/compute/docs/connect/ssh-using-bastion-host) using [`ProxyJump`](#agent-forwarding). Allow inbound SSH through the server's firewall only from the VPN or the [bastion address](https://docs.cloud.google.com/compute/docs/connect/ssh-best-practices/network-access?hl=en#use-a-bastion-host). Set [`ListenAddress`](https://man.openbsd.org/sshd_config#ListenAddress) to the management interface's IP address. By default, sshd listens on all local addresses.

On the bastion, place this [`Match Group` block](https://man.openbsd.org/sshd_config#Match) for forwarding-only accounts after global settings and before overlapping `Match` blocks. The first matching value for each setting wins. Replace the group and destination with your own.

```text
Match Group ssh-jump
    DisableForwarding no
    AllowTcpForwarding local
    PermitOpen app.example.com:22
    AllowStreamLocalForwarding no
    AllowAgentForwarding no
    X11Forwarding no
    PermitTunnel no
    PermitTTY no
    ForceCommand /bin/false
```

[`DisableForwarding yes`](https://man.openbsd.org/sshd_config#DisableForwarding) would break [`ProxyJump`](https://man.openbsd.org/ssh_config#ProxyJump). Disable [Unix-socket](https://man.openbsd.org/sshd_config#AllowStreamLocalForwarding), [agent](https://man.openbsd.org/sshd_config#AllowAgentForwarding), [X11](https://man.openbsd.org/sshd_config#X11Forwarding) and [tunnel device forwarding](https://man.openbsd.org/sshd_config#PermitTunnel). Allow only [local TCP forwarding](https://man.openbsd.org/sshd_config#AllowTcpForwarding) to [approved destinations](https://man.openbsd.org/sshd_config#PermitOpen). For restricted keys, use [`restrict,port-forwarding`](https://man.openbsd.org/sshd#AUTHORIZED_KEYS_FILE_FORMAT) in `authorized_keys`. Neither `restrict` nor [`PermitTTY no`](https://man.openbsd.org/sshd_config#PermitTTY) blocks command execution, so use [`ForceCommand`](https://man.openbsd.org/sshd_config#ForceCommand) with `/bin/false`.

### Login limits

- Keep [`PerSourcePenalties`](https://man.openbsd.org/sshd_config#PerSourcePenalties) enabled (the default since [OpenSSH 9.8](https://www.openssh.org/txt/release-9.8)). Repeated failed logins can temporarily block new connections from the same source. For example, [`PerSourceNetBlockSize 32:64`](https://man.openbsd.org/sshd_config#PerSourceNetBlockSize) tracks each IPv4 address separately but groups IPv6 addresses by `/64`. The default `32:128` tracks each address separately.
- By default, no source is exempt. Adding the bastion's address to [`PerSourcePenaltyExemptList`](https://man.openbsd.org/sshd_config#PerSourcePenaltyExemptList) on the target avoids a shared penalty for users connecting from that address. Abusive connections through the bastion also escape these penalties.
- Limit attempts per connection, for example with [`MaxAuthTries 3`](https://man.openbsd.org/sshd_config#MaxAuthTries) (default `6`). To avoid using up attempts on unrelated keys, set [`IdentitiesOnly yes`](https://man.openbsd.org/ssh_config#IdentitiesOnly) and an explicit [`IdentityFile`](https://man.openbsd.org/ssh_config#IdentityFile) for that host on the client. `IdentityFile` entries accumulate, so another key can succeed first. With [`PKCS11Provider`](https://man.openbsd.org/ssh_config#PKCS11Provider), use a file containing the [selected public key](https://man.openbsd.org/ssh-keygen#D) from `ssh-keygen -D /path/to/pkcs11-library.so` as `IdentityFile`.
- Setting [`LoginGraceTime 30`](https://man.openbsd.org/sshd_config#LoginGraceTime) allows 30 seconds to log in (default `120`). Allow more time if users need it to meet the token's [PIN and touch requirements](https://docs.yubico.com/yesdk/users-manual/application-piv/pin-touch-policies.html).
- With [`MaxStartups 10:30:60`](https://man.openbsd.org/sshd_config#MaxStartups) (default `10:30:100`), sshd starts refusing 30% of new connections at 10 concurrent unauthenticated connections. The probability rises to 100% at 60.
- [Rate-limit new SSH connections per source](https://manpages.ubuntu.com/manpages/resolute/man8/ufw.8.html#rule-syntax) or apply log-based bans only where you see real client addresses. Behind a bastion, one limit or ban can block everyone using it. For repeated failures, consider [Fail2Ban](https://github.com/fail2ban/fail2ban) or [CrowdSec with a remediation component](https://docs.crowdsec.net/docs/concepts/#example-from-a-log-line-to-a-block).

### Verify

- Check [configured listening addresses and login limits](https://man.openbsd.org/sshd#T) with `sudo sshd -T | grep -iE 'listenaddress|persource|maxauthtries|logingracetime|maxstartups'`.
- Check the [bastion rules](https://man.openbsd.org/sshd#C) with `sudo sshd -T -C user=alice,host=client.example.com,addr=192.0.2.1`. Test a member of `ssh-jump` and a user outside the group.

## Key Lifecycle

### Rotate keys

Generate a new hardware-backed key, enroll it, and test a new login with it. Revoke the old key after the test succeeds. Give each existing-key exception a named owner and an expiry date. Review it on that date and remove it when the replacement works.

### Audit access

- Check each path in `AuthorizedKeysFile`. The 10.6p2 defaults are `~/.ssh/authorized_keys` and `~/.ssh/authorized_keys2`. List fingerprints from each file, for example with `ssh-keygen -l -f ~/.ssh/authorized_keys`, and check which account and owner still need each key. [Authorized key paths](https://man.openbsd.org/sshd_config#AuthorizedKeysFile), [fingerprint command](https://man.openbsd.org/ssh-keygen#l).
- Apply per-entry limits where you keep plain keys. Use `restrict` to turn off forwarding, terminal allocation, and user startup scripts for keys that do not need them. It leaves command execution available. For single-purpose keys, also use `command=` or another forced-command mechanism. Use `from=` to limit where a key can be used when the source address is predictable. Prefer short-lived certificates to long-lived per-key entries where you can operate a CA. [Authorized keys format](https://man.openbsd.org/sshd#AUTHORIZED_KEYS_FILE_FORMAT).
- Use distinct certificate key IDs to tie issuance records to authentication events. sshd logs the certificate ID when the certificate is used for authentication. Check your deployment's log output before relying on a specific fingerprint or log format. [Certificate key IDs](https://man.openbsd.org/ssh-keygen#CERTIFICATES), [server logging](https://man.openbsd.org/sshd_config#LogLevel).

### Offboard users

- Revoke the outgoing user's key or certificate in the KRL. Check for other issued certificates that are still within their validity periods and revoke those too.
- Remove the user's `authorized_keys` and certificate principal entries from the applicable files.
- Confirm the replacement KRL was deployed atomically, is readable by the verifier, and reports the intended keys and certificates as revoked.
- Select the [revoked key](https://man.openbsd.org/sshd_config#RevokedKeys) with `ssh -S none -v -o IdentitiesOnly=yes -i path/to/key user@host`. In the verbose output, identify the offered key by fingerprint and confirm the server rejects it, even if another key succeeds.
- Revoking credentials leaves existing sessions, multiplexed connections, and forwarding channels open. End the user's active sessions and connections as appropriate. [Revoked keys](https://man.openbsd.org/sshd_config#RevokedKeys), [connection sharing](https://man.openbsd.org/ssh_config#ControlMaster).

## References

- [RFC 10042 (Informational), SSH hybrid key exchange with ML-KEM](https://www.rfc-editor.org/rfc/rfc10042.html#section-2.3.3)
- OpenSSH release notes for [9.9](https://www.openssh.org/txt/release-9.9), [10.0](https://www.openssh.org/txt/release-10.0), [10.1](https://www.openssh.org/txt/release-10.1), and [10.6p2](https://www.openssh.org/txt/release-10.6p2)
- OpenSSH manuals for [ssh](https://man.openbsd.org/ssh), [sshd](https://man.openbsd.org/sshd), [ssh_config](https://man.openbsd.org/ssh_config), [sshd_config](https://man.openbsd.org/sshd_config), and [ssh-keygen](https://man.openbsd.org/ssh-keygen)
- [Post-Quantum Cryptography Cheat Sheet](Post_Quantum_Cryptography_Cheat_Sheet.md)
