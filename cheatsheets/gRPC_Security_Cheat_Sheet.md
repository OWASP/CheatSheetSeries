# gRPC Security Cheat Sheet

## Introduction

gRPC (gRPC Remote Procedure Call) is a high-performance, language-neutral RPC framework that uses HTTP/2 for transport and Protocol Buffers for serialization. While gRPC offers significant performance advantages for microservices and distributed systems, it introduces unique security challenges that differ from traditional REST APIs.

The following sections cover essential security controls for protecting gRPC services from common attack vectors.

## Transport Security

### Always Use TLS in Production

Production deployments need TLS encryption to protect against eavesdropping and man-in-the-middle attacks.

```go
// Go - Secure server with TLS
creds, err := credentials.NewServerTLSFromFile(certFile, keyFile)
if err != nil {
    log.Fatalf("Failed to load TLS credentials: %v", err)
}
s := grpc.NewServer(grpc.Creds(creds))
```

Configure TLS 1.2 or higher with strong cipher suites, and disable weak protocols and ciphers. Prefer [TLS 1.3 with `X25519MLKEM768`](Transport_Layer_Security_Cheat_Sheet.md#set-the-appropriate-diffie-hellman-groups).

### Implement Mutual TLS (mTLS) for Service-to-Service Communication

Configure the server to require and verify client certificates, so that only callers holding a certificate issued by your certificate authority can connect. gRPC's [built-in TLS support](https://grpc.io/docs/guides/auth/#supported-auth-mechanisms) includes client certificates for mutual authentication.

In grpc-go, [`credentials.NewServerTLSFromFile`](https://pkg.go.dev/google.golang.org/grpc/credentials#NewServerTLSFromFile) loads only a certificate and key, and the [`crypto/tls`](https://pkg.go.dev/crypto/tls#Config) default is not to request client certificates, so it does not provide mTLS. Build the server credentials with [`credentials.NewTLS`](https://pkg.go.dev/google.golang.org/grpc/credentials#NewTLS) and a `tls.Config` that sets `ClientAuth` to [`tls.RequireAndVerifyClientCert`](https://pkg.go.dev/crypto/tls#RequireAndVerifyClientCert) and `ClientCAs` to your certificate authority pool.

Use short-lived certificates (90 days or less) with automated rotation to limit the impact of compromised keys.

## Authentication and Authorization

### Implement Strong Authentication

Authenticate the caller on the server for each protected service method, before the method's handler runs. gRPC carries caller credentials in [two places](https://grpc.io/docs/guides/auth/#authentication-api):

- **Channel credentials**, such as TLS, apply to the whole connection. With mTLS, the server authenticates its immediate peer, which may be a proxy. TLS without client certificates does not identify the caller.
- **Call credentials**, such as an OAuth 2.0 access token, are sent as metadata with each call, normally in the `authorization` header. Verify them on the server, usually in a server interceptor.

Send call credentials only over TLS. Put credentials in metadata, not in gRPC method parameters. Use short-lived tokens (15-60 minutes) with expiration and refresh. Return `UNAUTHENTICATED` when the caller cannot be identified.

### Cover Unary and Streaming Calls

Confirm that authentication and authorization checks cover every call type in your gRPC implementation. In grpc-go, a [`UnaryServerInterceptor`](https://pkg.go.dev/google.golang.org/grpc#UnaryServerInterceptor) runs only for unary RPCs, and streaming RPCs go through a [`StreamServerInterceptor`](https://pkg.go.dev/google.golang.org/grpc#StreamServerInterceptor). Registering a unary interceptor does not protect streaming methods, so apply the same authentication and authorization checks through both interceptor types:

```go
// Go - illustrative: one check, registered for both call types
s := grpc.NewServer(
    grpc.Creds(creds),
    grpc.ChainUnaryInterceptor(authUnary),
    grpc.ChainStreamInterceptor(authStream),
)
```

A stream interceptor checks the caller once, when the stream starts. Later messages on the same stream are not checked again unless you wrap the stream's receive method or check them in the handler. The [grpc-go interceptor example](https://github.com/grpc/grpc-go/blob/master/examples/features/interceptor/server/main.go) shows the wrapping, but its wrapper only logs. Check each received message that names a resource the caller must be allowed to access. End a token-authenticated stream by the time its token expires.

### Enforce Granular Authorization

Check permission for each protected method based on the principle of least privilege:

- Map each full method name (`/package.Service/Method`, available to both interceptor types) to the permission it requires, and [deny by default](Authorization_Cheat_Sheet.md#deny-by-default): reject any method that has no entry.
- When a request names a resource, such as an account ID in a message field, check that the caller may access that specific resource. A method-level check does not cover this. See [lookup IDs](Authorization_Cheat_Sheet.md#ensure-lookup-ids-are-not-accessible-even-when-guessed-or-cannot-be-tampered-with).
- Return `PERMISSION_DENIED` when an identified caller lacks permission, as defined in the [gRPC status codes](https://grpc.io/docs/guides/status-codes/).

Log all authorization failures to detect potential attacks and compliance violations.

## Input Validation and Data Security

### Validate All Protocol Buffer Messages

Protocol Buffers provide type safety but not business logic validation. Always perform thorough server-side validation.

```protobuf
// Use protoc-gen-validate for automatic validation
syntax = "proto3";
import "validate/validate.proto";

message CreateUserRequest {
  string email = 1 [(validate.rules).string.email = true];
  string name = 2 [(validate.rules).string = {min_len: 1, max_len: 100}];
  int32 age = 3 [(validate.rules).int32 = {gte: 0, lte: 150}];
}
```

Use allowlist validation for string inputs to prevent unexpected characters and injection attempts.

### Prevent Injection Attacks

Validate user input carefully when used in database queries or system operations.

```go
// Go - Safe database query with parameterization
func getUserByEmail(email string) (*User, error) {
    if !isValidEmail(email) {
        return nil, errors.New("invalid email format")
    }
    
    query := "SELECT id, name, email FROM users WHERE email = ?"
    row := db.QueryRow(query, email)
    
    var user User
    err := row.Scan(&user.ID, &user.Name, &user.Email)
    return &user, err
}
```

Always use prepared statements for database operations to prevent [SQL injection](SQL_Injection_Prevention_Cheat_Sheet.md).

### Implement Message Size Limits

Set application-appropriate limits on individual messages in both directions. In grpc-go, the server's [`MaxRecvMsgSize`](https://pkg.go.dev/google.golang.org/grpc#MaxRecvMsgSize) already defaults to 4 MiB. A stream can still carry many individually valid messages, so a per-message limit does not bound the total data or processing work for the stream.

```go
// Go - Set message size limits
s := grpc.NewServer(
    grpc.MaxRecvMsgSize(4*1024*1024), // 4 MiB max receive
    grpc.MaxSendMsgSize(4*1024*1024), // 4 MiB max send
)
```

Limit streaming sessions and message counts to prevent resource exhaustion. Monitor and enforce maximum messages per stream and maximum session duration.

## Rate Limiting and Resource Protection

### Implement Request Rate Limiting

Protect services from request flooding and resource exhaustion. A limit checked when a call starts does not limit the messages sent over a stream that is already open, and a limit kept in one process does not apply across replicas. Plan limits at each point below. Key client limits to the authenticated identity or a trusted connection property, not to arbitrary forwarded headers. Cap the number of clients a limiter tracks and expire idle entries, so that many distinct clients cannot exhaust its memory. Return `RESOURCE_EXHAUSTED` when your code rejects a call for exceeding a limit.

| When | What to limit | Where to enforce it | How to verify |
| --- | --- | --- | --- |
| A call starts | Calls per client and per method; concurrent streams per connection and per client | Unary and stream server interceptors; a per-connection stream cap such as grpc-go's [`MaxConcurrentStreams`](https://pkg.go.dev/google.golang.org/grpc#MaxConcurrentStreams), which applies to each connection when you use `Serve` (with `ServeHTTP`, set the stream cap on the HTTP/2 server that hosts it); a per-client open-stream count checked when a stream starts, to cover a client that opens several connections | Send calls above the limit from one client. Excess calls fail with `RESOURCE_EXHAUSTED` while other clients still succeed. Open more streams on one connection than the cap and confirm that no more than the cap run at once and that the extra calls [wait in the client](https://grpc.io/docs/guides/performance/). Then open several connections with one identity and confirm that the client's total open streams stay at its cap. |
| A stream is active | Message size; messages per stream in each direction; stream duration and idle time | [Message size limits](#implement-message-size-limits); a wrapped stream that counts received and sent messages; server-enforced duration timeouts, and receive-idle timeouts while the server expects client messages, that terminate the RPC and stop its work. Run these on their own timer, because a receive call can block until a message arrives | Test each limit on a separate stream: send an oversized message, exceed the message count in each direction, keep sending past the duration limit, or send nothing past the idle timeout. Each case ends the stream with an error. |
| Across service replicas | Total calls per client across all instances | A shared rate-limiting service, such as [Envoy global rate limiting](https://www.envoyproxy.io/docs/envoy/latest/intro/arch_overview/other_features/global_rate_limiting); [per-instance limits](https://www.envoyproxy.io/docs/envoy/latest/intro/arch_overview/other_features/local_rate_limiting) can reduce load on it. Set the failure policy for when the service errors or times out: Envoy's [`failure_mode_deny`](https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/filters/http/ratelimit/v3/rate_limit.proto) set to `true` rejects traffic, and `false` lets it through. Fail closed where the limit is a security boundary. If you fail open, aggregate enforcement is lost during the outage, so keep per-instance limits as a bound | Spread calls above the total limit across several replicas. Calls are rejected once the total is reached, even though no single replica reaches its own limit. Then make the rate-limit service return errors and respond slower than its timeout, and confirm that calls are rejected when failing closed, or that the per-instance limits still apply when failing open. |

Envoy's rate limit filter returns `UNAVAILABLE` for a rate-limited gRPC call by default, which clients may treat as an outage and retry. Set [`rate_limited_as_resource_exhausted`](https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/filters/http/ratelimit/v3/rate_limit.proto) to `true` so that it returns `RESOURCE_EXHAUSTED`.

Connection [idle and age limits](https://grpc.io/docs/guides/keepalive/#keepalive-configuration-specification) do not replace the stream limits: an idle limit applies only when no RPC is outstanding, so an open silent stream does not trigger it, and a connection past its maximum age keeps serving in-flight streams until the grace period ends, which is infinite by default.

### Set Appropriate Timeouts

Use [deadlines](https://grpc.io/docs/guides/deadlines/) to stop calls from holding resources indefinitely:

- **Clients:** gRPC sets no deadline by default, so a client can wait forever. Set a realistic deadline on every call.
- **Servers:** do not rely on clients to set a deadline. Apply a server-side maximum for each method and use the shorter of it and the client's deadline. gRPC cancels a call when the client's deadline passes, but your code must enforce the server maximum and stop any work it started for that call.
- **Downstream calls:** pass the shorter deadline on to calls your server makes. Some implementations do this by default and others need it enabled.

## Error Handling and Information Disclosure

### Secure Error Responses

Detailed error messages can reveal system internals to attackers. Return generic error messages while logging detailed information server-side.

```go
// Go - Secure error handling
func (s *server) ProcessPayment(ctx context.Context, req *pb.PaymentRequest) (*pb.PaymentResponse, error) {
    if err := validatePayment(req); err != nil {
        // Log detailed error server-side
        log.Printf("Payment validation failed for user %s: %v", getUserID(ctx), err)
        // Return generic error to client
        return nil, status.Error(codes.InvalidArgument, "invalid payment request")
    }
    
    // Continue processing...
}
```

Use appropriate gRPC status codes: `UNAUTHENTICATED` for auth failures, `PERMISSION_DENIED` for authorization failures, `INVALID_ARGUMENT` for validation errors.

### Implement Structured Logging

Log security events to help detect attacks and investigate incidents. Include authentication attempts, authorization failures, and suspicious activities.

```go
// Go - Security event logging
func logSecurityEvent(event string, userID string, clientIP string, success bool) {
    log.Printf("SECURITY_EVENT: %s | User: %s | IP: %s | Success: %t | Time: %s",
        event, userID, clientIP, success, time.Now().UTC().Format(time.RFC3339))
}
```

Include correlation IDs to track requests across distributed services and ensure logs don't contain sensitive data like passwords or tokens.

## Service Discovery and Reflection

### Disable gRPC Reflection in Production

gRPC reflection allows clients to discover service methods and message schemas at runtime, which is invaluable for development and debugging. However, this same capability gives attackers detailed information about your service's API surface, making it easier to craft targeted attacks.

```go
// Go - Conditional reflection (development only)
if os.Getenv("ENVIRONMENT") != "production" {
    reflection.Register(s)
}
```

### Secure Service Discovery

Service discovery mechanisms require protection to prevent attackers from injecting malicious service endpoints or intercepting service information.

**Consul with mTLS:**

```go
consulConfig := &api.Config{
    Address:    "consul.example.com:8500",
    Scheme:     "https",
    TLSConfig: api.TLSConfig{
        CertFile: "/path/to/client.crt",
        KeyFile:  "/path/to/client.key",
        CAFile:   "/path/to/ca.crt",
    },
}
```

**Kubernetes RBAC:**

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: grpc-service-discovery
rules:
- apiGroups: [""]
  resources: ["services", "endpoints"]
  verbs: ["get", "list", "watch"]
```

Use service mesh solutions like Istio or Linkerd for automatic mTLS and centralized security policies.

## Monitoring and Incident Response

### Implement Security Monitoring

Monitor gRPC services for security events and potential attacks.

Key metrics to monitor:

- Request rates per method and client
- Authentication and authorization failure rates
- Error rates and types
- Unusual traffic patterns

Set up alerts for:

- High authentication failure rates
- Attempts to access non-existent methods
- Resource exhaustion patterns

### Enable Distributed Tracing

Track requests across microservices for security analysis.

```go
// Go - OpenTelemetry tracing with security context
tracer := otel.Tracer("grpc-service")
ctx, span := tracer.Start(ctx, "grpc.method.call")
defer span.End()

span.SetAttributes(
    attribute.String("grpc.method", info.FullMethod),
    attribute.String("client.ip", getClientIP(ctx)),
)
```

## Testing and Validation

### Perform gRPC Security Testing

Include gRPC-specific security tests in your development pipeline.

Test categories:

- Authentication bypass attempts
- Authorization boundary testing
- Input validation and injection testing
- Rate limiting effectiveness
- Message size limit enforcement

Use tools like `grpcurl` and custom test clients to verify security controls.

Test over TLS, as in production. With reflection disabled, [pass the service definition with `-proto`](https://github.com/fullstorydev/grpcurl#proto-source-files):

```bash
# No credentials: expect UNAUTHENTICATED
grpcurl -cacert ca.crt -proto myservice.proto \
  grpc.example.com:443 myservice.MyService/GetUser

# Invalid token: expect UNAUTHENTICATED
grpcurl -cacert ca.crt -proto myservice.proto \
  -H "authorization: Bearer invalid_token" \
  grpc.example.com:443 myservice.MyService/GetUser
```

[`UNAUTHENTICATED`](https://grpc.io/docs/guides/status-codes/) means that the request has no valid credentials. If the server requires mTLS, also pass a client certificate with `-cert` and `-key`.

To check that reflection is disabled, list the services without `-proto`. This command should fail:

```bash
grpcurl -cacert ca.crt grpc.example.com:443 list
```

### Security Assessment Guidelines

- Test all gRPC methods for proper authentication and authorization
- Verify input validation on all message fields
- Test rate limiting and resource exhaustion protections
- Validate TLS configuration and certificate handling
- Check for information disclosure in error messages

## Language-Specific Considerations

### Go

- Use interceptors for cross-cutting security concerns
- Leverage the `context` package for request-scoped security information
- Explicitly configure TLS - Go's gRPC requires manual TLS setup

### Java

- Use Java's rich security ecosystem (Spring Security, etc.)
- Configure Netty properly for TLS settings
- Ensure ALPN support for HTTP/2

### Python

- Validate all inputs as Python's dynamic typing can hide type issues
- Use secure credential management for certificate storage
- Be aware of GIL limitations for high-concurrency scenarios

### C# (.NET)

- Leverage ASP.NET Core's built-in security features
- Use the `[Authorize]` attribute on service methods
- Configure HTTPS properly in production environments

## References

- [gRPC Authentication Documentation](https://grpc.io/docs/guides/auth/)
- [gRPC: Deadlines](https://grpc.io/docs/guides/deadlines/)
- [gRPC: Reflection](https://grpc.io/docs/guides/reflection/)
