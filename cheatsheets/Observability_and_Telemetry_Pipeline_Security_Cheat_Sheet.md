# Observability and Telemetry Pipeline Security Cheat Sheet

## Introduction

Most services now ship with tracing, metrics and profiling built-in: [OpenTelemetry](https://opentelemetry.io/) SDKs and Collectors, Prometheus exporters, language debug endpoints and the agents and backends that receive all of it. This pipeline sees request metadata, internal topology and sometimes secrets, and it is often treated as internal tooling, so it gets less review than the application it observes. This cheat sheet covers securing that plumbing. For what to put in application logs, see the [Logging Cheat Sheet](Logging_Cheat_Sheet.md).

## Keep Sensitive Data Out of Telemetry

Telemetry is copied to collectors, backends, vendors and dashboards that usually have a wider audience than the application's database. OpenTelemetry can't tell what is sensitive in your context, so you are responsible for what ends up in it, including what instrumentation libraries add on their own ([OpenTelemetry: Handling sensitive data](https://opentelemetry.io/docs/security/handling-sensitive-data/)).

- **Collect less.** Only record attributes that serve an observability purpose, and review them regularly. Don't put credentials, session tokens, personal data or request and response bodies in span attributes, metric labels, log fields or baggage.
- **Review what instrumentation adds.** Libraries emit their own attributes, so check a sample of real spans in a test environment before enabling a new library in production.
- **Redact before export as a second layer.** Use Collector processors such as the [redaction processor](https://github.com/open-telemetry/opentelemetry-collector-contrib/blob/main/processor/redactionprocessor/README.md) to remove attributes that aren't on an allowlist and mask values that match configured patterns ([OpenTelemetry: Collector configuration best practices](https://opentelemetry.io/docs/security/config-best-practices/#scrub-sensitive-data)). Prefer an allowlist of attribute keys over a blocklist of patterns. This is a safety net, not a guarantee: review other fields such as span names and log bodies separately, and keep in mind it doesn't cover telemetry an SDK exports directly or `baggage` propagated in application requests.
- **Limit attribute size.** SDKs can truncate attribute values and cap the number of attributes per span. The value-length limit is unlimited by default, so set a finite one with `OTEL_ATTRIBUTE_VALUE_LENGTH_LIMIT` or the SDK's equivalent, and keep a finite attribute-count limit too ([OpenTelemetry: Attribute limits](https://opentelemetry.io/docs/specs/otel/common/#attribute-limits)).

## Lock Down Debug and Metrics Endpoints

Profiling, metrics and management endpoints are built for operators and leak information to anyone else who can reach them. The Prometheus project says its HTTP endpoints, including the `/metrics` endpoint of instrumented binaries and `/pprof` on Go components, shouldn't be exposed to publicly accessible networks, and that they can be used to overload a server ([Prometheus: Security model](https://prometheus.io/docs/operating/security/)).

- **Serve them on a separate, internal listener.** Bind debug, profiling and metrics handlers to `localhost` or an internal interface on their own port, not to the port that serves user traffic. Go's `net/http/pprof` registers its `/debug/pprof/` handlers on the default HTTP mux as a side effect of importing it, so an application that serves the default mux publicly exposes them ([Go: net/http/pprof](https://pkg.go.dev/net/http/pprof)).
- **Expose the minimum from management frameworks.** Spring Boot Actuator exposes only the `health` endpoint over HTTP by default. Endpoints such as `env`, `heapdump` and `logfile` return configuration, memory contents and logs. Before widening `management.endpoints.web.exposure.include`, make sure the endpoints don't contain sensitive information and are behind a firewall or Spring Security ([Spring Boot: Endpoints](https://docs.spring.io/spring-boot/reference/actuator/endpoints.html#actuator.endpoints.security)). Setting it to `*` exposes all of them. If you define your own `SecurityFilterChain`, Spring Boot's automatic Actuator security backs off, so configure access rules for the Actuator endpoints explicitly.
- **Require authentication when the endpoint can't be private.** Prometheus and most exporters support TLS and client certificate authentication ([Prometheus: Security model](https://prometheus.io/docs/operating/security/)). Use it, or restrict access with a network policy that only allows the scraper.
- **Check the Collector's own extensions.** The `pprof` and `zpages` extensions default to `localhost`. Setting the endpoint to `:<port>` makes them available on all network interfaces ([pprof extension](https://github.com/open-telemetry/opentelemetry-collector-contrib/blob/main/extension/pprofextension/README.md), [zPages extension](https://github.com/open-telemetry/opentelemetry-collector/blob/main/extension/zpagesextension/README.md)), so don't.
- **Test from outside.** Scan the externally reachable address of each service for `/debug/pprof/`, `/actuator/`, `/metrics` and zPages paths as part of deployment checks.

## Secure the Collector and the Backends

- **Bind receivers to specific addresses.** The OpenTelemetry project recommends specific interfaces such as `localhost` or a pod IP instead of `0.0.0.0` for server-like receivers and extensions ([CWE-1327](https://cwe.mitre.org/data/definitions/1327.html)). Since Collector v0.110.0 the default host is `localhost`. If a config sets `0.0.0.0`, check that the receiver really needs to be reachable that broadly ([OpenTelemetry: Collector configuration best practices](https://opentelemetry.io/docs/security/config-best-practices/#protect-against-denial-of-service-attacks)).
- **Use TLS and authentication on receivers and exporters.** Anyone who can reach an open OTLP receiver can push arbitrary telemetry, which pollutes dashboards and drives up cost. Use the Collector's authentication extensions and TLS for connections between agents, gateways and backends.
- **Keep the Collector small and unprivileged.** Build a custom distribution with the [OpenTelemetry Collector Builder](https://opentelemetry.io/docs/collector/extend/ocb/) that has only the components you use, run it as a non-root user, and give observer extensions, such as the Kubernetes observer, only the RBAC permissions they need. Store tokens and private keys outside the configuration file, in a secret store or environment variables ([OpenTelemetry: Collector configuration best practices](https://opentelemetry.io/docs/security/config-best-practices/)).
- **Bound resource use.** Add the [memory limiter processor](https://github.com/open-telemetry/opentelemetry-collector/blob/main/processor/memorylimiterprocessor/README.md) and batching, set timeouts and retry limits, and drop telemetry you don't need with the filter processor. Size queues against a fixed memory budget and test the result, since bigger queues and buffers aren't automatically safer. These protect the Collector and the backend from spikes and floods.
- **Don't treat the tenant header as authentication.** Multi-tenant backends commonly take the tenant from a request header. Grafana Mimir, for example, takes it from `X-Scope-OrgID` and expects a reverse proxy that authenticates requests and sets the header ([Grafana Mimir: Authentication and authorization](https://grafana.com/docs/mimir/latest/manage/secure/authentication-and-authorization/)). Put an authenticating gateway in front of shared backends and let it set the tenant, never the client.

## Handle Incoming Trace Context at the Edge

Services that accept requests from the internet receive `traceparent`, `tracestate` and `baggage` headers that the client controls. Treat them like any other input, and never use them as proof of identity, authorization or tenant membership.

- **Validate and limit them.** Check the length and format of the headers ([W3C Trace Context: Security considerations](https://www.w3.org/TR/trace-context/#security-considerations)), and start a new trace when `traceparent` can't be parsed ([W3C Trace Context: traceparent header field values](https://www.w3.org/TR/trace-context/#traceparent-header-field-values), [A traceparent is received](https://www.w3.org/TR/trace-context/#a-traceparent-is-received)). Never write their raw values into logs, HTML or queries without the usual encoding, since they can carry injected content.
- **Don't let callers control sampling.** If a public API naively continues any trace with the sampled flag set, an attacker can overwhelm the application with tracing overhead, forge `trace-id` collisions that make monitoring data unusable, or run up the bill with a SaaS tracing vendor. Make the sampling decision at the edge, or apply it differently to authenticated and unauthenticated requests, and rate limit recording ([W3C Trace Context: Denial of service](https://www.w3.org/TR/trace-context/#denial-of-service)).
- **Restart the trace at trust boundaries.** A service can start a new trace for requests from or to external services instead of continuing the one it received, so the trace ID can't be used to correlate requests across the boundary ([W3C Trace Context: Privacy of traceparent field](https://www.w3.org/TR/trace-context/#privacy-of-traceparent-field)).
- **Strip `baggage` at trust boundaries.** Baggage is propagated in plain headers to every downstream service, including third parties, so it must not contain proprietary or confidential data, or it must not be present in requests that cross trust boundaries ([W3C Baggage: Information exposure](https://www.w3.org/TR/baggage/#information-exposure)). The same applies to `tracestate` on requests to external systems ([W3C Trace Context: Information exposure](https://www.w3.org/TR/trace-context/#information-exposure)).
- **Don't echo trace headers to cross-origin callers.** Only return `traceparent` and `tracestate` in responses to systems that took part in the trace ([W3C Trace Context: Other risks](https://www.w3.org/TR/trace-context/#other-risks)). See the [CORS Security Cheat Sheet](CORS_Security_Cheat_Sheet.md) for what browsers allow cross-origin scripts to read.

## Limit Cardinality and Volume

- **Keep metric labels bounded.** Every unique combination of label values creates a new time series. Don't use labels for values with high cardinality, such as user IDs, email addresses or other unbounded sets of values ([Prometheus: Metric and label naming](https://prometheus.io/docs/practices/naming/#labels)). A client who can influence a label value, such as a URL path or a header, can create series without limit and exhaust the metrics backend. Use route templates, not raw paths.
- **Cap series, attributes and ingestion per tenant.** Set limits in the backend and the Collector, and alert on sudden growth in series count or ingest rate, so that one noisy service or a hostile client can't take down the monitoring for everyone.
- **Sample and rate limit traces and logs.** Use head or tail sampling and filter processors to bound volume, and make sure the limits apply to untrusted traffic. See the [Denial of Service Cheat Sheet](Denial_of_Service_Cheat_Sheet.md) for general resource limits.

## Related Cheat Sheets

- [Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html): what to record in application logs and how to protect them.
- [Kubernetes Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Kubernetes_Security_Cheat_Sheet.html): network policies and RBAC for Collector deployments.
- [Microservices Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Microservices_Security_Cheat_Sheet.html): service-to-service authentication, which also applies to telemetry traffic.
- [Zero Trust Architecture Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Zero_Trust_Architecture_Cheat_Sheet.html): treating internal networks as untrusted.

## References

- [OpenTelemetry: Collector configuration best practices](https://opentelemetry.io/docs/security/config-best-practices/)
- [W3C Trace Context](https://www.w3.org/TR/trace-context/)
- [W3C Baggage](https://www.w3.org/TR/baggage/)
- [Prometheus: Security model](https://prometheus.io/docs/operating/security/)
