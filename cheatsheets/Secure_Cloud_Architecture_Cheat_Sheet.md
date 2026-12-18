# Cloud Architecture Security Cheat Sheet

## Introduction

This cheat sheet will discuss common and necessary security patterns to follow when creating and reviewing cloud architectures. Each section will cover a specific security guideline or cloud design decision to consider. This sheet is written for a medium to large scale enterprise system, so additional overhead elements will be discussed, which may be unnecessary for smaller organizations.

## Risk Analysis, Threat Modeling, and Attack Surface Assessments

See the [Secure Product Design Cheat Sheet](Secure_Product_Design_Cheat_Sheet.md) for application design guidance.

With any application architecture, understanding the risks and threats is extremely important for proper security. No one can spend their entire budget or bandwidth focused on security, so properly allocating security resources is necessary.
Therefore, enterprises must perform risk assessments, threat modeling activities, and attack surface assessments to identify the following:

- What threats an application might face
- The likelihood of those threats actualizing as attacks
- The attack surface with which those attacks could be targeted
- The business impact of losing data or functionality due to said attack

This is all necessary to properly scope the security of an architecture. However, these are subjects that can/should be discussed in greater detail. Use the resources link below to investigate further as part of a healthy secure architecture conversation.

- [Threat Modeling Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html)
- [Attack Surface Analysis Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Attack_Surface_Analysis_Cheat_Sheet.html)
- [CISA Cyber Risk Assessment](https://www.cisa.gov/sites/default/files/2023-02/22_1201_safecom_guide_to_cybersecurity_risk_assessment_508-r1.pdf)

## Public and Private Components

### Secure Object Storage

Object storage usually has the following options for accessing data:

- Accessing resources using built-in Identity and Access Management policies
- Using cryptographically signed URLs and HTTP requests
- Directly accessing with public storage

#### IAM Access

This method involves indirect access on tooling such as a managed or self-managed service running on ephemeral or persistent infrastructure. Authenticate the service with a workload identity or federated role that obtains short-lived credentials, instead of embedding a persistent access key. For example, [AWS recommends temporary credentials from IAM roles or federation](https://docs.aws.amazon.com/IAM/latest/UserGuide/security-creds.html) for application access. Limit the service's permissions to the required storage operations and resources. The method is best used when the application has other user interfaces or data systems available, when it is important to hide as much of the storage system as possible, or when the information shouldn't/won't be seen by an end user (metadata). It can be used in combination with web authentication and logging to better track and control access to resources. The key security concern for this approach is relying on developed code or policies which could contain weaknesses.

|                 Pros                 |                       Cons                         |
|:------------------------------------:|:--------------------------------------------------:|
|       No direct access to data       |          Potential use of broad IAM policy         |
| No user visibility to object storage | Stolen credentials expose permitted resources |
|   Identifiable and loggable access   |           Credentials could be hardcoded           |

This approach is acceptable for sensitive user data, but must follow rigorous coding and cloud best practices, in order to properly secure data.

#### Signed URLs

URL Signing for object storage involves using some method or either statically or dynamically generating URLs, which cryptographically guarantee that an entity can access a resource in storage. This is best used when direct access to specific user files is necessary or preferred, as there is no file transfer overhead. It is advisable to only use this method for user data which is not very sensitive. This method can be secure, but has notable cons. Code injection may still be possible if the method of signed URL generation is custom, dynamic and injectable, and anyone can access the resource anonymously, if given the URL. Developers must also consider if and when the signed URL should expire, adding to the complexity of the approach.

|                    Pros                   |                    Cons                   |
|:-----------------------------------------:|:-----------------------------------------:|
|        Access to only one resource        |              Anonymous Access             |
| Minimal user visibility to object storage |         Anyone can access with URL        |
|           Efficient file transfer         | Possibility of injection with custom code |

#### Public Object Storage

**This is not an advisable method for resource storage and distribution**, and should only be used for public, non-sensitive, generic resources. This storage approach will provide threat actors additional reconnaissance into a cloud environment, and any data which is stored in this configuration for any period of time must be considered publicly accessed (leaked to the public).

|                 Pros                |                 Cons                 |
|:-----------------------------------:|:------------------------------------:|
| Efficient access to many resources  |     Anyone can access/No privacy     |
|       Simple public file share      |  Unauthenticated access to objects   |
|                                     |  Visibility into full file system    |
|                                     |     Accidentally leak stored info      |

### Account and Project Isolation

Virtual Private Clouds (VPCs) isolate network traffic, not the cloud control plane. Because IAM permissions, encryption keys, service quotas, and administrative APIs operate at the account, subscription, or project level, sharing an account across workloads lets a compromised role pivot across VPCs. As outlined in the [CISA Cloud Security Technical Reference Architecture](https://www.cisa.gov/sites/default/files/publications/Cloud%20Security%20Technical%20Reference%20Architecture.pdf), treat the account or project as the primary blast-radius boundary.

Avoid over-fragmenting into one account per workload before your automation can govern it, as account sprawl and policy drift are hard to consolidate later. Start with a low-overhead baseline and expand incrementally:

- Separate production from non-production and sandbox environments, and isolate centralized audit logs and backup vaults in dedicated security or logging accounts.
- Create additional accounts or projects only when justified by independent ownership, compliance or data-sensitivity boundaries, or critical blast-radius isolation.
- Enforce organization guardrails using [AWS Service Control Policies (SCPs)](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html), [Azure Management Groups](https://learn.microsoft.com/en-us/azure/governance/management-groups/overview) with [Azure Policy](https://learn.microsoft.com/en-us/azure/governance/policy/overview), or [Google Cloud Resource Hierarchy](https://cloud.google.com/resource-manager/docs/cloud-platform-resource-hierarchy) with [Organization Policy](https://cloud.google.com/resource-manager/docs/organization-policy/overview) so account administrators cannot disable baselines such as region limits, public-storage blocks, audit-trail protection, or root lockdown.
- Keep production and non-production deployment identities separate across accounts.

See also the [Workload Identity Federation Cheat Sheet](Workload_Identity_Federation_Cheat_Sheet.md) and [Infrastructure as Code Security Cheat Sheet](Infrastructure_as_Code_Security_Cheat_Sheet.md).

### VPCs and Subnets

Virtual Private Clouds (VPC) and public/private network subnets allow an application and its network to be segmented into distinct chunks, adding layers of security within a cloud system. Unlike other private vs public trade-offs, an application will likely incorporate most or all of these components in a mature architecture. Each is explained below.

#### VPCs

VPC's are used to create network boundaries within an application, where-in components can talk to each other, much like a physical network in a data center. The VPC will be made up of some number of subnets, both public and private. VPCs can be used to:

- Segment networks within an account or project (pair VPCs with separate accounts, subscriptions, or projects to isolate production from non-production or distinct administrative domains).
- Separate large components of application into distinct VPCs with isolated networks.
- Create separations between duplicate applications used for different customers or data sets.

#### Public Subnets

Public subnets house components which will have an internet facing presence. The subnet will contain network routing elements to allow components within the subnet to connect directly to the internet. Some use cases include:

- Public facing resources, like front-end web applications.
- Initial touch points for applications, like load balancers and routers.
- Developer access points, like [bastions](https://aws-quickstart.github.io/quickstart-linux-bastion/) (note, these can be very insecure if engineered/deployed incorrectly).

#### Private Subnets

Private subnets house components which should not have direct internet access. The subnet will likely contain network routing to connect it to public subnets, to receive internet traffic in a structured and protected way. Private subnets are great for:

- Databases and data stores.
- Backend servers and associated file systems.
- Anything deemed too sensitive for direct internet access.

#### Simple Architecture Example

Consider the simple architecture diagram below. A VPC will house all of the components for the application, but elements will be in a specific subnet depending on its role within the system. The normal flow for interacting with this application might look like:

1. Accessing the application through some sort of internet gateway, API gateway or other internet facing component.
2. This gateway connects to a load balancer or a web server in a public subnet. Both components provide public facing functions and are secured accordingly.
3. These components then interact with their appropriate backend counterparts, a database or backend server, contained in a private VPC. This connections are more limited, preventing extraneous access to the possibly "soft" backend systems.

![VPC Diagram](../assets/Secure_Cloud_Architecture_VPC.png)

*Note: This diagram intentionally skips routing and IAM elements for subnet interfacing, for simplicity and to be service provider agnostic.*

This architecture prevents less hardened backend components or higher risk services like databases from being exposed to the internet directly. It also provides common, public functionality access to the internet to avoid additional routing overhead. This architecture can be secured more easily by focusing on security at the entry points and separating functionality, putting non-public or sensitive information inside a private subnet where it will be harder to access by external parties.

### Security Groups and Workload Role Scoping

A private subnet stops direct internet routing, but it doesn't make a host safe. If an attacker compromises a web or API server behind your load balancer, they are now inside the VPC. So scope security groups (or cloud firewall rules) by exposure and workload role, not by subnet.

Watch out for defaults that let internal hosts talk freely to each other: the [AWS default security group](https://docs.aws.amazon.com/vpc/latest/userguide/default-security-group.html), Azure's [`AllowVNetInBound`](https://learn.microsoft.com/en-us/azure/virtual-network/network-security-groups-overview#allowvnetinbound) rule, and the [`default-allow-internal`](https://docs.cloud.google.com/firewall/docs/firewalls#more_rules_default_vpc) rule in Google Cloud's default VPC. With rules like these, one compromised server can reach SSH, RDP, and SMB on every host those rules cover.

- Keep internet-facing tiers in their own groups, separate from databases and admin hosts.
- Don't add self-referencing allow rules to web or API servers that don't need to talk to each other, and override the platform's default internal-allow rules.
- Where you can, allow traffic between tiers by referencing the source security group, tag, or service account rather than broad CIDR ranges.
- Keep production workloads off default groups. In older environments, check flow logs before you tighten rules.

See also [network security policies](Network_Segmentation_Cheat_Sheet.md#network-security-policy) and [east-west traffic inspection](#east-west-traffic-inspection-and-tls-decryption).

### Outbound Access and Centralized Egress

Cloud virtual firewall rules (such as security groups and NSGs) allow all outbound traffic (`0.0.0.0/0` and `::/0`) by default, and even centralized NAT gateways in a landing zone lack fine-grained controls. Unrestricted outbound access facilitates [Ingress Tool Transfer (MITRE ATT&CK T1105)](https://attack.mitre.org/techniques/T1105/) and outbound command-and-control (C2) traffic, though a compromised workload can still access its credentials and reachable internal services without internet egress. Layer 3/4 rules restrict network protocols and ports, but cannot distinguish applications carried over an allowed connection or track rotating SaaS IPs.

Pair baseline egress lockdown with application-layer controls:

- Remove or override default allow-all (`0.0.0.0/0` and `::/0`) outbound rules on workload firewalls, and omit direct internet gateways (including IPv6 egress-only gateways) from internal VPCs. Allow outbound traffic only to required internal tiers, private endpoints, and the designated egress path.
- Where internet access is needed, prefer a centralized Layer 7 egress firewall or explicit proxy (such as [AWS Network Firewall domain filtering](https://docs.aws.amazon.com/network-firewall/latest/developerguide/stateful-rule-groups-domain-names.html), [Azure Firewall](https://learn.microsoft.com/en-us/azure/firewall/overview), or [Google Cloud Secure Web Proxy](https://docs.cloud.google.com/secure-web-proxy/docs/overview)) over plain NAT gateways. Despite added cost and proxy maintenance, it adds a defense-in-depth layer via FQDN allow-lists (relying on HTTP `Host` or TLS SNI to restrict destinations) and per-workload logging; pair it with default-deny firewall and routing rules to block direct DNS, non-web protocols, and proxy bypass, and verify that unlisted destinations are dropped. Workloads without external dependencies can block internet egress entirely.
- Route cloud API and storage traffic over private endpoints (such as [AWS PrivateLink](https://docs.aws.amazon.com/vpc/latest/privatelink/what-is-privatelink.html), [Azure Private Link](https://learn.microsoft.com/en-us/azure/private-link/private-link-overview), or [Google Cloud Private Service Connect](https://docs.cloud.google.com/vpc/docs/private-service-connect)) rather than internet egress.

See also [network security policies](Network_Segmentation_Cheat_Sheet.md#network-security-policy), [SSRF prevention](Server_Side_Request_Forgery_Prevention_Cheat_Sheet.md), [Kubernetes network policies](Kubernetes_Security_Cheat_Sheet.md#use-kubernetes-network-policies-to-control-traffic-between-pods-and-clusters), and [east-west traffic inspection](#east-west-traffic-inspection-and-tls-decryption).

### Cloud IAM and Fail-Closed Boundaries

Positive allow-lists alone fail open as soon as someone attaches a broad managed policy during incident response or rapid setup. Design cloud Identity and Access Management (IAM) so high-risk actions fail closed even when a wide allow policy is added later.

Watch out for overly broad built-in roles like `*FullAccess`, `Contributor`, or [Google Cloud basic roles](https://docs.cloud.google.com/iam/docs/roles-overview#basic) (such as `Owner` and `Editor`). They bundle routine app access with resource creation, deletion, key administration, or secret reads. Start with high-leverage guardrails before layering on fine-grained custom policies:

- Put explicit deny guardrails (such as explicit `Deny` statements in IAM or resource policies, [Azure Policy `denyAction` effects](https://learn.microsoft.com/en-us/azure/governance/policy/concepts/effect-deny-action), or [Google Cloud IAM deny policies](https://cloud.google.com/iam/docs/deny-overview)) over deleting critical data stores, backups, audit logs, or encryption keys and editing IAM policies, since [explicit deny overrides allow](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html). For delegated or high-privilege roles, add [AWS IAM permissions boundaries](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html) to cap the maximum permissions a role can be granted.
- Retire broad roles in production in favor of [job-function or task-scoped roles](https://learn.microsoft.com/en-us/azure/role-based-access-control/best-practices) where practical, and keep read-only troubleshooting roles (such as `ReadOnlyAccess` or `Reader`) from reading secrets or raw credentials.
- Manage routine infrastructure changes through Infrastructure as Code (IaC) pipelines, and gate destructive (`Delete*`, `Purge*`) or IAM changes behind break-glass roles with multi-factor authentication (MFA) and approval.
- Prefer explicit allow-lists over [`NotAction` exclusions](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notaction.html), and verify that [policy conditions](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html) fail closed when a context key is missing.

See also the [Authorization Cheat Sheet](Authorization_Cheat_Sheet.md), [Workload Identity Federation Cheat Sheet](Workload_Identity_Federation_Cheat_Sheet.md), and [Infrastructure as Code Security Cheat Sheet](Infrastructure_as_Code_Security_Cheat_Sheet.md).

## Trust Boundaries

Trust boundaries are connections between components within a system where a trust decision has to be made by the components. Another way to phrase it, this boundary is a point where two components with potentially different trust levels meet. These boundaries can range in scale, from the degrees of trust given to users interacting with an application, to trusting or verifying specific claims between code functions or components within a cloud architecture. Do not grant access merely because a component is internal or owned by the same organization. [NIST SP 800-207](https://csrc.nist.gov/pubs/sp/800/207/final) requires explicit authentication and authorization for protected resources rather than trust based solely on network location or ownership. Identify these checks between cloud components as well as at connections to end users and other vendors.

As an example, consider the architecture below. An API gateway connects to a compute instance (ephemeral or persistent), which then accesses a persistent storage resource. Separately, there exists a server which can verify the authentication, authorization and/or identity of the caller. This is a generic representation of an OAuth, IAM or directory system, which controls access to these resources. Additionally, there exists an Ephemeral IAM server which controls access for the stored resources (using an approach like the [IAM Access](#iam-access) section above). As shown by the dotted lines, trust boundaries exist between each compute component, the API gateway and the auth/identity server, even though many or all of the elements could be in the same application.

![Trust Boundaries](../assets/Secure_Cloud_Architecture_Trust_Boundaries_1.png)

### Exploring Different Levels of Trust

Architects have to select a trust configuration between components, using quantitative factors like risk score/tolerance, velocity of project, as well as subjective security goals. Each example below details trust boundary relationships to better explain the implications of trusting a certain resource. The threat level of a specific resource as a color from green (safe) to red (dangerous) will outline which resources shouldn't be trusted.

#### 1. No trust example

As shown in the diagram below, this example outlines a model where no component trusts any other component, regardless of criticality or threat level. This type of trust configuration would likely be used for incredibly high risk applications, where either very personal data or important business data is contained, or where the application as a whole has an extremely high business criticality.

Notice that both the API gateway and compute components call out to the auth/identity server. This implies that no data passing between these components, even when right next to each other "inside" the application, is considered trusted. The compute instance must then assume an ephemeral identity to access the storage, as the compute instance isn't trusted to a specific resource even if the user is trusted to the instance.

Also note the lack of trust between the auth/identity server and ephemeral IAM server and each component. While not displayed in the diagram, this would have additional impacts, like more rigorous checks before authentication, and possibly more overhead dedicated to cryptographic operations.

![No Trust Across Boundaries](../assets/Secure_Cloud_Architecture_Trust_Boundaries_2.png)

This could be a necessary approach for applications found in financial, military or critical infrastructure systems. However, security must be careful when advocating for this model, as it will have significant performance and maintenance drawbacks.

|              Pros                |         Cons          |
|:--------------------------------:|:---------------------:|
| High assurance of data integrity | Slow and inefficient  |
|         Defense in depth         |      Complicated      |
|                                  | Likely more expensive |

#### 2. High trust example

Next, consider the opposite approach, where everything is trusted. In this instance, the "dangerous" user input is trusted and essentially handed directly to a high criticality business component. The auth/identity resource is not used at all. In this instance, there is higher likelihood of a successful attack against the system, because there are no controls in place to prevent it. Additionally, this setup could be considered wasteful, as both the auth/identity and ephemeral IAM servers are not necessarily performing their intended function. *(These could be shared corporate resources that aren't being used to their full potential).*

![Complete Trust Across Boundaries](../assets/Secure_Cloud_Architecture_Trust_Boundaries_3.png)

This is an unlikely architecture for all but the simplest and lowest risk applications. **Do not use this trust boundary configuration** unless there is no sensitive content to protect or efficiency is the only metric for success. Trusting user input is never recommended, even in low risk applications.

| Pros      | Cons                    |
|:---------:|:-----------------------:|
| Efficient |        Insecure         |
|  Simple   |   Potentially Wasteful  |
|           | High risk of compromise |

#### 3. Some trust example

Use risk analysis to place and configure access controls, rather than to omit verification of internal requests. A gateway can perform shared authentication checks, while services enforce authorization that requires resource or business context. See [gateway and service-level authorization](Microservices_Security_Cheat_Sheet.md#service-level-authorization).

In this example, the compute instance must authenticate the calling gateway, validate propagated user context, and enforce permissions for the requested operation. Prevent direct access that bypasses gateway checks. The instance uses its own least-privileged identity to access storage; an authenticated user does not automatically authorize every storage operation.

![Some Trust Across Boundaries](../assets/Secure_Cloud_Architecture_Trust_Boundaries_4.png)

By nature, this approach limits the pros and cons of both previous examples. This model will likely be used for most applications, unless the benefits of the above examples are necessary to meet business requirements.

|                   Pros                   |          Cons          |
|:----------------------------------------:|:----------------------:|
|           Secured based on risk          | Known gaps in security |
| Cost/Efficiency derived from criticality |                        |

*Note: This trust methodology diverges from Zero Trust. For a more in depth look at that topic, check out [CISA's Zero Trust Maturity Model](https://www.cisa.gov/sites/default/files/2023-04/zero_trust_maturity_model_v2_508.pdf)*.

## Security Tooling

### Web Application Firewall

Web Application Firewalls (WAF) are used to monitor or block common attack payloads (like [XSS](https://owasp.org/www-community/attacks/xss/) and [SQLi](https://owasp.org/www-community/attacks/SQL_Injection)), or allow only specific request types and patterns. Applications should use them as a first line of defense, attaching them to entry points like load balancers or API gateways, to handle potentially malicious content before it reaches application code. Cloud service providers curate base rule sets which will block or monitor common malicious payloads:

- [AWS Managed Rules](https://docs.aws.amazon.com/waf/latest/developerguide/aws-managed-rule-groups-list.html)
- [GCP WAF Rules](https://cloud.google.com/armor/docs/waf-rules)
- [Azure Core Rule Sets](https://learn.microsoft.com/en-us/azure/web-application-firewall/ag/application-gateway-crs-rulegroups-rules?tabs=owasp32)

By design these rule sets are generic and will not cover every attack type an application will face. Consider creating custom rules which will fit the application's specific security needs, like:

- Filtering routes to acceptable endpoints (block web scraping)
- Adding specific protections for chosen technologies and key application endpoints
- Rate limiting sensitive APIs

### Logging & Monitoring

Logging and monitoring is required for a truly secure application. Developers should know exactly what is going on in their environment, making use of alerting mechanisms to warn engineers when systems are not working as expected. Additionally, in the event of a security incident, logging should be verbose enough to track a threat actor through an entire application, and provide enough knowledge for respondents to understand what actions were taken against what resources. Note that proper logging and monitoring can be expensive, and risk/cost trade-offs should be discussed when putting logging in place.

#### Logging

For proper logging, consider:

- Logging HTTP request outcomes using an allow-listed event schema, such as method, route template, status, correlation ID, and a non-secret actor identifier
    - Exclude credentials, session cookies, access tokens, and sensitive request or response content before collection. [HTTP authentication fields contain credentials](https://www.rfc-editor.org/rfc/rfc9110.html#section-11.4); do not capture all headers or bodies by default. Follow the [Logging Cheat Sheet data exclusions](Logging_Cheat_Sheet.md#data-to-exclude).
- Logging internal actions with actor and permission information
- Sending trace IDs through the entire request lifecycle to track errors or malicious actions
- Masking or removing sensitive data
    - SSNs, sensitive health information, and other PII should not be stored in logs

*Legal and compliance representatives should weigh in on log retention times for the specific application.*

#### Monitoring

For proper monitoring consider adding:

- Anomaly alerts:
    - HTTP 4xx and 5xx errors above a percent of normal
    - Memory, storage or CPU usage above/below percent of normal
    - Database writes/reads above/below percent of normal
    - Serverless compute invocations above percent of normal
- Alerting for failed health checks
- Alerting for deployment errors or container on/off cycling
- Alerts or cutoffs for cost limits

Anomalies by count and type can vary wildly from app to app. A proper understanding of what qualifies as an anomaly requires an environment specific baseline. Therefore, the percentages mentioned above should be chosen based off that baseline, in addition to considerations like risk and team response capacity.

WAFs can also have monitoring or alerting attached to them for counting malicious payloads or (in some cases) anomalous activity detection.

### DDoS Protection

Cloud service providers offer a range of DDoS protection products, from simple to advanced, depending on application needs. Simple DDoS protection can often be implemented using WAFs with rate limits and route blocking rules. More advanced protection may require specific managed tools offered by the cloud service provider. Examples include:

- [AWS Shield](https://aws.amazon.com/shield/)
- [GCP Cloud Armor Managed Protection](https://cloud.google.com/armor/docs/managed-protection-overview)
- [Azure DDoS Protection](https://learn.microsoft.com/en-us/azure/ddos-protection/ddos-protection-overview)

The decision to enable advanced DDoS protections for a specific application should be based off risk and business criticality of application, taking into account mitigating factors and cost (these services can be very inexpensive compared to large company budgets).

### East-West Traffic Inspection and TLS Decryption

Multi-VPC and landing-zone architectures often route internal (east-west) traffic through a centralized firewall or Intrusion Prevention System (IPS) between [network segments](Network_Segmentation_Cheat_Sheet.md). Because [TLS encrypts application data between endpoints](https://www.rfc-editor.org/rfc/rfc8446.html#section-1) and [TLS 1.3 forward secrecy prevents passive decryption](https://csrc.nist.gov/pubs/sp/1800/37/final), a firewall without active TLS inspection [cannot see inside the encrypted tunnel](https://learn.microsoft.com/en-us/azure/firewall/premium-features#tls-inspection). It enforces Layer 3 and Layer 4 rules on IP addresses and ports, but cannot inspect HTTPS payloads for application-layer lateral movement such as remote code execution or command-and-control traffic.

Active TLS decryption (terminating and re-encrypting traffic at the firewall) restores Layer 7 visibility, but it is a trade-off rather than a default control. Every participating workload must trust the firewall's [inspection Certificate Authority (CA)](https://docs.aws.amazon.com/network-firewall/latest/developerguide/tls-inspection-configurations.html), so trust-store gaps or rotation mistakes can break internal calls. Decryption also increases latency and compute cost, can impose [protocol limitations on HTTP/2 or HTTP/3](https://docs.cloud.google.com/firewall/docs/about-tls-inspection), and breaks certificate pinning and mutual TLS (mTLS) client authentication (see the [Transport Layer Security Cheat Sheet](Transport_Layer_Security_Cheat_Sheet.md#client-certificates-and-mutual-tls)).

Choose an approach that matches how your environment terminates TLS:

- Enable firewall TLS decryption selectively at high-risk cross-zone or cross-account boundaries where mTLS and certificate pinning are not used, and maintain explicit bypass rules for incompatible flows.
- Where mTLS, latency, or CA management rules out firewall decryption, treat the firewall strictly as a Layer 3/4 [network segmentation policy](Network_Segmentation_Cheat_Sheet.md#network-security-policy) control and rely on workload-level telemetry and [host-based intrusion detection and prevention systems (IDPS)](https://csrc.nist.gov/pubs/sp/800/94/final) to detect lateral movement on the host.
- If the architecture already terminates TLS at internal API gateways or service-mesh proxies, enforce Layer 7 inspection and authorization at those endpoints instead of decrypting traffic again at a middlebox (see the [Microservices Security Cheat Sheet](Microservices_Security_Cheat_Sheet.md#service-to-service-authentication)).

## Shared Responsibility Model

The Shared Responsibility Model is a framework for cloud service providers (CSPs) and those selling cloud based services to properly identify and segment the responsibilities of the developer and the provider. This is broken down into different levels of control, corresponding to different elements/layers of the technology stack. Generally, components like physical computing devices and data center space are the responsibility of the CSP. Depending on the level of [management](#self-managed-tooling), the developer could be responsible for the entire stack from operating system on up, or only for some ancillary functionality, code or administration.

This responsibility model is often categorized into three levels of service called:

- Infrastructure as a Service ([IaaS](#iaas))
- Platform as a Service ([PaaS](#paas))
- Software as a Service ([SaaS](#saas))

*Many other service classifications exist, but aren't listed for simplicity and brevity.*

As each name indicates, the level of responsibility the CSP assumes is the level of "service" they provide. Each level provides its own set of pros and cons, discussed below.

### IaaS

In the case of IaaS, the infrastructure is maintained by the CSP, while everything else is maintained by the developer. This includes:

- Authentication and authorization
- Data storage, access and management
- Certain networking tasks (ports, NACLs, etc)
- Application software

This model favors developer configurability and flexibility, while being more complex and generally higher cost than other service models. It also most closely resembles on premise models which are waning in favor with large companies. Because of this, it may be easier to migrate certain applications to cloud IaaS, than to re-architect with a more cloud native architecture.

|             Pros             |            Cons           |
|:----------------------------:|:-------------------------:|
| Control over most components |        Highest cost       |
|   High level of flexilibity  | More required maintenance |
| Easy transition from on-prem |  High level of complexity |

**Responsibility is held almost exclusively by the developer, and must be secured as such**. Everything, from network access control, operating system vulnerabilities, application vulnerabilities, data access, and authentication/authorization must be considered when developing an IaaS security strategy. Like described above, this offers a high level of control across almost everything in the technology stack, but can be very difficult to maintain without adequate resources going to tasks like version upgrades or end of life migrations. *([Self-managed security updates](#update-strategy-for-self-managed-services) are discussed in greater detail below.)*

### PaaS

Platform as a Service is in the middle between IaaS and SaaS. The developer controls:

- Application authentication and authorization
- Application software
- External data storage

It provides neatly packaged code hosting and containerized options, which allow smaller development teams or less experienced developers a way to get started with their applications while ignoring more complex or superfluous computing tasks. It is generally less expensive than IaaS, while still retaining some control over elements that a SaaS system does not provide. However, developers could have problems with the specific limitations of the offering used, or issues with compatibility, as the code must work with the correct container, framework or language version.

Also, while scalability is very dependent on provider and setup, PaaS usually provides higher scalability due to containerization options and common, repeatable base OS systems. Compared to IaaS, where scalability must be built by the developer, and SaaS, where the performance is very platform specific.

|              Pros              |              Cons              |
|:------------------------------:|:------------------------------:|
| Easier to onboard and maintain | Potential compatibility issues |
|       Better scalability       |  Offering specific limitations |

Manual security in PaaS solutions is similarly less extensive (compared to IaaS). Application specific authentication and authorization must still be handled by the developer, along with any access to external data systems. However, the CSP is responsible for securing containerized instances, operating systems, ephemeral files systems, and certain networking controls.

### SaaS

The Software as a Service model is identified by a nearly complete product, where the end user only has to configure or customize small details in order to meet their needs. The user generally controls:

- Configuration, administration and/or code within the product's boundaries
- Some user access, such as designating administrators
- High level connections to other products, through permissions or integrations

The entire technology stack is controlled by the provider (cloud service or other software company), and the developer will only make relatively small tweaks to meet custom needs. This limits cost and maintenance, and problems can typically be solved with a provider's customer support, as opposed to needing technical knowledge to troubleshoot the whole tech stack.

|               Pros               |                Cons                |
|:--------------------------------:|:----------------------------------:|
|          Low maintenance         | Restricted by provider constraints |
|            Inexpensive           |           Minimal control          |
| Customer support/troubleshooting |      Minimal insight/oversight     |

Security with SaaS is simultaneously the easiest and most difficult, due to the lack of control expressed above. A developer will only have to manage a small set of security functions, like some access controls, the data trust/sharing relationship with integrations, and any security implications of customizations. All other layers of security are controlled by the provider. This means that any security fixes will be out of the developer's hands, and therefore could be handled in a untimely manner, or not to a satisfactory level of security for an end user (depending on security needs). However, such fixes won't require end user involvement and resources, making them easier from the perspective of cost and maintenance burden.

*Note: When looking for SaaS solutions, consider asking for a company's attestation records and proof of compliance to standards like [ISO 27001](https://www.iso.org/standard/27001). Listed below are links to each of the major CSPs' attestation sites for additional understanding.*

- [GCP](https://cloud.google.com/security/compliance/offerings)
- [AWS](https://aws.amazon.com/compliance/programs/)
- [Azure](https://servicetrust.microsoft.com/ViewPage/HomePageVNext)

### Self-managed tooling

Another way to describe this shared responsibility model more generically is by categorizing cloud tooling on a spectrum of "management". Fully managed services leave very little for the end developer to handle besides some coding or administrative functionality (SaaS), while self-managed systems require much more overhead to maintain (IaaS).

AWS provides an excellent example of this difference in management, identifying where some of their different products fall onto different points in the spectrum.

![Shared Responsibility Model](../assets/Secure_Cloud_Architecture_Shared_Responsibility_Model.png)

*Note: It is hard to indicate exactly which offerings are considered what type of service (Ex: IaaS vs PaaS). Developers should look to understand the model which applies to the specific tool they are using.*

#### Update Strategy for Self-managed Services

Self-managed tooling will require additional overhead by developers and support engineers. Depending on the tool, basic version updates, upgrades to images like [AMIs](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/AMIs.html) or [Compute Images](https://cloud.google.com/compute/docs/images), or other operating system level maintenance will be required. Use automation to regularly update minor versions or [images](https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-tutorial-update-patch-golden-ami.html), and schedule time in development cycles for refreshing stale resources.

#### Avoid Gaps in Managed Service Security

Managed services will offer some level of security, like updating and securing the underlying hardware which runs application code. However, the development team are still responsible for many aspects of security in the system. Ensure developers understand what security will be their responsibility based on tool selection. Likely the following will be partially or wholly the responsibility of the developer:

- Authentication and authorization
- Logging and monitoring
- Code security ([OWASP Top 10](https://owasp.org/www-project-top-ten/))
- Third-party library patching

Refer to the documentation provided by the cloud service provider to understand which aspects of security are the responsibility of each party, based on the selected service. For example, in the case of serverless functions:

- [AWS Lambda](https://docs.aws.amazon.com/lambda/latest/dg/lambda-security.html)
- [GCP Cloud Functions](https://cloud.google.com/functions/docs/securing)
- [Azure Functions](https://learn.microsoft.com/en-us/azure/architecture/serverless-quest/functions-app-security)

## References

- [CISA: Cloud Security Technical Reference Architecture](https://www.cisa.gov/sites/default/files/publications/Cloud%20Security%20Technical%20Reference%20Architecture.pdf)
- [CISA: Zero Trust Maturity Model Version 2.0](https://www.cisa.gov/sites/default/files/2023-04/zero_trust_maturity_model_v2_508.pdf)
- [NIST SP 1800-37: Addressing Visibility Challenges with TLS 1.3 within the Enterprise](https://csrc.nist.gov/pubs/sp/1800/37/final)
