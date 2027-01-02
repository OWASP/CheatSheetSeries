# Docker Security Cheat Sheet

## Introduction

Docker is the most popular containerization technology. When used correctly, it can enhance security compared to running applications directly on the host system. However, certain misconfigurations can reduce security levels or introduce new vulnerabilities.

The aim of this cheat sheet is to provide a straightforward list of common security errors and best practices to assist in securing your Docker containers.

## Rules

### RULE \#0: Keep Host and Docker up to date

To protect against known container escape vulnerabilities like [Leaky Vessels](https://snyk.io/blog/cve-2024-21626-runc-process-cwd-container-breakout/), which typically result in the attacker gaining root access to the host, it's vital to keep both the host and Docker up to date. This includes regularly updating the host kernel as well as the Docker Engine.

This is due to the fact that containers share the host's kernel. If the host's kernel is vulnerable, the containers are also vulnerable. For example, the kernel privilege escalation exploit, [Dirty COW](https://github.com/scumjr/dirtycow-vdso), executed inside a well-insulated container would still result in root access on a vulnerable host.

Updating the host and Docker is not enough on its own. The software inside a container image (the base image, OS packages and application dependencies) is only patched when the image is rebuilt and redeployed; a running container is not updated in place ([NIST SP 800-190](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-190.pdf) §3.1.1). Have a defined process to rebuild images regularly and redeploy the updated versions. Also retire outdated images: [NIST SP 800-190](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-190.pdf) §4.2.2 recommends pruning vulnerable images from registries and deploying specific image versions, because stale images make accidental deployment of a known-vulnerable version more likely (§3.2.2). See [Rule \#9](#rule-9-integrate-container-scanning-tools-into-your-cicd-pipeline) and [Rule \#13](#rule-13-enhance-supply-chain-security) for detecting vulnerabilities in images.

### RULE \#1: Do not expose the Docker daemon socket (even to the containers)

Docker socket _/var/run/docker.sock_ is the UNIX socket that Docker is listening to. This is the primary entry point for the Docker API. The owner of this socket is root. Giving someone access to it is equivalent to giving unrestricted root access to your host.

**Do not enable _tcp_ Docker daemon socket.** If you are running docker daemon with `-H tcp://0.0.0.0:XXX` or similar you are exposing unencrypted and unauthenticated direct access to the Docker daemon, if the host is internet connected this means the docker daemon on your computer can be used by anyone from the public internet.
If you really, **really** have to do this, you should secure it. Check how to do this following [Docker official documentation](https://docs.docker.com/engine/reference/commandline/dockerd/#daemon-socket-option).

**Do not expose _/var/run/docker.sock_ to other containers**. If you are running your docker image with `-v /var/run/docker.sock://var/run/docker.sock` or similar, you should change it. Mounting the socket read-only does not make the Docker API read-only: a process that can connect to the socket can still send requests that modify containers or the host. Docker grants access to all daemon commands by default; filesystem mount flags do not replace [API authorization](https://docs.docker.com/engine/extend/plugins_authorization/). Equivalent in the docker compose file is something like this:

```yaml
volumes:
  - "/var/run/docker.sock:/var/run/docker.sock"
```

### RULE \#2: Set a user

Configuring the container to use an unprivileged user is the best way to prevent privilege escalation attacks. This can be accomplished in three different ways as follows:

1. During runtime using `-u` option of `docker run` command e.g.:

```bash
docker run -u 4000 alpine
```

2. During build time. Simply add user in Dockerfile and use it. For example (Alpine):

```dockerfile
FROM alpine
RUN addgroup -S myuser && adduser -S -G myuser myuser
#    <HERE DO WHAT YOU HAVE TO DO AS A ROOT USER LIKE INSTALLING PACKAGES ETC.>
USER myuser
```

Note that `addgroup -S` and `adduser -S -G` are Alpine-specific BusyBox commands (for `adduser` vs. `shadow`'s `useradd`, see the [Alpine Linux documentation](https://docs.alpinelinux.org/post-install.html)). Debian- and Ubuntu-based images use `groupadd` and `useradd` instead.

3. Enable user namespace support (`--userns-remap=default`) in [Docker daemon](https://docs.docker.com/engine/security/userns-remap/#enable-userns-remap-on-the-daemon)

More information about this topic can be found at [Docker official documentation](https://docs.docker.com/engine/security/userns-remap/). For additional security, you can also run in rootless mode, which is discussed in [Rule \#11](#rule-11-run-docker-in-rootless-mode).

In Kubernetes, this can be configured in [Security Context](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/) using the `runAsUser` field with the user ID e.g:

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: example
spec:
  containers:
    - name: example
      image: gcr.io/google-samples/node-hello:1.0
      securityContext:
        runAsUser: 4000 # <-- This is the pod user ID
```

As a Kubernetes cluster administrator, you can configure a hardened default using the [`Restricted` level](https://kubernetes.io/docs/concepts/security/pod-security-standards/#restricted) with built-in [Pod Security admission controller](https://kubernetes.io/docs/concepts/security/pod-security-admission/), if greater customization is desired consider using [Admission Webhooks](https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/#what-are-admission-webhooks) or a [third party alternative](https://kubernetes.io/docs/concepts/security/pod-security-standards/#alternatives).

### RULE \#3: Limit capabilities (Grant only specific capabilities, needed by a container)

[Linux kernel capabilities](https://man7.org/linux/man-pages/man7/capabilities.7.html) split traditional superuser privileges into separate capabilities that can be enabled or disabled independently. Docker, by default, runs with only a subset of capabilities.
You can change it and drop some capabilities (using `--cap-drop`) to harden your docker containers, or add some capabilities (using `--cap-add`) if needed.
Remember not to run containers with the `--privileged` flag - this will add ALL Linux kernel capabilities to the container.

The most secure setup is to drop all capabilities `--cap-drop all` and then add only required ones. For example:

```bash
docker run --cap-drop all --cap-add CHOWN alpine
```

**And remember: Do not run containers with the _--privileged_ flag!!!**

In Kubernetes this can be configured in [Security Context](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/) using `capabilities` field e.g:

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: example
spec:
  containers:
    - name: example
      image: gcr.io/google-samples/node-hello:1.0
      securityContext:
        capabilities:
          drop:
            - ALL
          add: ["CHOWN"]
```

As a Kubernetes cluster administrator, you can configure a hardened default using the [`Restricted` level](https://kubernetes.io/docs/concepts/security/pod-security-standards/#restricted) with built-in [Pod Security admission controller](https://kubernetes.io/docs/concepts/security/pod-security-admission/), if greater customization is desired consider using [Admission Webhooks](https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/#what-are-admission-webhooks) or a [third party alternative](https://kubernetes.io/docs/concepts/security/pod-security-standards/#alternatives).

### RULE \#4: Prevent in-container privilege escalation

Run Linux containers with [`--security-opt=no-new-privileges=true`](https://docs.docker.com/reference/cli/docker/container/run/#security-opt). The [Linux `no_new_privs` flag](https://docs.kernel.org/userspace-api/no_new_privs.html) prevents a process from gaining privileges by executing a program with set-user-ID, set-group-ID, or file capabilities. Privileges the process already holds remain available.

In Kubernetes, this can be configured in [Security Context](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/) using `allowPrivilegeEscalation` field e.g.:

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: example
spec:
  containers:
    - name: example
      image: gcr.io/google-samples/node-hello:1.0
      securityContext:
        allowPrivilegeEscalation: false
```

As a Kubernetes cluster administrator, you can configure a hardened default using the [`Restricted` level](https://kubernetes.io/docs/concepts/security/pod-security-standards/#restricted) with built-in [Pod Security admission controller](https://kubernetes.io/docs/concepts/security/pod-security-admission/), if greater customization is desired consider using [Admission Webhooks](https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/#what-are-admission-webhooks) or a [third party alternative](https://kubernetes.io/docs/concepts/security/pod-security-standards/#alternatives).

### RULE \#5: Be mindful of Inter-Container Connectivity

Inter-Container Connectivity (icc) is enabled by default, allowing all containers to communicate with each other through the [`docker0` bridged network](https://docs.docker.com/network/drivers/bridge/). Instead of using the `--icc=false` flag with the Docker daemon, which completely disables inter-container communication, consider defining specific network configurations. This can be achieved by creating custom Docker networks and specifying which containers should be attached to them. This method provides more granular control over container communication.

For detailed guidance on configuring Docker networks for container communication, refer to the [Docker Documentation](https://docs.docker.com/network/#communication-between-containers).

In Kubernetes environments, [Network Policies](https://kubernetes.io/docs/concepts/services-networking/network-policies/) can be used to define rules that regulate pod interactions within the cluster. These policies provide a robust framework to control how pods communicate with each other and with other network endpoints. Additionally, [Network Policy Editor](https://networkpolicy.io/) simplifies the creation and management of network policies, making it more accessible to define complex networking rules through a user-friendly interface.

### RULE \#5a: Be careful when mapping container ports to the host with firewalls like UFW

[UFW (Uncomplicated Firewall)](https://ubuntu.com/server/docs/how-to/security/firewalls/#ufw-uncomplicated-firewall) is a popular host-based firewall for Linux. A common misconception is that firewall rules protect all inbound traffic — including traffic destined for Docker containers. However, **Docker manages its own `iptables` and `nftables` rules directly and bypasses UFW entirely**. Note that other tools that use `iptables` or `nftables` can also have conflicts similar to UFW. If you are using other firewall tools, you should check if they are working correctly.

When you publish a port with `-p 8000:8000`, Docker inserts `iptables` rules that open that port to **all interfaces and all source addresses**, and these rules are typically accepted before explicit firewall `DENY` rules are applied. As a result, traffic may be allowed through regardless of any `DENY` rules you have set, which can unintentionally expose container services to the public internet.

#### Recommended Mitigations

**Option 1 — Bind published ports to localhost only:**

Bind the host side of the port mapping to `127.0.0.1` so the service is only reachable locally, not from external networks:

```bash
# Vulnerable: exposes port on all interfaces
docker run -p 8000:8000 myimage

# Safe: binds only to localhost
docker run -p 127.0.0.1:8000:8000 myimage
```

In a Docker Compose file:

```yaml
services:
  web:
    image: myimage
    ports:
      - "127.0.0.1:8000:8000"  # safe — localhost only
```

**Option 2 — Use `ufw-docker` (or equivalent) to enforce firewall rules over Docker networks:**

For UFW specifically, the [ufw-docker](https://github.com/chaifeng/ufw-docker) project provides a script and supplemental `iptables` rules that patch Docker's networking to respect UFW policies, allowing you to use standard UFW commands to control traffic to containers:

```bash
# Install ufw-docker integration rules
sudo ufw-docker install

# Allow external access to a specific container port
sudo ufw-docker allow mycontainer 8000/tcp
```

Refer to the [Docker and iptables documentation](https://docs.docker.com/engine/network/packet-filtering-firewalls/) for a deeper explanation of how Docker interacts with the host firewall.

#### Docker Swarm

Option 1 does not apply to Swarm services: a port published with `docker service create --publish` or `docker stack deploy` cannot be bound to a single host IP ([moby/moby#26696](https://github.com/moby/moby/issues/26696)).

- **Publishing:** with the default ingress routing mesh, the published port listens on every IP address of every node in the swarm ([Docker docs, routing mesh](https://docs.docker.com/engine/swarm/ingress/)); `mode=host` bypasses the routing mesh but still opens the port on all interfaces of the node that runs the task. A service that only needs to be reached by other services should not be published: attach it to an overlay network (optionally [`--internal`](https://docs.docker.com/reference/cli/docker/network/create/)) and reach it by service name.
- **Firewall:** if a service must be published, the remaining control on the node is the host firewall. Inbound IPv4 traffic for both publishing modes is NATed, so filter it in the [`DOCKER-USER` chain](https://docs.docker.com/engine/network/firewall-iptables/#add-iptables-policies-before-dockers-rules) and match the published port with conntrack's `--ctorigdstport` ([match the original IP and ports](https://docs.docker.com/engine/network/firewall-iptables/#match-the-original-ip-and-ports-for-requests)), which works for both modes, or match the incoming interface or source. Do not rely on `--dport`: in `DOCKER-USER` it sees the container port for `mode=host` but the published port for the ingress routing mesh, which rewrites the port later inside the task's network namespace, so a rule written on the wrong port matches nothing and leaves the service exposed.
- **IPv6:** the path depends on the task's network. If the network has no IPv6, the userland proxy serves a `mode=host` port on the host's IPv6 addresses ([port publishing](https://docs.docker.com/engine/network/port-publishing/)) and that traffic goes through the `INPUT` chain. If the network has IPv6 and `ip6tables` is enabled, Docker NATs it as well and it is filtered in the ip6tables `DOCKER-USER` chain. Check which path your hosts use (DNAT rules in `ip6tables -t nat -S`) and filter that one.
- **Ports between nodes:** by default Swarm listens on 7946/tcp+udp (node discovery) and 4789/udp (overlay network traffic, VXLAN) on every node, and on 2377/tcp (cluster management) on manager nodes; 4789 can be changed with `docker swarm init --data-path-port` and 2377 with `--listen-addr`. Allow the ports your swarm actually uses only from the other Swarm nodes ([Docker docs, overlay network ports](https://docs.docker.com/engine/network/drivers/overlay/), [Swarm networking](https://docs.docker.com/engine/swarm/networking/)).
- **Overlay encryption:** overlay traffic is not encrypted by default and VXLAN has no authentication, so an open 4789/udp lets anyone who can reach it inject Ethernet frames into overlay networks ([GHSA-vwm3-crmr-xfxw](https://github.com/moby/moby/security/advisories/GHSA-vwm3-crmr-xfxw)). When nodes communicate over untrusted links, create overlay networks with `--opt encrypted`, allow IP protocol 50 (ESP) between the nodes, and still never accept 4789/udp from untrusted sources.
- **The `ingress` network is not covered:** `--opt encrypted` applies only to the network it is set on; the default `ingress` network used by the routing mesh stays unencrypted unless it is [recreated with encryption](https://docs.docker.com/engine/swarm/networking/#customize-ingress).
- **Vulnerable versions:** before Docker Engine 23.0.3 and 20.10.24, encrypted overlay networks could silently accept cleartext VXLAN packets, for example when the `xt_u32` kernel module was missing or on a node with a single endpoint ([CVE-2023-28840](https://github.com/advisories/GHSA-232p-vwff-86mp), [CVE-2023-28842](https://github.com/advisories/GHSA-6wrf-mxfj-pf5p)).

### RULE \#6: Use Linux Security Module (seccomp, AppArmor, or SELinux) for Runtime Security

**First of all, do not disable default security profile!** Always start with Docker’s or your host’s default profile as a baseline.

**Security Profile Recommendations:**

- **Seccomp**: Restrict syscalls to the minimum required for your container. Use Docker’s default seccomp profile as a starting point and customize per workload. [Docker Seccomp](https://docs.docker.com/engine/security/seccomp/)

- **AppArmor**: Apply per-container AppArmor profiles to enforce mandatory access controls. [Docker AppArmor](https://docs.docker.com/engine/security/apparmor/)

- **SELinux**: Enable SELinux on the host and ensure containers are labeled properly. Enforce SELinux policies to prevent unauthorized access to host resources. [SELinux Guide for Docker](https://docs.docker.com/engine/security/)

**Runtime Security Improvements:**

- **Behavioral Monitoring**: Use tools like [Falco](https://falco.org/), [Tetragon](https://tetragon.io/), or [Cilium eBPF](https://cilium.io/) to detect unexpected or malicious container activity. Examples: Unexpected exec calls, privilege escalation attempts, unusual network connections.  

- **Anomaly Detection**: Continuously monitor container processes, filesystem changes, and network activity to identify abnormal patterns in real time.  

- **Kubernetes Security Context**: Configure pods or containers with seccomp and AppArmor profiles in Kubernetes. [Configure a Security Context for a Pod or Container](https://kubernetes.io/docs/tutorials/security/seccomp/)

### RULE \#7: Limit resources (memory, CPU, file descriptors, processes, restarts)

Limit container resources to reduce the impact of denial-of-service attacks. You can limit [memory](https://docs.docker.com/config/containers/resource_constraints/#memory), [CPU](https://docs.docker.com/config/containers/resource_constraints/#cpu), restarts (`--restart=on-failure:<number_of_restarts>`), and file descriptors (`--ulimit nofile=<number>`).

On Linux, use [`--pids-limit=<number>`](https://docs.docker.com/reference/cli/docker/container/run/#options) to limit the container's [processes and threads](https://docs.kernel.org/admin-guide/cgroup-v2.html#pid). In [rootless mode](https://docs.docker.com/engine/security/rootless/tips/#limiting-resources), verify that Docker uses cgroup v2 and systemd and that the `pids` controller is delegated to the user. Otherwise the limit may have no effect.

`--ulimit nproc=<number>` counts threads against a [per-user limit](https://docs.docker.com/reference/cli/docker/container/run/#for-nproc-usage) that can affect other containers running under the same user ID. [Linux exempts some privileged processes](https://man7.org/linux/man-pages/man2/getrlimit.2.html), including those whose real user ID [maps to user ID 0 on the host](https://docs.docker.com/engine/security/rootless/uid-gid-mapping/).

[Check documentation for more details about ulimits](https://docs.docker.com/engine/reference/commandline/run/#set-ulimits-in-container---ulimit)

You can also do this for Kubernetes: [Assign Memory Resources to Containers and Pods](https://kubernetes.io/docs/tasks/configure-pod-container/assign-memory-resource/), [Assign CPU Resources to Containers and Pods](https://kubernetes.io/docs/tasks/configure-pod-container/assign-cpu-resource/) and [Assign Extended Resources to a Container](https://kubernetes.io/docs/tasks/configure-pod-container/extended-resource/)

### RULE \#8: Set filesystem and volumes to read-only

**Run containers with a read-only filesystem** using `--read-only` flag. For example:

```bash
docker run --rm --read-only alpine sh -c 'echo "whatever" > /tmp/file'
```

If an application inside a container has to save something temporarily, combine `--read-only` flag with `--tmpfs` like this:

```bash
docker run --read-only --tmpfs /tmp alpine sh -c 'echo "whatever" > /tmp/file'
```

The Docker Compose `compose.yml` equivalent would be:

```yaml
services:
  alpine:
    image: alpine
    read_only: true
```

Equivalent in Kubernetes in [Security Context](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/):

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: example
spec:
  containers:
    - name: example
      image: gcr.io/google-samples/node-hello:1.0
      securityContext:
        readOnlyRootFilesystem: true
```

In addition, if the volume is mounted only for reading **mount them as a read-only**
It can be done by appending `:ro` to the `-v` like this:

```bash
docker run -v volume-name:/path/in/container:ro alpine
```

Or by using `--mount` option:

```bash
docker run --mount source=volume-name,destination=/path/in/container,readonly alpine
```

### RULE \#9: Integrate container scanning tools into your CI/CD pipeline

[CI/CD pipelines](CI_CD_Security_Cheat_Sheet.md) are a crucial part of the software development lifecycle and should include various security checks such as lint checks, static code analysis, and container scanning.

Many issues can be prevented by following some best practices when writing the Dockerfile. However, adding a security linter as a step in the build pipeline can go a long way in avoiding further headaches. Some issues that are commonly checked are:

- Ensure a `USER` directive is specified
- Ensure the base image version is pinned
- Ensure the OS packages versions are pinned
- Avoid the use of `ADD` in favor of `COPY`
- Avoid curl bashing in `RUN` directives

References:

- [Docker Baselines on DevSec](https://dev-sec.io/baselines/docker/)
- [Use the Docker command line](https://docs.docker.com/engine/reference/commandline/cli/)
- [Overview of Docker Compose v2 CLI](https://docs.docker.com/compose/reference/overview/)
- [Configuring Logging Drivers](https://docs.docker.com/config/containers/logging/configure/)
- [View logs for a container or service](https://docs.docker.com/config/containers/logging/)
- [Dockerfile Security Best Practices](https://cloudberry.engineering/article/dockerfile-security-best-practices/)

Container scanning tools are especially important as part of a successful security strategy. They can detect known vulnerabilities, secrets and misconfigurations in container images and provide a report of the findings with recommendations on how to fix them. Some examples of popular container scanning tools are:

- Free
    - [Clair](https://github.com/quay/clair)
    - [Grype](https://github.com/anchore/grype)
    - [Trivy](https://github.com/aquasecurity/trivy)
- Commercial
    - [Snyk](https://snyk.io/) **(open source and free option available)**
    - [Anchore](https://github.com/anchore/grype/) **(open source and free option available)**
    - [Docker Scout](https://www.docker.com/products/docker-scout/) **(open source and free option available)**
    - [JFrog XRay](https://jfrog.com/xray/)
    - [Qualys](https://www.qualys.com/apps/container-security/)

To detect secrets in images:

- [ggshield](https://github.com/GitGuardian/ggshield) **(open source and free option available)**
- [Gitleaks](https://github.com/gitleaks/gitleaks) **(open source)**
- [TruffleHog](https://github.com/trufflesecurity/trufflehog) **(open source)**

To detect misconfigurations in Kubernetes:

- [kubeaudit](https://github.com/Shopify/kubeaudit)
- [kubesec.io](https://kubesec.io/)
- [kube-bench](https://github.com/aquasecurity/kube-bench)

To detect misconfigurations in Docker:

- [inspec.io](https://www.inspec.io/docs/reference/resources/docker/)
- [dev-sec.io](https://dev-sec.io/baselines/docker/)
- [Docker Bench for Security](https://github.com/docker/docker-bench-security)

To detect misconfigurations in Docker Compose files before deployment:

- [DockSec](https://github.com/OWASP/DockSec) (with `--compose`)
- [KICS](https://github.com/Checkmarx/kics)

A scan at build time only reflects what was known on that day. [NIST SP 800-190](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-190.pdf) recommends vulnerability management that covers the whole lifecycle of an image, from the build through the registry to runtime (§4.1.1), so also rescan images in your registry and in production. Define a policy for which findings must be fixed, and how quickly, by rebuilding and redeploying the image (see [Rule \#0](#rule-0-keep-host-and-docker-up-to-date)). Pinned base image versions keep builds reproducible but do not update themselves, so review and update them regularly.

### RULE \#10: Keep the Docker daemon logging level at `info`

By default, the Docker daemon is configured to have a base logging level of `info`. This can be verified by checking the daemon configuration file `/etc/docker/daemon.json` for the`log-level` key. If the key is not present, the default logging level is `info`. Additionally, if the docker daemon is started with the `--log-level` option, the value of the `log-level` key in the configuration file will be overridden. To check if the Docker daemon is running with a different log level, you can use the following command:

```bash
ps aux | grep '[d]ockerd.*--log-level' | awk '{for(i=1;i<=NF;i++) if ($i ~ /--log-level/) print $i}'
```

Setting an appropriate log level, configures the Docker daemon to log events that you would want to review later. A base log level of 'info' and above would capture all logs except the debug logs. Until and unless required, you should not run docker daemon at the 'debug' log level.

### Rule \#11: Run Docker in rootless mode

[Rootless mode](https://docs.docker.com/engine/security/rootless/#how-it-works) runs the Docker daemon and containers without host-root privileges, reducing the impact of daemon or runtime compromise. It does not guarantee protection against host privilege escalation through [kernel vulnerabilities](https://docs.docker.com/desktop/troubleshoot-and-support/faqs/linuxfaqs/#why-does-docker-desktop-for-linux-run-a-vm); the shared kernel remains part of the security boundary. Unlike rootless mode, `userns-remap` leaves the daemon running with root privileges.

Evaluate the [specific requirements](Attack_Surface_Analysis_Cheat_Sheet.md) and [security posture](Threat_Modeling_Cheat_Sheet.md) of your environment to determine if rootless mode is the best choice for you. For environments where security is a paramount concern and the [limitations of rootless mode](https://docs.docker.com/engine/security/rootless/#known-limitations) do not interfere with operational requirements, it is a strongly recommended configuration. Alternatively consider using [Podman](#podman-as-an-alternative-to-docker) as an alternative to Docker.

> Rootless mode allows running the Docker daemon and containers as a non-root user to mitigate potential vulnerabilities in the daemon and the container runtime.
> Rootless mode does not require root privileges even during the installation of the Docker daemon, as long as the [prerequisites](https://docs.docker.com/engine/security/rootless/#prerequisites) are met.

Read more about rootless mode and its limitations, installation and usage instructions on [Docker documentation](https://docs.docker.com/engine/security/rootless/) page.

### RULE \#12: Utilize Docker Secrets for Sensitive Data Management

Docker Secrets provide a secure way to store and manage sensitive data such as passwords, tokens, and SSH keys. Using Docker Secrets helps in avoiding the exposure of sensitive data in container images or in runtime commands.

```bash
docker secret create my_secret /path/to/super-secret-data.txt
docker service create --name web --secret my_secret nginx:latest
```

For local Docker Compose, [file-backed secrets are bind mounts](https://docs.docker.com/compose/how-tos/use-secrets/#use-secrets). Protect the source files on the host with appropriate access permissions and storage encryption; declaring a Compose secret does not encrypt these files. This differs from [Swarm-managed secrets](https://docs.docker.com/engine/swarm/secrets/#how-docker-manages-secrets), which are distributed over mutual TLS and stored in an encrypted Raft log:

```yaml
secrets:
  my_secret:
    file: ./super-secret-data.txt
services:
  web:
    image: nginx:latest
    secrets:
      - my_secret
```

While Docker Secrets generally provide a secure way to manage sensitive data in Docker environments, this approach is not recommended for Kubernetes, where secrets are stored in plaintext by default. In Kubernetes, consider using additional security measures such as etcd encryption, or third-party tools. Refer to the [Secrets Management Cheat Sheet](Secrets_Management_Cheat_Sheet.md) and [Kubernetes Security Cheat Sheet](Kubernetes_Security_Cheat_Sheet.md) for more information.

#### Build-Time Secrets

Do not pass credentials to a build with `ARG`, `ENV`, or `COPY` followed by `rm`. Docker warns that build arguments and environment variables [persist in the final image](https://docs.docker.com/build/building/secrets/), and a file added in one layer stays retrievable even if a later layer deletes it. [NIST SP 800-190](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-190.pdf) lists embedded clear text secrets as an image risk (§3.1.4) and says secrets should be kept outside images (§4.1.4).

Use BuildKit secret mounts instead (`RUN --mount=type=secret,id=<id>`). The secret is available only during that `RUN`, as a file (default `/run/secrets/<id>`, or a custom `target=`) or as an environment variable (`env=`), and is not saved in the image. The command can still leak it into image files, caches, or logs, so do not write it elsewhere or print it. Multi-stage builds do not fix this on their own: keep credentials out of every stage, and use `.dockerignore` so `COPY . .` does not pull in `.env` or credential files. See the [Node.js Docker Cheat Sheet](NodeJS_Docker_Cheat_Sheet.md#10-mounting-secrets-into-the-docker-build-image) for a worked npm example.

### RULE \#13: Enhance Supply Chain Security

Building on the principles in [Rule \#9](#rule-9-integrate-container-scanning-tools-into-your-cicd-pipeline), enhancing supply chain security involves implementing additional measures to secure the entire lifecycle of container images from creation to deployment. Some of the key practices include:

- [Image Provenance](https://slsa.dev/spec/v1.0/provenance): Document the origin and history of container images to ensure traceability and integrity.
- [SBOM Generation](https://cyclonedx.org/guides/CycloneDX%20One%20Pager.pdf): Create a Software Bill of Materials (SBOM) for each image, detailing all components, libraries, and dependencies for transparency and vulnerability management.
- [Image Signing](https://github.com/notaryproject/notary): Sign images and verify their signatures before deployment. Follow the [code signing guidance](Software_Supply_Chain_Security_Cheat_Sheet.md#enforce-code-signing).
- [Trusted Registry](https://snyk.io/learn/container-security/container-registry-security/): Store the documented, signed images with their SBOMs in a secure registry that enforces strict [access controls](Access_Control_Cheat_Sheet.md) and supports metadata management.
- [Secure Deployment](https://www.openpolicyagent.org/docs/latest/#overview): Implement secure deployment polices, such as image validation, runtime security, and continuous monitoring, to ensure the security of the deployed images.
- Continuous Vulnerability Management: Match the SBOM of each deployed image against newly disclosed vulnerabilities, and rebuild and redeploy patched images. See the [Vulnerable Dependency Management Cheat Sheet](Vulnerable_Dependency_Management_Cheat_Sheet.md).

## Podman as an alternative to Docker

[Podman](https://podman.io/) is an OCI-compliant, open-source container management tool developed by [Red Hat](https://www.redhat.com/en) that provides a Docker-compatible command-line interface and a desktop application for managing containers. It is designed to be a more secure and lightweight alternative to Docker, especially for environments where secure defaults are preferred. Some of the security benefits of Podman include:

1. Daemonless Architecture: Unlike Docker, which requires a central daemon (dockerd) to create, run, and manage containers, Podman directly employs the fork-exec model. When a user requests to start a container, Podman forks from the current process, then the child process execs into the container's runtime.
2. Rootless Containers: The fork-exec model facilitates Podman's ability to run containers without requiring root privileges. When a non-root user initiates a container start, Podman forks and execs under the user's permissions.
3. SELinux Integration: Podman is built to work with SELinux, which provides an additional layer of security by enforcing mandatory access controls on containers and their interactions with the host system.

## Stronger isolation with VM-based containers

Standard Linux containers share the host kernel, so a kernel vulnerability or container escape can expose the host and every other container on it. For workloads that need a strong isolation boundary, such as untrusted or multi-tenant code or code written and run by AI agents, run each container or pod in its own microVM so that it gets its own guest kernel:

- [Kata Containers](https://katacontainers.io/) is an open source runtime that runs each container or pod in its own lightweight VM. It integrates with Kubernetes through containerd and CRI-O.
- [Docker Sandboxes](https://docs.docker.com/ai/sandboxes/architecture/) run a separate Docker daemon inside a microVM for each sandbox, aimed at isolating AI coding agents. Containers in the same sandbox share that VM's kernel.

Keep the following considerations in mind:

- A VM boundary limits the impact of a container escape: an attacker who compromises the guest kernel still has to break out of the hypervisor to reach the host.
- When several containers share one VM, as in a single Docker Sandbox or a [Podman machine](https://docs.podman.io/en/latest/markdown/podman-machine.1.html), there is no VM boundary between them. Their isolation from each other still depends on container controls.
- A VM does not protect what you share with it. A read-write host mount, an exposed credential, or allowed network access crosses the boundary by design, so keep these to the minimum and review files the workload changed before using them on the host (see [Docker Sandboxes isolation layers](https://docs.docker.com/ai/sandboxes/security/isolation/)).
- VM isolation does not replace the other rules in this cheat sheet. Least privilege, read-only filesystems, image scanning, and secrets management still apply inside the VM.
- The trade-offs are slower startup, higher memory use per workload, and some performance overhead, especially for I/O-heavy workloads. Nested virtualization may also be required, depending on the host.

## References

- [Docker Engine Security](https://docs.docker.com/engine/security/)
- [Docker Build Attestations](https://docs.docker.com/build/metadata/attestations/)
- [Docker Build Secrets](https://docs.docker.com/build/building/secrets/)
- [NIST SP 800-190: Application Container Security Guide](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-190.pdf)
