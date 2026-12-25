# KEP-NNNN: Service Account Certificates

<!-- toc -->
- [Release Signoff Checklist](#release-signoff-checklist)
- [Summary](#summary)
- [Motivation](#motivation)
  - [Goals](#goals)
  - [Non-Goals](#non-goals)
- [Proposal](#proposal)
  - [User Stories (Optional)](#user-stories-optional)
    - [Story 1: A controller authenticates to kube-apiserver without a bearer token](#story-1-a-controller-authenticates-to-kube-apiserver-without-a-bearer-token)
    - [Story 2: Pod-to-pod mTLS with service account identities](#story-2-pod-to-pod-mtls-with-service-account-identities)
    - [Story 3: Federating workload identity between clusters](#story-3-federating-workload-identity-between-clusters)
    - [Story 4: A platform provider supplies its own signer](#story-4-a-platform-provider-supplies-its-own-signer)
    - [Story 5: A metrics collector authenticates to kubelet without a bearer token](#story-5-a-metrics-collector-authenticates-to-kubelet-without-a-bearer-token)
    - [Story 6: A server rejects callers whose pod was deleted](#story-6-a-server-rejects-callers-whose-pod-was-deleted)
  - [Notes/Constraints/Caveats (Optional)](#notesconstraintscaveats-optional)
  - [Risks and Mitigations](#risks-and-mitigations)
- [Design Details](#design-details)
  - [Overview](#overview)
  - [Certificate Profile](#certificate-profile)
  - [The PodIdentity Extension](#the-podidentity-extension)
  - [Shared Profile Library](#shared-profile-library)
  - [Signer in kube-controller-manager](#signer-in-kube-controller-manager)
    - [Configuration](#configuration)
    - [Issuance](#issuance)
    - [RBAC](#rbac)
    - [CA Rotation](#ca-rotation)
  - [Trust Anchor Distribution](#trust-anchor-distribution)
    - [Federation](#federation)
  - [Authentication to kube-apiserver](#authentication-to-kube-apiserver)
    - [Authenticator Configuration](#authenticator-configuration)
    - [Trust Source](#trust-source)
    - [TLS Handshake](#tls-handshake)
    - [Authentication Algorithm](#authentication-algorithm)
    - [User Info](#user-info)
    - [Isolation from the Client CA](#isolation-from-the-client-ca)
  - [client-go Support](#client-go-support)
  - [CertificateReview API](#certificatereview-api)
    - [API](#api)
    - [Review Semantics](#review-semantics)
    - [Authorization and Enablement](#authorization-and-enablement)
    - [Extensibility](#extensibility)
  - [Authentication to kubelet](#authentication-to-kubelet)
    - [kubelet Configuration](#kubelet-configuration)
    - [Trust Anchors and TLS Handshake](#trust-anchors-and-tls-handshake)
    - [kubelet Authentication Algorithm](#kubelet-authentication-algorithm)
    - [Why kubelet Uses CertificateReview](#why-kubelet-uses-certificatereview)
  - [Relationship to Other Signers](#relationship-to-other-signers)
  - [Test Plan](#test-plan)
    - [Prerequisite testing updates](#prerequisite-testing-updates)
    - [Unit tests](#unit-tests)
    - [Integration tests](#integration-tests)
    - [e2e tests](#e2e-tests)
  - [Graduation Criteria](#graduation-criteria)
    - [Alpha](#alpha)
    - [Beta](#beta)
    - [GA](#ga)
  - [Upgrade / Downgrade Strategy](#upgrade--downgrade-strategy)
  - [Version Skew Strategy](#version-skew-strategy)
- [Production Readiness Review Questionnaire](#production-readiness-review-questionnaire)
  - [Feature Enablement and Rollback](#feature-enablement-and-rollback)
  - [Rollout, Upgrade and Rollback Planning](#rollout-upgrade-and-rollback-planning)
  - [Monitoring Requirements](#monitoring-requirements)
  - [Dependencies](#dependencies)
  - [Scalability](#scalability)
  - [Troubleshooting](#troubleshooting)
- [Implementation History](#implementation-history)
- [Drawbacks](#drawbacks)
- [Alternatives](#alternatives)
- [Infrastructure Needed (Optional)](#infrastructure-needed-optional)
<!-- /toc -->

## Release Signoff Checklist

Items marked with (R) are required *prior to targeting to a milestone / release*.

- [ ] (R) Enhancement issue in release milestone, which links to KEP dir in [kubernetes/enhancements] (not the initial KEP PR)
- [ ] (R) KEP approvers have approved the KEP status as `implementable`
- [ ] (R) Design details are appropriately documented
- [ ] (R) Test plan is in place, giving consideration to SIG Architecture and SIG Testing input (including test refactors)
  - [ ] e2e Tests for all Beta API Operations (endpoints)
  - [ ] (R) Ensure GA e2e tests meet requirements for [Conformance Tests](https://github.com/kubernetes/community/blob/master/contributors/devel/sig-architecture/conformance-tests.md)
  - [ ] (R) Minimum Two Week Window for GA e2e tests to prove flake free
- [ ] (R) Graduation criteria is in place
  - [ ] (R) [all GA Endpoints](https://github.com/kubernetes/community/pull/1806) must be hit by [Conformance Tests](https://github.com/kubernetes/community/blob/master/contributors/devel/sig-architecture/conformance-tests.md)
- [ ] (R) Production readiness review completed
- [ ] (R) Production readiness review approved
- [ ] "Implementation History" section is up-to-date for milestone
- [ ] User-facing documentation has been created in [kubernetes/website], for publication to [kubernetes.io]
- [ ] Supporting documentation—e.g., additional design documents, links to mailing list discussions/SIG meetings, relevant PRs/issues, release notes

[kubernetes.io]: https://kubernetes.io/
[kubernetes/enhancements]: https://git.k8s.io/enhancements
[kubernetes/kubernetes]: https://git.k8s.io/kubernetes
[kubernetes/website]: https://git.k8s.io/website

## Summary

This KEP proposes a built-in [PodCertificateRequest](https://kep.k8s.io/4317) signer, `kubernetes.io/service-account-identity`, that will issue short-lived [SPIFFE X.509-SVIDs](https://github.com/spiffe/spiffe/blob/main/standards/X509-SVID.md) to pods. Each certificate will identify the same service account, pod, and node as the pod-bound service account tokens that kubelet projects into pods:

- a SPIFFE ID, `spiffe://<trust-domain>/serviceaccount/<namespace>/<name>`, that names the service account and the cluster's SPIFFE trust domain;
- a Kubernetes-defined `PodIdentity` X.509 extension that names the pod, the service account, and the node, with their UIDs.

The certificate and the token will not be identical. The trust domain has no equivalent in a token, which names its issuer by URL instead. A certificate will also have no audience: it can't be replayed, because using it requires the private key.

kube-controller-manager will sign the certificates and publish the signer's trust anchors in [ClusterTrustBundles](https://kep.k8s.io/3257). kube-apiserver will authenticate the certificates as the service account. As with pod-bound tokens, it will stop accepting a certificate as soon as the pod it names is deleted. client-go will gain opt-in support for using the certificates in in-cluster configuration.

A new `CertificateReview` API in `authentication.k8s.io` will let other servers ask kube-apiserver to authenticate a certificate, as `TokenReview` does for tokens. kubelet will use it to accept service account certificates on its API.

Together, these changes will give workloads a proof-of-possession alternative to bearer service account tokens for talking to kube-apiserver and kubelet. They will also give workloads a platform-provided identity for pod-to-pod mutual TLS, within a cluster and across clusters.

## Motivation

Service account tokens are bearer credentials: whoever holds a token can use it. A workload must send its token to every server it authenticates to, so each of those servers receives a credential that it could replay against any other service that accepts the token, until the token expires or its pod is deleted. Audience-scoped, time-bound tokens limit where and for how long a token can be replayed, but the server that receives a token still holds a reusable secret.

[KEP-4317](https://kep.k8s.io/4317) added PodCertificateRequests and the `podCertificate` projected volume source. Kubelet generates a private key for the pod, a signer issues a certificate for it, and the private key never leaves the node. [KEP-3257](https://kep.k8s.io/3257) added ClusterTrustBundles for distributing trust anchors, and [KEP-6283](https://kep.k8s.io/6283) used both APIs to add a platform signer for serving certificates, `kubernetes.io/service-serving`.

Kubernetes still has no platform signer for workload identity, and kube-apiserver has no way to authenticate a pod by certificate:

- **No signer exists.** KEP-4317 shipped the PodCertificateRequest API and kubelet support first, and left the built-in signer to future work. It reserved a name for that signer in the documentation of the `signerName` field ([`PodCertificateRequestSpec`](https://github.com/kubernetes/kubernetes/blob/master/staging/src/k8s.io/api/certificates/v1/types.go)): `kubernetes.io/kube-apiserver-client-pod`, for "client certificates understood by kube-apiserver". No implementation of that signer exists.
- **The existing certificate path doesn't fit workloads.** kube-apiserver's only certificate authenticator trusts `--client-ca-file`. It maps `Subject.CommonName` to the username and `Subject.Organization` to groups, without further checks, and that CA authenticates nodes and control-plane components. It is not a suitable trust root for workload certificates.
- **Workloads depend on external systems today.** Workloads that want certificate-based identity must deploy SPIFFE/SPIRE, a service mesh, or a custom certificate controller. Each has its own identity format, its own trust distribution, and no integration with kube-apiserver authentication.
- **Only tokens can be checked by other servers.** Components such as metrics collectors call the kubelet API on every node with their service account token, and kubelet checks it with `TokenReview`. Every node therefore receives a token that it could replay against kube-apiserver or other kubelets. There is no equivalent way for kubelet, or any other server, to ask kube-apiserver whether a certificate belongs to a live pod.

A built-in service account signer will close these gaps:

- **Proof of possession.** A client will prove that it holds the private key during the TLS handshake, so relying parties will never receive a reusable secret.
- **Familiar identity.** kube-apiserver will map the certificate's SPIFFE ID to the same user that a service account token authenticates as: username `system:serviceaccount:<namespace>:<name>`, in the groups `system:serviceaccounts` and `system:serviceaccounts:<namespace>`. RBAC bindings whose subject is the service account will match that username, so existing RBAC rules will apply unchanged (see [User Info](#user-info)).
- **Standard format.** The certificates will be standard SPIFFE X.509-SVIDs, which existing SPIFFE-aware libraries and proxies already support for pod-to-pod mTLS.
- **Federation without shared secrets.** Clusters will exchange only trust anchors, through labeled ClusterTrustBundles.
- **Live checks for every relying party.** kubelet and other servers that receive a certificate will be able to ask kube-apiserver whether its pod and service account still exist, instead of reimplementing those checks.

### Goals

- Deliver service account certificates to pods through the `podCertificate` projected volume source.
- Include the identity information of a pod-bound service account token: the service account namespace, name, and UID, the pod name and UID, and the node name and UID.
- Authenticate the certificates to kube-apiserver with the same checks it applies to pod-bound tokens. On every request, kube-apiserver verifies that the pod and service account named in the certificate still exist with the same UIDs. A certificate therefore stops working as soon as its pod is deleted, or its service account is deleted or recreated, without certificate revocation lists.
- Make the certificates usable for pod-to-pod mTLS within a cluster, and across clusters through ClusterTrustBundle federation.
- Allow client-go to use the certificates for in-cluster authentication, behind an explicit opt-in.
- Provide a `CertificateReview` API in `authentication.k8s.io`. A server that receives a service account certificate will be able to send it to kube-apiserver and get back the authenticated user, including the pod and service account checks, without reimplementing them.
- Authenticate service account certificates to kubelet, through `CertificateReview`.
- Allow platform operators to replace the built-in signer with their own implementation of `kubernetes.io/service-account-identity`, for example one that keeps the CA key in a hardware security module, without changing kube-apiserver. This goal is why kube-apiserver loads trust anchors from ClusterTrustBundles rather than from a file, and why this KEP defines the certificate profile that every implementation must follow.
- Keep the design compatible with a future admin-configurable SPIFFE X.509 authenticator, similar to structured JWT authentication, that could accept certificates from other trust domains or issuers. The authenticator in this KEP is fixed: it accepts only `kubernetes.io/service-account-identity` certificates from the cluster's own trust domain.

### Non-Goals

- Sharing one SPIFFE trust domain across multiple clusters. Each cluster is its own trust domain, set with `--service-account-spiffe-trust-domain` (see [Notes/Constraints/Caveats](#notesconstraintscaveats-optional)). Operators who want one trust domain for several clusters can run their own signer.
- Authenticating certificates from peer (federated) trust domains, in kube-apiserver, in kubelet, or through `CertificateReview`.
- Reviewing `--client-ca-file` certificates through `CertificateReview`. In this KEP, `CertificateReview` only authenticates the cluster's own service account certificates.
- Enabling service account certificate authentication in servers other than kube-apiserver and kubelet. The client side of `CertificateReview` is implemented in `k8s.io/apiserver`, next to the `TokenReview` client, so other servers that use delegated authentication can adopt it later.
- Automatically injecting service account certificates into pods, or replacing automatic token injection.
- New or changed fields in the PodCertificateRequest or ClusterTrustBundle APIs. The PodCertificateRequest change is limited to the documentation comment of `PodCertificateRequestSpec.signerName`, which will describe `kubernetes.io/service-account-identity` instead of the unimplemented reserved name. The only new API is `CertificateReview`.

## Proposal

This KEP has six parts, listed in implementation order, because each part depends on earlier ones:

1. **Signer.** A new kube-controller-manager controller will issue certificates for PodCertificateRequests that target `kubernetes.io/service-account-identity`.
2. **Trust anchors.** A new kube-controller-manager controller will publish the signer's trust anchors in ClusterTrustBundles, labeled with the cluster's SPIFFE trust domain.
3. **kube-apiserver authentication.** kube-apiserver will load those trust anchors and authenticate service account certificates as the service account.
4. **client-go.** client-go will be able to use a projected service account certificate as its in-cluster credential.
5. **CertificateReview.** kube-apiserver will serve a new `CertificateReview` API, which authenticates a certificate chain with the same checks as part 3 and returns the user.
6. **kubelet authentication.** kubelet will accept service account certificates on its API, and will authenticate them through `CertificateReview`.

Pods will opt in by mounting a `podCertificate` projection with `signerName: kubernetes.io/service-account-identity`. Nothing will change for pods that don't.

### User Stories (Optional)

#### Story 1: A controller authenticates to kube-apiserver without a bearer token

A platform team runs an in-cluster controller. Their compliance program asks them to remove long-lived and bearer credentials from workloads. They:

1. Set `automountServiceAccountToken: false` on the pod.
2. Mount a `podCertificate` projection for `kubernetes.io/service-account-identity`.
3. Project the kube-apiserver trust bundle at the standard in-cluster path, so that client-go can still verify kube-apiserver.
4. Set `K8S_SPIFFE_CREDENTIALS_BUNDLE` to the bundle's path, and, while the client-go gate is alpha, `KUBE_FEATURE_ClientsAllowServiceAccountCertificates=true`, so that client-go uses the certificate (see [client-go Support](#client-go-support)).

kube-apiserver authenticates the controller as `system:serviceaccount:<namespace>:<name>`, and the team's existing RBAC bindings keep working. If the pod is deleted, its certificate stops authenticating immediately, as a pod-bound token would.

#### Story 2: Pod-to-pod mTLS with service account identities

A gRPC service wants to authorize callers by workload identity without deploying a service mesh. Both the clients and the server mount:

- a service account certificate;
- the `kubernetes.io/service-account-identity` ClusterTrustBundle.

The server requires client certificates, verifies them against the bundle, and authorizes the caller's SPIFFE ID, for example by allowing `spiffe://cluster-a.example.com/serviceaccount/shop/checkout`. Any SPIFFE-aware TLS library can do this verification.

#### Story 3: Federating workload identity between clusters

An organization runs two clusters, with the trust domains `cluster-a.example.com` and `cluster-b.example.com`. A multi-cluster controller copies each cluster's service account trust anchors into the other cluster, as a ClusterTrustBundle labeled with the peer's trust domain. Pods in cluster A that mount the bundles for their workload trust domain receive both clusters' roots. They can then verify callers from cluster B by SPIFFE ID, without sharing any private keys.

#### Story 4: A platform provider supplies its own signer

A managed Kubernetes provider keeps CA keys in a hardware-backed key service outside the control-plane hosts. The provider disables the built-in kube-controller-manager controllers and runs its own controller, which:

- signs `kubernetes.io/service-account-identity` PodCertificateRequests with the [certificate profile](#certificate-profile) defined in this KEP;
- publishes its trust anchors with the labels defined in [Trust Anchor Distribution](#trust-anchor-distribution).

kube-apiserver authenticates the provider's certificates without any provider-specific changes.

#### Story 5: A metrics collector authenticates to kubelet without a bearer token

A monitoring agent runs as a Deployment and scrapes `/metrics/resource` and `/stats/summary` from every kubelet in a 5,000-node cluster. Today it sends its service account token to every kubelet, so any compromised node can replay that token against kube-apiserver or other kubelets.

With this KEP, the agent presents its service account certificate instead:

1. Each kubelet verifies the certificate against the service account trust anchors.
2. kubelet asks kube-apiserver, through `CertificateReview`, whether the agent's pod and service account still exist, and gets back the agent's user.
3. kubelet authorizes the request with `SubjectAccessReview`, exactly as it does for a token, so the agent's existing RBAC rules for `nodes/metrics` and `nodes/stats` keep working.

A compromised node only ever sees the agent's certificate, which is useless without the private key.

#### Story 6: A server rejects callers whose pod was deleted

A payment service accepts mutual TLS connections from pods in the cluster. Checking the caller's SPIFFE ID is not enough for its security policy: it must also reject a caller whose pod has been deleted, even if the caller's certificate has not expired yet.

After the TLS handshake, the service sends the client's certificate chain to `CertificateReview`. kube-apiserver returns the service account, the pod name and UID, and the node, or a rejection if the pod no longer exists. The service caches the answer for a short time, as kubelet does.

### Notes/Constraints/Caveats (Optional)

- **The trust domain must be configured consistently.** kube-controller-manager and kube-apiserver must use the same `--service-account-spiffe-trust-domain`, and kubelets that authenticate certificates must use it as `authentication.serviceAccountCertificate.trustDomain`. The default, `cluster.local`, is only appropriate for single, isolated clusters. Clusters that federate, or whose certificates are seen by any shared relying party, must use globally unique trust domains (for example, a DNS name the organization controls). Otherwise their SPIFFE IDs collide.
- **The reserved `kubernetes.io/kube-apiserver-client-pod` name.** That name was reserved for a signer whose certificates kube-apiserver understands. This KEP uses `kubernetes.io/service-account-identity` instead, because the certificates are general-purpose workload identities, not only kube-apiserver client certificates (see [Alternatives](#alternatives)). The PodCertificateRequest API documentation will be updated to describe `kubernetes.io/service-account-identity` and to remove the unimplemented reservation.
- **Kubelet support is required.** Pods can only receive certificates on nodes whose kubelet supports `podCertificate` projected volumes.
- **Authentication is not authorization.** kube-apiserver authorizes service account certificates through RBAC, exactly as it does service account tokens, and kubelet authorizes them through `SubjectAccessReview`, as it does tokens. Pod-to-pod relying parties must authorize SPIFFE IDs themselves. A valid certificate only proves which workload is calling.
- **`CertificateReview` does not check possession of the private key.** Certificates are not secret: anyone who has seen a certificate can submit it for review. A server must only review a certificate that the client presented in a TLS handshake that the server completed, or with another proof of possession. kubelet only reviews the certificate from its own TLS handshake.
- **kubelet authentication depends on kube-apiserver.** As with token webhook authentication, kubelet needs kube-apiserver to authenticate a certificate it has not cached. When kube-apiserver is unreachable, only cached results work.

### Risks and Mitigations

- **A rogue trust anchor.** Anyone who can publish a ClusterTrustBundle for `kubernetes.io/service-account-identity` with the local trust-domain labels can mint certificates that authenticate as any service account.
  - **Mitigation:** creating or updating a signer-linked ClusterTrustBundle requires the `attest` verb on the signer ([KEP-3257](https://kep.k8s.io/3257)), and the default policy grants it only to the signer controller. Documentation calls out `attest` on `kubernetes.io/service-account-identity` as a privileged permission, equivalent to the ability to impersonate service accounts.
- **Signer CA key compromise.** An attacker who holds the CA key can mint certificates for any service account.
  - **Mitigation:** the authenticator also requires the referenced pod and service account to exist with matching UIDs. A forged certificate must therefore name a live pod of the target service account, as a stolen pod-bound token must.
  - **Mitigation:** certificates last at most 24 hours, and the CA can be rotated without downtime (see [CA Rotation](#ca-rotation)).
- **Requesting certificates for another workload.** Any principal with `create` on `podcertificaterequests` in a namespace can request a certificate for any service account that a pod in that namespace uses, by naming that pod in the request.
  - **Mitigation:** by default, only nodes can create PodCertificateRequests, and NodeRestriction limits each node to pods bound to it, with identity fields that match those pods.
  - **Mitigation:** documentation calls out `create` on `podcertificaterequests` as a privileged permission, equivalent to acting as the service accounts of the namespace's pods.
- **Sharing a CA with `--client-ca-file`.** If an operator configures the same CA for `--client-ca-file` and this signer, any certificate that CA issues with a non-empty `Subject` (for example, through a signer bug) would be accepted by the generic certificate authenticator, which maps `CommonName` and `Organization` to a user and groups.
  - **Mitigation:** the signer never sets a `Subject`.
  - **Mitigation:** kube-apiserver keeps the two trust sources isolated, and warns and exposes a metric if they overlap (see [Isolation from the Client CA](#isolation-from-the-client-ca)).
  - **Mitigation:** documentation requires a dedicated CA.
- **Theft of a pod's private key.** An attacker who reads the key from the pod's volume can use the certificate until the pod is deleted or the certificate expires, the same exposure as a stolen token file. This matters more for workloads that run untrusted code, such as AI agents that call tools.
  - **Mitigation:** unlike a token, the key is never sent over the network, so it cannot leak through relying parties, proxies, or logs.
  - **Future work:** keeping the private key out of the pod would remove this exposure, for example by having kubelet or a node agent hold the key and sign on the pod's behalf. That changes how PodCertificateRequest delivers keys for every signer, so it is out of scope here. Nothing in this KEP's certificate profile or authenticator depends on where the key is stored.
- **Trust-domain collisions.** Two clusters with the same trust domain produce indistinguishable SPIFFE IDs.
  - **Mitigation:** documentation requires unique trust domains for federation.
  - **Mitigation:** kube-apiserver, `CertificateReview`, and kubelet never authenticate peer trust domains.
- **Clients that select certificates by acceptable CA.** Clients such as Go's `crypto/tls` only send a client certificate whose issuer appears in the server's list of acceptable CAs.
  - **Mitigation:** kube-apiserver and kubelet add the service account trust anchors to their advertised lists (see [TLS Handshake](#tls-handshake) and [Trust Anchors and TLS Handshake](#trust-anchors-and-tls-handshake)).
- **Reviewing a certificate without proof of possession.** A server that accepts a certificate from a request header or body, without a TLS handshake, could be fooled by anyone who has a copy of the certificate.
  - **Mitigation:** the `CertificateReview` API documentation, and the documentation of the client-side authenticator in `k8s.io/apiserver`, require reviewing only certificates presented in a completed TLS handshake.
  - **Mitigation:** the built-in kubelet authenticator only reviews the certificate chain from its own handshake.
- **Cached results delay revocation in kubelet.** kubelet caches review results, so the certificate of a deleted pod can keep working against kubelet until the cached result expires.
  - **Mitigation:** the default cache TTL is 2 minutes, the same as kubelet's default cache for `TokenReview` results, and a result is never cached past the certificate's `notAfter`.
- **Review load on kube-apiserver.** Every kubelet sends a review for each certificate it has not cached.
  - **Mitigation:** kubelet verifies the chain locally first, so untrusted certificates never reach kube-apiserver.
  - **Mitigation:** results are cached, and the load matches the `TokenReview` load that token-authenticated clients of kubelet already cause (see [Scalability](#scalability)).
  - **Mitigation:** `CertificateReview` requests are subject to API Priority and Fairness, like `TokenReview` requests.
- **A new way to authenticate to kubelet.**
  - **Mitigation:** it is off unless the feature gate and the kubelet configuration both enable it.
  - **Mitigation:** kubelet accepts only certificates from the local trust domain, and authorizes the resulting user with `SubjectAccessReview`, exactly as it does for tokens.

## Design Details

### Overview

```mermaid
sequenceDiagram
    participant KCM as kube-controller-manager
    participant API as kube-apiserver
    participant Kubelet
    participant Pod
    KCM->>API: Publish ClusterTrustBundle (signerName kubernetes.io/service-account-identity, trust-domain labels)
    Kubelet->>API: Create PodCertificateRequest (signerName kubernetes.io/service-account-identity)
    KCM->>API: Issue SPIFFE X.509-SVID with PodIdentity extension (status update)
    Kubelet->>Pod: Project private key and certificate chain
    Pod->>API: TLS with service account certificate
    API->>API: Verify against trust bundle, parse SPIFFE ID and PodIdentity, check live pod and service account
```

### Certificate Profile

Every certificate issued for `kubernetes.io/service-account-identity` has the following profile. Third-party implementations of the signer must issue the same profile so that kube-apiserver and relying parties can authenticate their certificates.

| Field | Value |
| :---- | :---- |
| Version | X.509 v3. |
| Serial number | At least 128 bits of randomness. |
| Subject | Empty. Pod information is carried in the `PodIdentity` extension, never in `CommonName` or `Organization`. |
| Subject Alternative Name | Exactly one URI: `spiffe://<trust-domain>/serviceaccount/<namespace>/<name>`. No DNS, IP, or email SANs. Marked critical, as RFC 5280 requires when the Subject is empty. |
| Key Usage | `digitalSignature`, plus `keyEncipherment` for RSA keys. Marked critical. |
| Extended Key Usage | `serverAuth` and `clientAuth`, as the X.509-SVID specification requires when the extension is present. |
| Basic Constraints | `CA:FALSE`. Marked critical. |
| Subject Key Identifier and Authority Key Identifier | Present. |
| `PodIdentity` extension | Present. Non-critical. See [The PodIdentity Extension](#the-podidentity-extension). |
| Validity | `notBefore` is backdated by 2 minutes for clock skew, and truncated to whole seconds so that the PodCertificateRequest status times equal the certificate's. The lifetime is `min(spec.maxExpirationSeconds, 86400)` seconds, so certificates never last longer than 24 hours, as the PodCertificateRequest API requires for `kubernetes.io` signers. |

The trust domain is lowercase, as the SPIFFE ID specification requires. The namespace and service account name are the validated Kubernetes object names, so the path needs no escaping.

`serverAuth` is included because SPIFFE peers use the same SVID in either TLS role. This does not let a service account certificate impersonate a Service: standard TLS clients check the server certificate's DNS names, and these certificates have none.

### The PodIdentity Extension

The `PodIdentity` extension binds a certificate to one pod instance, in the same way that a pod-bound service account token's private claims bind the token. Without it, every replica of a Deployment would hold an indistinguishable identity, and certificates could not be invalidated when their pod is deleted.

- **OID:** `1.3.6.1.4.1.57683.3`, the next suffix under the CNCF Private Enterprise Number allocated to Kubernetes. It is registered next to the existing user UID suffix (`1.3.6.1.4.1.57683.2`) in `k8s.io/apimachinery/pkg/apis/asn1`.
- **Criticality:** non-critical, so generic SPIFFE verifiers ignore it.
- **Encoding:** the extension value is a DER-encoded `UTF8String` that contains a JSON object with the following fields. All fields are required.

| JSON field | Source |
| :---- | :---- |
| `namespace` | The pod's namespace. Must equal the namespace in the SPIFFE ID. |
| `serviceAccountName` | `spec.serviceAccountName` of the PodCertificateRequest. Must equal the name in the SPIFFE ID. |
| `serviceAccountUID` | `spec.serviceAccountUID`. |
| `podName` | `spec.podName`. |
| `podUID` | `spec.podUID`. |
| `nodeName` | `spec.nodeName`. |
| `nodeUID` | `spec.nodeUID`. |

For example:

```json
{"namespace":"shop","serviceAccountName":"checkout","serviceAccountUID":"6f0e…","podName":"checkout-7d9c8-x2k4q","podUID":"0b5a…","nodeName":"node-17","nodeUID":"3c1d…"}
```

Readers must ignore unknown JSON fields, so that fields can be added later without breaking existing relying parties.

### Shared Profile Library

The certificate profile is implemented once, in `k8s.io/apiserver/pkg/authentication/serviceaccount/certificate`, so that every component encodes and parses it the same way:

- the signer name and the ClusterTrustBundle label keys;
- trust domain validation;
- building and strictly parsing SPIFFE IDs;
- encoding and strictly parsing the `PodIdentity` extension. Field names are case-sensitive, duplicate fields are rejected, and unknown fields are ignored.

The built-in signer, kube-apiserver, kubelet, and third-party implementations of the signer all use this library.

### Signer in kube-controller-manager

#### Configuration

The signer is enabled by the `ServiceAccountCertificateSigner` feature gate. It is configured with the following new kube-controller-manager flags:

| Flag | Description |
| :---- | :---- |
| `--service-account-spiffe-trust-domain` | The SPIFFE trust domain for issued certificates. Defaults to `cluster.local`. It must be a valid label value, because it is published in ClusterTrustBundle labels. |
| `--service-account-certificate-signing-cert` | A PEM file with the signing CA certificate. If the file contains several certificates, the first one is used. Each issued chain consists of the leaf certificate followed by this certificate. |
| `--service-account-certificate-signing-key` | A PEM file with the signing CA's private key. Must be a different file from the certificate. |
| `--service-account-certificate-trust-bundle` | A PEM file with the trust anchors to publish. Setting a bundle that also contains a new root lets operators stage that root before switching to it. |

The three files must be set together, as for the `kubernetes.io/service-serving` signer. If none is set, the signer controller does not start.

The flag names avoid `--service-account-signing-key-file`, which kube-apiserver already uses for the service account token signing key. The files are reloaded when they change, as the CSR signing controllers' files are, so CA rotation does not need a restart.

#### Issuance

One kube-controller-manager controller, `serviceaccount-certificate-signer-controller`, runs both the signer and the trust anchor publisher, like the `kubernetes.io/service-serving` signer's controller. The signer reuses the generic PodCertificateRequest signing controller from [KEP-6283](https://kep.k8s.io/6283), which watches PodCertificateRequests with `spec.signerName=kubernetes.io/service-account-identity`, checks that the requesting pod exists with the UID the request names, signs, and updates the status. For each unissued request, the service account signer then does the following, in order:

1. **Malformed stub request:** if `spec.stubPKCS10Request` can't be parsed, it sets `Denied` with reason `InvalidStubPKCS10Request`.
2. **Unsupported key type:** if the public key uses a key type the signer does not support, it sets `Denied` with reason `UnsupportedKeyType`, and suggests supported key types in the message. The built-in signer supports every key type that kube-apiserver accepts for PodCertificateRequests: RSA, ECDSA, Ed25519, and ML-DSA. kube-apiserver only accepts ML-DSA keys when the `PodCertificateMLDSA` feature gate is enabled.
3. **Non-empty stub request:** if the stub request has a subject or extensions, it sets `Denied` with reason `InvalidStubPKCS10Request`. kubelet always sends an empty stub request, and the PodCertificateRequest API asks the signers that Kubernetes ships to deny requests that aren't empty, so that the field can carry meaning in the future.
4. **Unrecognized annotations:** if `spec.unverifiedUserAnnotations` is not empty, it sets `Denied` with reason `InvalidUnverifiedUserAnnotations`. This signer defines no annotations.
5. **Stale bindings:** it checks the service account in its informer cache, and confirms with a live read when the cache doesn't have it or has a different UID.
   - If the service account exists with a different UID, it was deleted and recreated, so the request can never succeed: the signer sets `Denied` with reason `ServiceAccountUIDMismatch`.
   - If the service account doesn't exist, the request is retried with backoff. Right after a service account is created, the cache may simply not have it yet. The PodCertificateRequest cleaner deletes requests that stay unissued.
   - The generic controller retries requests whose pod is missing or has a different UID, for the same reason. Such requests are garbage-collected with their pod.
6. **Issuance:** otherwise it issues a certificate with the profile above and sets `status.certificateChain`, `notBefore`, `notAfter`, and `beginRefreshAt`.

**Refresh time.** `beginRefreshAt` is set to 60% of the lifetime after `notBefore`, as the generic controller does for every signer. This satisfies the API's requirement of being at least 10 minutes after `notBefore` and at least 10 minutes before `notAfter`, because certificates last at least an hour.

**Request validation.** The signer relies on kube-apiserver's PodCertificateRequest validation and admission ([KEP-4317](https://kep.k8s.io/4317)). That validation verifies the PKCS#10 signature, and the node authorizer and NodeRestriction ensure that a kubelet can only request certificates for pods bound to its node, with identity fields that match those pods.

#### RBAC

The bootstrap policy adds a controller role, `system:controller:serviceaccount-certificate-signer-controller`, when the feature gate is enabled. Following kube-controller-manager's naming rules, the role and the controller's service account are named after the controller. The role has these permissions:

- `get` on `serviceaccounts`, for the live read;
- `get`, `list`, and `watch` on `podcertificaterequests`, and `update` on `podcertificaterequests/status`;
- `sign` and `attest` on `signers` named `kubernetes.io/service-account-identity`;
- `create`, `update`, `delete`, `list`, and `watch` on `clustertrustbundles`;
- events.

The controller reads pods and service accounts through kube-controller-manager's shared informers, which use kube-controller-manager's own identity, so the role needs no `list` or `watch` on them. Otherwise it mirrors the role of the `kubernetes.io/service-serving` signer from [KEP-6283](https://kep.k8s.io/6283).

#### CA Rotation

Operators rotate the signing CA without downtime:

1. **Stage the new root.** Add the new root to `--service-account-certificate-trust-bundle`. The publisher updates the ClusterTrustBundle, and kube-apiserver and projected trust bundles pick it up.
2. **Switch signing.** Once the bundle has propagated, switch `--service-account-certificate-signing-cert` and `--service-account-certificate-signing-key` to the new CA. New certificates chain to the new root, and existing certificates still verify against the old root.
3. **Remove the old root.** After the maximum certificate lifetime (24 hours) plus propagation time has passed, remove the old root from the trust bundle.

### Trust Anchor Distribution

The publisher, part of the same controller, maintains one ClusterTrustBundle that contains the configured trust anchors, and replaces it when the trust anchors change:

```yaml
apiVersion: certificates.k8s.io/v1
kind: ClusterTrustBundle
metadata:
  # Signer-linked bundle names must start with the signer name, with "/" replaced by ":".
  name: kubernetes.io:service-account-identity:<hash-of-trust-anchors>
  labels:
    certificates.k8s.io/workload-trust-domain: cluster-a.example.com
    certificates.k8s.io/peer-trust-domain: cluster-a.example.com
spec:
  signerName: kubernetes.io/service-account-identity
  trustBundle: |
    -----BEGIN CERTIFICATE-----
    ...
    -----END CERTIFICATE-----
```

The labels follow the ideas in the [SPIFFE Filesystem Delivery](https://github.com/spiffe/spiffe/pull/376) proposal:

- **`certificates.k8s.io/workload-trust-domain`:** the trust domain of the workloads that should consume the bundle.
- **`certificates.k8s.io/peer-trust-domain`:** the trust domain whose certificates the bundle validates. The bundle for the cluster's own certificates has both labels set to the local trust domain.

**Ownership.** The publisher only creates, updates, and deletes the signer's bundles that carry both of its labels, that is, bundles whose two trust-domain labels both name the local trust domain. Additional trust anchors for the local trust domain therefore belong in the `--service-account-certificate-trust-bundle` file, not in a separate bundle. The publisher leaves every other bundle for the signer alone, such as the bundles that operators create for peer trust domains (see [Federation](#federation)). One consequence: if an operator changes the trust domain, the bundle with the old labels stays until the operator deletes it.

Pods consume the bundles with a ClusterTrustBundle projection. For example, a pod that both presents and verifies service account certificates mounts:

```yaml
volumes:
- name: workload-identity
  projected:
    sources:
    - podCertificate:
        signerName: kubernetes.io/service-account-identity
        keyType: ECDSAP256
        credentialBundlePath: credentials.pem
    - clusterTrustBundle:
        signerName: kubernetes.io/service-account-identity
        labelSelector:
          matchLabels:
            certificates.k8s.io/workload-trust-domain: cluster-a.example.com
        path: trust-bundle.pem
```

#### Federation

To trust certificates from a peer cluster, an operator or a multi-cluster controller creates an additional ClusterTrustBundle in the local cluster:

- `spec.signerName`: `kubernetes.io/service-account-identity`.
- `certificates.k8s.io/workload-trust-domain`: the local trust domain.
- `certificates.k8s.io/peer-trust-domain`: the peer's trust domain.
- The bundle content: the peer's trust anchors.

Creating it requires `attest` on `kubernetes.io/service-account-identity`. Pods that select bundles by `certificates.k8s.io/workload-trust-domain` then receive both their own roots and their peers' roots.

kube-apiserver ignores federated bundles. It only loads bundles whose `peer-trust-domain` is the local trust domain (see [Trust Source](#trust-source)).

### Authentication to kube-apiserver

#### Authenticator Configuration

The authenticator is enabled by the `ServiceAccountCertificateAuthentication` feature gate. It uses one new kube-apiserver flag, `--service-account-spiffe-trust-domain` (default `cluster.local`), which must match kube-controller-manager's.

#### Trust Source

kube-apiserver watches ClusterTrustBundles that match all of the following:

- `spec.signerName=kubernetes.io/service-account-identity`;
- `certificates.k8s.io/workload-trust-domain=<local trust domain>`;
- `certificates.k8s.io/peer-trust-domain=<local trust domain>`.

A new dynamic CA content provider builds a certificate pool from the union of their certificates. The pool is used only by the service account certificate authenticator and for the acceptable-CA advertisement described below.

Because trust comes from the ClusterTrustBundle API rather than from a file, kube-apiserver does not depend on which component signs the certificates. It works with the built-in signer or a third-party signer, and picks up CA rotations without a restart.

**Mismatch detection.** kube-apiserver also watches the signer's other bundles. A bundle whose two labels are equal but name another trust domain is what the built-in publisher creates when kube-controller-manager uses a different `--service-account-spiffe-trust-domain`. kube-apiserver doesn't trust such bundles, but logs a message that names them when they appear or when the set of them changes. Bundles whose two labels differ, such as [federation](#federation) bundles, are expected and not reported.

#### TLS Handshake

When the authenticator is enabled, kube-apiserver makes two changes to its serving TLS configuration:

1. **Request client certificates.** It always requests client certificates (`tls.RequestClientCert`), even if `--client-ca-file` is not set. Verification still happens in the authenticators, not in the handshake, so clients without certificates are unaffected.
2. **Advertise the service account roots.** It adds the subjects of the service account trust anchors to the certificate authorities it advertises in the TLS `CertificateRequest` (`tls.Config.ClientCAs`), alongside the `--client-ca-file` CAs.

The second change is required because clients such as Go's `crypto/tls` only send a client certificate whose issuer appears in that list. The advertisement is a hint for client certificate selection. It does not make the generic certificate authenticator trust these CAs.

#### Authentication Algorithm

The authenticator is a new request authenticator, added to the authenticator chain after the front-proxy authenticator and directly before the existing `--client-ca-file` authenticator. Running it before `--client-ca-file` keeps valid short-lived service account certificates out of `apiserver_client_certificate_expiration_seconds`, which the generic certificate authenticator records before verifying the chain, so they don't trigger client-certificate expiry alerts such as `KubeClientCertificateExpiration`. It also ensures that a valid service account certificate is always handled as a service account even if a CA is accidentally shared (certificates without a SPIFFE ID in the local trust domain, and any that fail validation, still continue to `--client-ca-file`, so a dedicated CA is still required).

**Selection.** It acts only on requests whose leaf client certificate has a URI SAN with the `spiffe` scheme and the local trust domain. It ignores all other requests, so they continue to other authenticators. If the URI SAN names another trust domain, it still ignores the request, but logs both trust domains at level 4 and counts the request with `result="other_trust_domain"`, so that a trust domain mismatch doesn't fail silently (see [Troubleshooting](#troubleshooting)).

**Validation.** For selected certificates, it does the following, and stops at the first check that fails:

1. **Chain:** verify the chain against the trust source pool, using the intermediates the client presented, with the `clientAuth` extended key usage, at the current time.
2. **SPIFFE ID:** require exactly one URI SAN, whose path is `/serviceaccount/<namespace>/<name>` with a valid namespace name and service account name.
3. **PodIdentity extension:** parse the extension. Require its `namespace` and `serviceAccountName` to equal the SPIFFE ID's.
4. **Live objects:** validate the service account and pod with the same rules, and the same informer-backed `ServiceAccountTokenGetter`, that kube-apiserver uses for pod-bound service account tokens:
   - the service account exists, its UID equals `serviceAccountUID`, and it has not been deleted;
   - the pod exists, its UID equals `podUID`, and it has not been deleted;
   - the pod's `spec.nodeName` equals the certificate's `nodeName`.

   As with pod-bound tokens, the node itself is not looked up, and the node name and UID are passed through to the user info. The node name is compared with the pod because a token is minted by kube-apiserver from its own lookups, while a certificate comes from a signer that operators may replace. The pod is already fetched, so the comparison adds no lookup.

**Failures.** When a check fails, the authenticator returns an error, as other kube-apiserver authenticators do. kube-apiserver then tries its remaining authenticators, as it does today when a `--client-ca-file` certificate fails to verify. If the request also carries a valid bearer token, the token authenticates it, and the failed certificate grants nothing. If no authenticator succeeds, kube-apiserver rejects the request with `401 Unauthorized`; a request with a failed certificate is never treated as anonymous. Failures are counted in `apiserver_authentication_serviceaccount_certificate_attempts_total` by reason, so they stay visible even when another credential authenticates the request.

Because of step 4, deleting the pod or recreating the service account revokes the certificate immediately, without CRLs or OCSP.

The same algorithm also answers `CertificateReview` requests (see [CertificateReview API](#certificatereview-api)).

#### User Info

A successfully authenticated certificate produces the same user info as a pod-bound service account token:

| Field | Value |
| :---- | :---- |
| Username | `system:serviceaccount:<namespace>:<name>` |
| UID | The service account UID. |
| Groups | `system:serviceaccounts`, `system:serviceaccounts:<namespace>`, and `system:authenticated`. |
| Extra `authentication.kubernetes.io/pod-name` and `authentication.kubernetes.io/pod-uid` | From the `PodIdentity` extension. |
| Extra `authentication.kubernetes.io/node-name` and `authentication.kubernetes.io/node-uid` | From the `PodIdentity` extension. |
| Extra `authentication.kubernetes.io/credential-id` | `X509SHA256=<hex SHA-256 fingerprint of the leaf>`, the same format the existing certificate authenticator uses, so audit logs can correlate requests. |

Authorization, admission, and audit treat the request exactly as they treat a request made with a pod-bound token.

The username comes directly from the SPIFFE ID path. For example, a certificate with the SPIFFE ID `spiffe://cluster-a.example.com/serviceaccount/shop/checkout` authenticates as `system:serviceaccount:shop:checkout`, in the groups `system:serviceaccounts` and `system:serviceaccounts:shop`.

RBAC matches a `ServiceAccount` subject against exactly that username, and a `Group` subject against the groups. A binding such as the following therefore grants the same permissions whether the `checkout` service account authenticates with a token or with a certificate:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: checkout-reads-inventory
  namespace: shop
subjects:
- kind: ServiceAccount
  name: checkout
  namespace: shop
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: inventory-reader
```

#### Isolation from the Client CA

The two certificate authenticators never share trust:

- **No cross-trust.** The `--client-ca-file` authenticator verifies only against `--client-ca-file`, so it never sees the service account trust anchors. The service account authenticator verifies only against the trust source pool, so a certificate issued by the client CA can never be authenticated as a service account.
- **Overlap warning.** If any certificate in the service account trust source also appears in `--client-ca-file`, kube-apiserver logs a warning and reports it in the `apiserver_authentication_serviceaccount_certificate_client_ca_overlap` gauge. Operators must use a dedicated CA for this signer.

### client-go Support

client-go can authenticate with the pod's certificate instead of its service account token. A workload opts in with environment variables:

| Environment variable | Purpose | Needed |
| :---- | :---- | :---- |
| `KUBE_FEATURE_ClientsAllowServiceAccountCertificates=true` | Enables the client-go feature gate `ClientsAllowServiceAccountCertificates`, which is alpha and off by default. client-go is a library without command-line flags, so it reads its feature gates from environment variables named `KUBE_FEATURE_<gate name>`. | Only while the gate is off by default. |
| `K8S_SPIFFE_CREDENTIALS_BUNDLE=<path>` | Names the credential bundle: the file at the projection's `credentialBundlePath`, which holds the private key followed by the certificate chain. This is the recommended form. | Either this variable, or the next two. |
| `K8S_SPIFFE_KEY=<path>` and `K8S_SPIFFE_CERTIFICATE_CHAIN=<path>` | Name separate key and certificate chain files: the files at the projection's `keyPath` and `certificateChainPath`. | Both together. Ignored if `K8S_SPIFFE_CREDENTIALS_BUNDLE` is set. |

For example, a container that mounts the `workload-identity` volume from [Trust Anchor Distribution](#trust-anchor-distribution) sets:

```yaml
containers:
- name: controller
  image: registry.example/controller:v1
  env:
  - name: KUBE_FEATURE_ClientsAllowServiceAccountCertificates  # only while the gate is alpha
    value: "true"
  - name: K8S_SPIFFE_CREDENTIALS_BUNDLE
    value: /var/run/workload-identity/credentials.pem
  volumeMounts:
  - name: workload-identity
    mountPath: /var/run/workload-identity
    readOnly: true
```

- **Opt-in.** When the gate is enabled and the credential variables are set, `rest.InClusterConfig()` uses those files as its client certificate. If no credential variable is set, client-go uses the service account token as before. The gate only allows certificate authentication, and the variables opt a workload in, so turning the gate on by default in beta doesn't change workloads that don't set them. If `K8S_SPIFFE_CREDENTIALS_BUNDLE` is set, client-go uses it and ignores `K8S_SPIFFE_KEY` and `K8S_SPIFFE_CERTIFICATE_CHAIN`, because the bundle is always read consistently. `rest.InClusterConfig()` returns an error, instead of falling back to the token, if the files are missing or malformed, if the key doesn't match the certificate, or if only one of `K8S_SPIFFE_KEY` and `K8S_SPIFFE_CERTIFICATE_CHAIN` is set without the bundle variable.
- **Rotation.** client-go uses its existing file-based client certificate rotation, which reloads the files and rotates connections when the certificate changes. Reading the key and chain from a single file means client-go never pairs a new key with an old certificate during rotation. With separate files, the two reads can fall on either side of a rotation. client-go detects that the key doesn't match the certificate and reads both files again; kubelet replaces them together, so the second read is consistent.
- **No token.** When this mode is used, client-go does not send the service account token.
- **Server trust is unchanged.** client-go still verifies kube-apiserver with the CA bundle at the standard in-cluster path. Pods that disable token automounting must project a kube-apiserver trust bundle at that path themselves, for example the `kubernetes.io/kube-apiserver-serving` ClusterTrustBundle or the `kube-root-ca.crt` ConfigMap.

In alpha, the variables name the files that a `podCertificate` projection writes. The draft [SPIFFE Filesystem Delivery](https://github.com/spiffe/spiffe/pull/376) specification instead delivers credentials and trust anchors in a directory. Before beta, client-go will follow that layout if the specification is final, or this KEP will explain why not (see [Beta](#beta)). Client libraries only need the credentials from it, not the trust anchors.

### CertificateReview API

`CertificateReview` lets a server that receives a service account certificate ask kube-apiserver to authenticate it. It plays the same role for certificates that `TokenReview` plays for tokens.

#### API

`CertificateReview` is added to `authentication.k8s.io/v1alpha1`. Like `TokenReview`, it is a create-only virtual resource: kube-apiserver evaluates the review, returns the result in the response, and stores nothing.

```go
// CertificateReview attempts to authenticate a service account certificate
// chain. kube-apiserver evaluates the review and doesn't store it.
type CertificateReview struct {
	metav1.TypeMeta `json:",inline"`
	// +optional
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// spec holds the certificate chain to authenticate.
	Spec CertificateReviewSpec `json:"spec"`

	// status is filled in by kube-apiserver, and tells whether the
	// certificate chain was authenticated.
	// +optional
	Status CertificateReviewStatus `json:"status,omitempty"`
}

// CertificateReviewSpec holds the certificate chain to authenticate.
type CertificateReviewSpec struct {
	// certificateChain is the PEM-encoded chain that the client presented in
	// a TLS handshake: the leaf certificate first, followed by any
	// intermediate certificates.
	//
	// The caller must have verified that the client holds the leaf
	// certificate's private key, for example by completing the TLS handshake.
	// CertificateReview doesn't check possession, because certificates are
	// not secret.
	// +required
	CertificateChain string `json:"certificateChain"`
}

// CertificateReviewStatus is the result of a CertificateReview.
type CertificateReviewStatus struct {
	// authenticated is true if the certificate chain was authenticated.
	// +optional
	Authenticated bool `json:"authenticated,omitempty"`

	// user is the user that the certificate chain authenticates as.
	// +optional
	User authenticationv1.UserInfo `json:"user,omitempty"`

	// error explains why the certificate chain was not authenticated.
	// +optional
	Error string `json:"error,omitempty"`
}
```

`spec.certificateChain` is required, is at most 64 KiB, and must contain between 1 and 10 PEM blocks, all of type `CERTIFICATE`.

For example, a review of a metrics agent's certificate returns:

```yaml
apiVersion: authentication.k8s.io/v1alpha1
kind: CertificateReview
spec:
  certificateChain: |
    -----BEGIN CERTIFICATE-----
    ...
    -----END CERTIFICATE-----
status:
  authenticated: true
  user:
    username: system:serviceaccount:monitoring:metrics-agent
    uid: 7b0c…
    groups:
    - system:serviceaccounts
    - system:serviceaccounts:monitoring
    - system:authenticated
    extra:
      authentication.kubernetes.io/pod-name: ["metrics-agent-6d8f7-abcde"]
      authentication.kubernetes.io/pod-uid: ["9a1e…"]
      authentication.kubernetes.io/node-name: ["node-42"]
      authentication.kubernetes.io/node-uid: ["2f3b…"]
      authentication.kubernetes.io/credential-id: ["X509SHA256=…"]
```

#### Review Semantics

kube-apiserver authenticates the chain with the same algorithm, trust source, and live-object checks as the request authenticator (see [Authentication Algorithm](#authentication-algorithm)). The only difference is where the chain comes from: the request body instead of the TLS connection.

- **Selection:** if the leaf is not a service account certificate of the local trust domain, the review returns `authenticated: false`, and `error` states that the certificate is not a service account certificate of this cluster's trust domain. Callers can then tell an unsupported certificate apart from a failed check.
- **Success:** `authenticated` is `true`, and `user` is the same [User Info](#user-info) that the request authenticator produces, including the pod and node extras and the credential ID.
- **Failure:** `authenticated` is `false`, and `error` names the check that failed, for example an untrusted chain, an expired certificate, or a deleted pod.
- **No caching in kube-apiserver:** every review checks the live objects again. Callers may cache results, as kubelet does.

#### Authorization and Enablement

- **Permission:** creating a review requires `create` on `certificatereviews` in `authentication.k8s.io`.
- **Default roles:** when the `CertificateReview` feature gate is enabled, the bootstrap RBAC policy grants that permission to:
  - `system:auth-delegator`, next to `create` on `tokenreviews`, for servers that use delegated authentication;
  - `system:node`, for kubelet.
- **Enablement:** kube-apiserver serves the API when the `CertificateReview` feature gate is enabled and `--runtime-config=authentication.k8s.io/v1alpha1=true` is set, as alpha APIs require. The `CertificateReview` gate depends on `ServiceAccountCertificateAuthentication`, because reviews use the same trust source and checks as request authentication.
- **Audit:** unlike a `TokenReview`, a `CertificateReview` request contains no secret, so audit policies may log its request body.

#### Extensibility

In this KEP, `CertificateReview` only reviews service account certificates. Reviewing every certificate type that kube-apiserver accepts would make its rules much harder to define (see [Alternatives](#alternatives)), but other types may be added later. The API follows these rules, so that types can be added without breaking existing callers:

1. **Generic API.** The name, `CertificateReview`, is not specific to service accounts. The request carries only a certificate chain, and the response carries the standard user info. Service account details, such as the pod name, appear only in the user's extras.
2. **A fixed default.** A request that doesn't ask for other certificate types is checked only as a service account certificate, in this version and in every later version. Existing callers, such as kubelet, therefore never start accepting a new kind of identity when kube-apiserver is upgraded.
3. **New types only on request.** A later version may add an optional field, for example `spec.certificateTypes`, in which a caller lists the certificate types it accepts.
4. **The matched type in the response.** When a second type is added, the response gains an optional field that names the type that authenticated the chain, so that callers can apply different rules to different types.

This stays safe across version skew. A kube-apiserver that doesn't know the new request field ignores it and checks the chain only as a service account certificate, so a certificate of a new type is not authenticated. A caller that doesn't set the field never receives a new type. The fields are not added in alpha, because each would have only one possible value.

### Authentication to kubelet

kubelet accepts service account certificates on its API, and authenticates them through `CertificateReview`, in the same way that it authenticates tokens through `TokenReview`.

```mermaid
sequenceDiagram
    participant Client as Client pod
    participant Kubelet
    participant API as kube-apiserver
    Client->>Kubelet: TLS handshake with the service account certificate
    Kubelet->>Kubelet: Verify the chain against the service account trust anchors
    Kubelet->>API: Create a CertificateReview with the presented chain
    API->>API: Check the chain, SPIFFE ID, PodIdentity, and the live pod and service account
    API-->>Kubelet: Authenticated as the service account
    Kubelet->>API: SubjectAccessReview for the user, as for tokens
    API-->>Kubelet: Allowed
    Kubelet-->>Client: Response
```

#### kubelet Configuration

kubelet authentication is enabled by the `KubeletServiceAccountCertificateAuthentication` feature gate on kubelet, and by new fields in the kubelet configuration file, next to the existing `x509`, `webhook`, and `anonymous` authentication settings:

```yaml
apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
authentication:
  serviceAccountCertificate:
    enabled: true
    # Must match kube-apiserver's --service-account-spiffe-trust-domain.
    trustDomain: cluster-a.example.com
    cacheTTL: 2m
```

| Field | Description |
| :---- | :---- |
| `enabled` | Enables service account certificate authentication. Defaults to `false`. Requires a kube-apiserver that serves `CertificateReview`. |
| `trustDomain` | The cluster's SPIFFE trust domain. Must match kube-apiserver's `--service-account-spiffe-trust-domain`. Defaults to `cluster.local`. |
| `cacheTTL` | How long kubelet caches review results. Defaults to `2m`, like `authentication.webhook.cacheTTL`. |

Unlike kube-controller-manager and kube-apiserver, which take the trust domain from the `--service-account-spiffe-trust-domain` flag, kubelet takes these settings from its configuration file, because new kubelet settings are added there rather than as command-line flags.

#### Trust Anchors and TLS Handshake

- **Trust anchors:** kubelet watches ClusterTrustBundles with the same selection as kube-apiserver: signer name `kubernetes.io/service-account-identity`, with both trust-domain labels equal to the local trust domain. Nodes can already read ClusterTrustBundles, because kubelet needs them for `clusterTrustBundle` projections.
- **TLS handshake:** kubelet requests client certificates, and adds the subjects of these trust anchors to the acceptable CAs that it advertises, alongside `authentication.x509.clientCAFile`. It does so even when `clientCAFile` is not set, and it always uses its dynamically reloaded client CA configuration, even when the `ReloadKubeletClientCAFile` feature gate is disabled, because the trust anchors change whenever the ClusterTrustBundles do. As in kube-apiserver, the advertisement only helps clients choose a certificate. It does not make the `clientCAFile` authenticator trust these CAs.

#### kubelet Authentication Algorithm

A new authenticator is added to kubelet's authenticator chain, after the front-proxy authenticator and directly before the `clientCAFile` authenticator, for the same reason as in kube-apiserver (so valid short-lived service account certificates aren't recorded in the client certificate expiration histogram):

1. **Selection:** it acts only on requests whose leaf client certificate has a `spiffe` URI SAN in the local trust domain, and ignores all other requests.
2. **Local check:** it verifies the chain against the trust anchors, with the `clientAuth` extended key usage. It rejects untrusted certificates without calling kube-apiserver.
3. **Review:** it sends the chain that the client presented to `CertificateReview`, and uses the returned user.
4. **Cache:** it caches the result, keyed by the SHA-256 hash of the presented chain, for `cacheTTL`, and never past the leaf certificate's `notAfter`.

kubelet then authorizes the user with `SubjectAccessReview`, exactly as it does for a token. The user's extras, such as the pod name, are part of the `SubjectAccessReview`.

If kube-apiserver can't be reached, or doesn't serve `CertificateReview`, kubelet rejects certificate-authenticated requests whose results aren't cached. Other authentication methods keep working.

The authenticator is implemented in `k8s.io/apiserver`, next to the `TokenReview` client used for delegated authentication, and kubelet adds it to its delegating authenticator.

#### Why kubelet Uses CertificateReview

kubelet could verify the certificate chain by itself, but it can't do the live checks that make a certificate stop working when its pod is deleted:

- The node authorizer only lets a kubelet read the pods that run on its own node, and the service accounts that those pods use.
- The client, such as a metrics collector, usually runs on another node.

kubelet therefore asks kube-apiserver, which can see every pod, in the same way that it uses `TokenReview` for tokens.

### Relationship to Other Signers

- **`kubernetes.io/service-serving` ([KEP-6283](https://kep.k8s.io/6283))** issues `serverAuth`-only certificates with DNS SANs and no URI SANs. Its certificates can never pass the service account authenticator, which requires `clientAuth`, a SPIFFE URI in the local trust domain, and a `PodIdentity` extension. A platform may therefore back both signers with the same CA, if it publishes that CA in both signers' ClusterTrustBundles. Separate CAs remain the simplest operational choice.
- **`kubernetes.io/kube-apiserver-client-pod`** is the reserved, unimplemented name discussed in [Notes/Constraints/Caveats](#notesconstraintscaveats-optional).
- **The CSR signers (`kubernetes.io/kube-apiserver-client`, `kubernetes.io/kube-apiserver-client-kubelet`)** use `--client-ca-file` trust and are unaffected.

### Test Plan

[x] I/we understand the owners of the involved components may require updates to
existing tests to make this code solid enough prior to committing the changes necessary
to implement this enhancement.

#### Prerequisite testing updates

None.

#### Unit tests

Coverage will be recorded when the implementation PRs are opened.

- `k8s.io/kubernetes/pkg/controller/certificates/serviceaccountsigner` (new): certificate profile, lifetime capping, deny paths (including unsupported key types) and retry paths, and an end-to-end run of the generic signing controller.
- `k8s.io/kubernetes/pkg/controller/certificates/clustertrustbundlepublisher`: bundle naming, labels, ownership of labeled bundles, and updates on trust bundle changes.
- `k8s.io/apiserver/pkg/authentication/serviceaccount/certificate` (new): trust domain validation, SPIFFE ID building and strict parsing, trust domain extraction, and `PodIdentity` encoding and strict parsing.
- `k8s.io/kubernetes/cmd/kube-controller-manager/app` and `app/options`: flag validation, controller startup, and the feature gate on and off.
- `k8s.io/apimachinery/pkg/apis/asn1`: the `PodIdentity` OID.
- `k8s.io/apiserver/pkg/authentication/request/serviceaccountcert` (new): selection, chain verification, SPIFFE ID parsing, extension parsing, consistency checks, live-object validation, user info, counting of other-trust-domain certificates, and detection of signer bundles for another trust domain.
- `k8s.io/apiserver/pkg/server/dynamiccertificates`: acceptable-CA advertisement and the `RequestClientCert` setting.
- `k8s.io/kubernetes/pkg/kubeapiserver/authenticator`: authenticator chain placement and client CA overlap detection.
- `k8s.io/client-go/rest`: in-cluster configuration with a credential bundle or with separate key and certificate chain files, invalid combinations and files, and the gate on and off.
- `k8s.io/client-go/transport`: loading a credential bundle with a single read, and reading separate files again when the key doesn't match the certificate.
- `k8s.io/kubernetes/pkg/apis/authentication/validation`: `CertificateReview` validation, including the size and certificate count limits.
- `k8s.io/kubernetes/pkg/registry/authentication/certificatereview` (new): review results for valid, untrusted, expired, other-trust-domain, and deleted-pod certificates, and the returned user info.
- `k8s.io/apiserver/pkg/authentication/authenticatorfactory` and the new client-side `CertificateReview` authenticator: selection, local chain verification, review calls, caching and its bound by `notAfter`, and failure handling.
- `k8s.io/kubernetes/cmd/kubelet/app`: kubelet authenticator chain placement, the acceptable-CA advertisement, and the feature gate on and off.
- `k8s.io/kubernetes/pkg/kubelet/apis/config/validation`: validation of the new `authentication.serviceAccountCertificate` fields.
- `k8s.io/kubernetes/plugin/pkg/auth/authorizer/rbac/bootstrappolicy`: `create` on `certificatereviews` for `system:auth-delegator` and `system:node`.

#### Integration tests

- `test/integration/serviceaccountcertificates` (new):
  - The signer issues a certificate with the specified profile for a PodCertificateRequest, and denies unknown annotations. Unsupported key types are covered by unit tests, because kube-apiserver's PodCertificateRequest validation rejects them before the signer sees them.
  - The publisher creates the labeled ClusterTrustBundle.
  - A request made with an issued certificate authenticates as the service account with the specified extras.
  - Deleting the pod, or recreating the service account, makes the certificate stop authenticating.
  - A certificate for another trust domain, or signed by an untrusted CA, does not authenticate.
  - A `--client-ca-file` certificate is not accepted by the service account authenticator, and a service account certificate is not accepted by the `--client-ca-file` authenticator.
  - The serving TLS configuration advertises the service account roots.
  - The client CA overlap metric reports overlapping configurations.
  - `CertificateReview` returns the service account user for a valid certificate, and rejects certificates whose pod was deleted, certificates from another trust domain, and certificates signed by an untrusted CA.
  - Creating a `CertificateReview` requires `create` on `certificatereviews`, and the API is not served when the `CertificateReview` gate or the API version is disabled.
- `test/integration/kubelet/podcertificatemanager_integration_test.go`: extended with the new signer.

#### e2e tests

- `test/e2e/auth/projected_podcertificate.go`: extended so that a pod mounts a `kubernetes.io/service-account-identity` certificate and calls `SelfSubjectReview` with it, and the response names the pod's service account and pod.
- A new test in `test/e2e/auth` runs pod-to-pod mTLS with service account certificates and the projected ClusterTrustBundle, and checks that the server observes the client's SPIFFE ID.
- A new test in `test/e2e/auth` gives a pod RBAC access to `nodes/metrics`, and checks that the pod can read a kubelet's metrics endpoint with its service account certificate, and that the request is denied after the RBAC binding is removed.
- A new test in `test/e2e/auth` sends a pod's certificate chain to `CertificateReview`, and checks that the response names the pod's service account, pod, and node.

### Graduation Criteria

#### Alpha

- The signer, the trust anchor publisher, the kube-apiserver authenticator, the client-go support, the `CertificateReview` API (`authentication.k8s.io/v1alpha1`), and kubelet authentication are implemented behind feature gates.
- Unit and integration tests are complete.
- Documentation describes trust domain configuration, the requirement for a dedicated CA, and the requirement to review only certificates presented in a completed TLS handshake.

#### Beta

- e2e tests are complete and stable in testgrid.
- All metrics in this KEP are implemented.
- client-go's credential location is aligned with the SPIFFE Filesystem Delivery layout, or the KEP is updated to explain why not.
- Authentication latency for certificate-authenticated requests is measured. A verification cache is added if needed to keep it comparable to cached token authentication.
- At least one platform has validated a third-party implementation of the signer against the certificate profile.
- Upgrade, downgrade, and re-upgrade are tested manually and documented.
- `CertificateReview` is served at `authentication.k8s.io/v1beta1`, following the policy that new beta APIs are disabled by default.
- kubelet authentication is measured at scale: the review load on kube-apiserver and the latency of uncached kubelet requests, for a metrics collector that scrapes every node of a large cluster.

#### GA

- At least two releases at beta, with feedback from real-world use and no unresolved issues.
- `CertificateReview` is served at `authentication.k8s.io/v1`.
- Conformance tests cover certificate authentication to kube-apiserver and the `CertificateReview` API.

### Upgrade / Downgrade Strategy

- **Upgrade.**
  1. Enable `ServiceAccountCertificateAuthentication` on kube-apiserver. To use certificates with kubelet, also enable the `CertificateReview` gate and the `authentication.k8s.io/v1alpha1` API version.
  2. Configure and enable the signer on kube-controller-manager.
  3. To use certificates with kubelet, enable the `KubeletServiceAccountCertificateAuthentication` gate and `authentication.serviceAccountCertificate` on kubelets, for example node pool by node pool.
  4. Only then opt workloads in.

  Enabling the signer alone is safe. Pods can use the certificates for pod-to-pod mTLS before kube-apiserver or kubelet authenticates them.
- **Downgrade.**
  1. Opt workloads out of client-go certificate authentication, and switch clients of kubelet back to tokens.
  2. Disable certificate authentication on kubelets.
  3. Then disable the `CertificateReview` and `ServiceAccountCertificateAuthentication` gates and the `authentication.k8s.io/v1alpha1` API version on kube-apiserver.

  If the kube-apiserver gate is disabled first, workloads that authenticate only with certificates receive `401 Unauthorized`, from kube-apiserver and, once cached results expire, from kubelets. If the signer is disabled, new PodCertificateRequests for `kubernetes.io/service-account-identity` are not issued, so new pods that mount the projection cannot start, and running pods keep their current certificates until they expire.

### Version Skew Strategy

- **kube-apiserver and kube-controller-manager.** The signer and the authenticator communicate only through the PodCertificateRequest and ClusterTrustBundle APIs, which are GA. A newer kube-controller-manager with an older kube-apiserver issues certificates that work for pod-to-pod mTLS but do not authenticate to kube-apiserver.
- **Kubelet and the projection.** Pods that mount the projection need a kubelet that supports `podCertificate` projected volumes. This is an existing PodCertificateRequest requirement.
- **Kubelet authentication and kube-apiserver.** kubelet certificate authentication needs a kube-apiserver that serves `CertificateReview`. kubelet may be up to three minor versions older than kube-apiserver. Older kubelets don't support certificate authentication and keep accepting tokens, so clients of kubelet must keep a token as a fallback until every node supports the feature. A kubelet that enables the feature against a kube-apiserver without the API rejects certificate-authenticated requests.
- **client-go.** A client that opts in against a kube-apiserver without the authenticator receives `401 Unauthorized`. Clients must opt in only on clusters that support the feature.

## Production Readiness Review Questionnaire

### Feature Enablement and Rollback

###### How can this feature be enabled / disabled in a live cluster?

- [x] Feature gate (also fill in values in `kep.yaml`)
  - Feature gate name: `ServiceAccountCertificateSigner`
  - Components depending on the feature gate: `kube-controller-manager`
- [x] Feature gate (also fill in values in `kep.yaml`)
  - Feature gate name: `ServiceAccountCertificateAuthentication`
  - Components depending on the feature gate: `kube-apiserver`
- [x] Feature gate (also fill in values in `kep.yaml`)
  - Feature gate name: `CertificateReview`
  - Components depending on the feature gate: `kube-apiserver` (depends on `ServiceAccountCertificateAuthentication`)
- [x] Feature gate (also fill in values in `kep.yaml`)
  - Feature gate name: `KubeletServiceAccountCertificateAuthentication`
  - Components depending on the feature gate: `kubelet`
- [x] Feature gate (also fill in values in `kep.yaml`)
  - Feature gate name: `ClientsAllowServiceAccountCertificates`
  - Components depending on the feature gate: client-go (in workloads)
- [x] Other
  - Describe the mechanism:
    - The signer also requires `--service-account-certificate-signing-cert`, `--service-account-certificate-signing-key`, and `--service-account-certificate-trust-bundle`.
    - kube-apiserver serves `CertificateReview` only when `--runtime-config=authentication.k8s.io/v1alpha1=true` is also set.
    - kubelet authentication also requires `authentication.serviceAccountCertificate.enabled: true` in the kubelet configuration.
    - Workloads opt in per pod through the `podCertificate` projection and the client-go credential environment variables (see [client-go Support](#client-go-support)).
  - Will enabling / disabling the feature require downtime of the control plane? Changing feature gates and flags requires restarting the affected component.
  - Will enabling / disabling the feature require downtime or reprovisioning of a node? No. Changing kubelet's feature gate or configuration requires restarting kubelet, which doesn't restart running pods.

###### Does enabling the feature change any default behavior?

Only when the feature is enabled, and only in these ways:

- **TLS handshakes:** kube-apiserver requests client certificates and advertises additional acceptable CAs. kubelet does the same when its configuration enables certificate authentication. Clients that don't present certificates are unaffected.
- **Default roles:** `system:auth-delegator` and `system:node` gain `create` on `certificatereviews`.

Certificates are issued only to pods that mount the projection, and only clients that opt in use them. client-go uses a certificate only when its credential environment variables are set, even after its gate is on by default in beta.

###### Can the feature be disabled once it has been enabled (i.e. can we roll back the enablement)?

Yes.

- **Authentication gate:** disabling it makes kube-apiserver stop authenticating service account certificates. Workloads that depend on them must switch back to tokens first. Because the `CertificateReview` gate depends on it, `CertificateReview` must be disabled with it.
- **`CertificateReview` gate:** disabling it makes kube-apiserver stop serving `CertificateReview`. kubelets that use it reject certificate-authenticated requests once their cached results expire.
- **kubelet gate and configuration:** disabling either makes kubelet stop accepting service account certificates. Clients of kubelet must switch back to tokens first.
- **Signer gate:** disabling it stops issuance and renewal. Pods that mount the projection cannot start, and existing certificates expire within 24 hours.
- **ClusterTrustBundles:** published bundles remain until an operator deletes them.

###### What happens if we reenable the feature if it was previously rolled back?

Issuance resumes for pending and new PodCertificateRequests, and kube-apiserver and kubelet authenticate certificates again. Certificates issued before the rollback that are still valid authenticate again.

###### Are there any tests for feature enablement/disablement?

Yes:

- Unit tests cover the controllers, the kube-apiserver and kubelet authenticators, and client-go with their gates on and off.
- Integration tests verify that kube-apiserver rejects service account certificates when the authentication gate is disabled, and accepts them after it is re-enabled.
- Integration tests verify that `CertificateReview` is not served when the gate or the API version is disabled, and is served after both are re-enabled.

### Rollout, Upgrade and Rollback Planning

###### How can a rollout or rollback fail? Can it impact already running workloads?

- **Missing signer configuration.** If the signer is enabled without its CA files, the controller does not start, and pods that mount the projection stay in `ContainerCreating`.
- **Trust domain mismatch.** If kube-controller-manager and kube-apiserver use different trust domains, every certificate fails authentication.
- **Gate disabled before workloads opt out.** Disabling the authentication gate before workloads opt out breaks those workloads' access to kube-apiserver.
- **`CertificateReview` disabled while kubelets use it.** kubelets reject certificate-authenticated requests once their cached results expire.
- **kubelet trust domain mismatch.** If kubelet's `trustDomain` differs from kube-apiserver's, kubelet doesn't recognize the certificates, and requests that rely on them fail.

Workloads that don't use the feature are not affected.

###### What specific metrics should inform a rollback?

- **Signer errors:** an increase in `serviceaccount_certificate_signer_requests_total{result="error"}` or `{result="failed"}`.
- **Authentication failures:** an increase in `apiserver_authentication_serviceaccount_certificate_attempts_total` with `result` `untrusted`, `invalid_identity`, or `invalidated`. An increase in `other_trust_domain` usually means a trust domain mismatch (see [Troubleshooting](#troubleshooting)).
- **kubelet review failures:** an increase in kubelet's `apiserver_delegated_certificate_authn_request_total` with a code other than `201`.
- **Overlapping trust:** `apiserver_authentication_serviceaccount_certificate_client_ca_overlap` greater than zero.

###### Were upgrade and rollback tested? Was the upgrade->downgrade->upgrade path tested?

Not yet. This will be tested manually before beta, and the results will be recorded here.

###### Is the rollout accompanied by any deprecations and/or removals of features, APIs, fields of API types, flags, etc.?

No. The unimplemented `kubernetes.io/kube-apiserver-client-pod` reservation is removed from the PodCertificateRequest API documentation, but no implementation exists to remove.

### Monitoring Requirements

###### How can an operator determine if the feature is in use by workloads?

- **Certificates issued:** `serviceaccount_certificate_signer_requests_total{result="issued"}` is increasing.
- **Certificates used:** `apiserver_authentication_serviceaccount_certificate_attempts_total{result="success"}` is increasing. Its `source` label is `tls` for requests that kube-apiserver authenticates by their TLS client certificate, and `review` for `CertificateReview` requests.
- **Certificates used with kubelet:** kubelet's `apiserver_delegated_certificate_authn_request_total` is increasing.
- **Audit logs:** events show `authentication.kubernetes.io/credential-id` values that start with `X509SHA256=` for service account users.

###### How can someone using this feature know that it is working for their instance?

- [x] API .status
  - Other field: PodCertificateRequests for `kubernetes.io/service-account-identity` get the `Issued` condition and a populated `status.certificateChain`.
  - Other field: a `CertificateReview` of a pod's certificate returns `status.authenticated: true` and the pod's service account.
- [x] Other (treat as last resort)
  - Details: a pod calls `SelfSubjectReview` with its certificate, and the response names its service account, with the pod name and UID in the extras.
  - Details: a pod with RBAC access to `nodes/metrics` reads a kubelet's metrics endpoint with its certificate.

###### What are the reasonable SLOs (Service Level Objectives) for the enhancement?

- **Issuance:** 99% of PodCertificateRequests for `kubernetes.io/service-account-identity` are issued within 5 seconds of creation, when the signer is healthy.
- **Authentication:** 99.9% of authentication attempts with a valid, live certificate succeed, in kube-apiserver and, when kube-apiserver is available, in kubelet.

###### What are the SLIs (Service Level Indicators) an operator can use to determine the health of the service?

- [x] Metrics
  - Metric name: `serviceaccount_certificate_signer_requests_total{result}`
  - Metric name: `serviceaccount_certificate_signer_issuance_duration_seconds`
  - Metric name: `apiserver_authentication_serviceaccount_certificate_attempts_total{result, source}`, where `result` is `success`, `untrusted`, `invalid_identity`, `invalidated`, or `other_trust_domain`
  - Metric name: `apiserver_authentication_serviceaccount_certificate_duration_seconds`
  - Metric name: `apiserver_delegated_certificate_authn_request_total{code}`
  - Metric name: `apiserver_delegated_certificate_authn_request_duration_seconds{code}`
  - Components exposing the metric: kube-controller-manager (signer metrics), kube-apiserver (authentication metrics), kubelet (`apiserver_delegated_certificate_authn_*`, which mirror the existing `apiserver_delegated_authn_*` metrics for `TokenReview`)

###### Are there any missing metrics that would be useful to have to improve observability of this feature?

The following metrics are added by this KEP:

- `serviceaccount_certificate_signer_ca_expiration_timestamp_seconds`: the expiry of the signing CA.
- `apiserver_authentication_serviceaccount_certificate_trust_anchors`: the number of trust anchors loaded.
- `apiserver_authentication_serviceaccount_certificate_client_ca_overlap`: whether the service account trust source overlaps `--client-ca-file`.
- `apiserver_delegated_certificate_authn_request_total` and `apiserver_delegated_certificate_authn_request_duration_seconds`: `CertificateReview` calls made by kubelet, by response code.

### Dependencies

###### Does this feature depend on any specific services running in the cluster?

- **PodCertificateRequest API and `podCertificate` projected volumes ([KEP-4317](https://kep.k8s.io/4317)).**
  - Usage description: issuing and delivering certificates.
  - Impact of its outage on the feature: new certificates are not issued.
  - Impact of its degraded performance or high-error rates on the feature: slower issuance and renewal.
- **ClusterTrustBundle API and projection ([KEP-3257](https://kep.k8s.io/3257)).**
  - Usage description: distributing trust anchors to kube-apiserver, kubelets, and pods.
  - Impact of its outage on the feature: trust anchor changes don't propagate. Already-loaded anchors keep working.
  - Impact of its degraded performance or high-error rates on the feature: delayed CA rotation.
- **kube-apiserver's `CertificateReview` API (for kubelet authentication).**
  - Usage description: kubelet authenticates certificates that it hasn't cached.
  - Impact of its outage on the feature: kubelet rejects certificate-authenticated requests whose results aren't cached. Token authentication to kubelet keeps working.
  - Impact of its degraded performance or high-error rates on the feature: slower first requests from each certificate to each kubelet.

### Scalability

###### Will enabling / using this feature result in any new API calls?

- **kube-controller-manager signer:**
  - It watches PodCertificateRequests filtered by signer name.
  - It makes one status update per issued certificate. Each participating pod needs a certificate about once per half lifetime, so typically about twice a day.
  - It reads pods and service accounts from shared informers.
- **kube-controller-manager publisher:** it writes the ClusterTrustBundle only when the trust anchors change.
- **kube-apiserver:**
  - It watches ClusterTrustBundles filtered by signer name and labels.
  - The authenticator reads pods and service accounts from the existing informer-backed getter that pod-bound token validation already uses, with no additional writes.
  - `CertificateReview` uses the same getter, and writes nothing.
- **kubelet:**
  - It watches ClusterTrustBundles filtered by signer name and labels.
  - It creates a `CertificateReview` for each certificate chain it hasn't cached, at most once per chain per `cacheTTL`. For example, a metrics collector with one certificate that scrapes 5,000 nodes causes about 5,000 reviews every 2 minutes, about 42 per second across the cluster. This matches the `TokenReview` load that the same collector causes with a token today.
- **Other servers that use `CertificateReview`:** one review per certificate they haven't cached.

###### Will enabling / using this feature result in introducing new API types?

Yes:

- API type: `CertificateReview` in `authentication.k8s.io/v1alpha1`.
- Supported number of objects per cluster: none are stored. Like `TokenReview`, it is a create-only virtual resource.
- Supported number of objects per namespace: none; it is cluster-scoped and not stored.

###### Will enabling / using this feature result in any new calls to the cloud provider?

No.

###### Will enabling / using this feature result in increasing size or count of the existing API objects?

- **PodCertificateRequests:** about one per certificate renewal for each participating pod, each up to a few kilobytes. The existing PodCertificateRequest cleaner deletes them.
- **ClusterTrustBundles:** one per trust domain, plus one for each federated peer.
- **CertificateReviews:** not stored.

###### Will enabling / using this feature result in increasing time taken by any operations covered by existing SLIs/SLOs?

- **kube-apiserver:** requests authenticated with service account certificates add chain verification, which takes tens of microseconds for ECDSA keys, plus cached object lookups. This will be measured before beta.
- **kubelet:** a request whose certificate result isn't cached waits for a `CertificateReview` round trip, as a token-authenticated request waits for `TokenReview`.

###### Will enabling / using this feature result in non-negligible increase of resource usage (CPU, RAM, disk, IO, ...) in any components?

- **kube-apiserver:** CPU for chain verification on certificate-authenticated requests and reviews. TLS session reuse amortizes handshakes.
- **kube-controller-manager:** CPU for signing, proportional to the issuance rate.
- **kubelet:** CPU for chain verification, and memory for the review cache, which holds one entry per certificate chain seen within `cacheTTL`.

###### Can enabling / using this feature result in resource exhaustion of some node resources (PIDs, sockets, inodes, etc.)?

No. Node-side work is the existing PodCertificateRequest projection, plus kubelet's bounded review cache.

### Troubleshooting

###### How does this feature react if the API server and/or etcd is unavailable?

- **Issuance:** stops. Existing certificates remain usable for pod-to-pod mTLS until they expire.
- **kube-apiserver authentication:** keeps using its loaded trust anchors and cached objects, and falls back to live lookups exactly as pod-bound token validation does.
- **kubelet authentication:** kubelet keeps using cached results until they expire, and then rejects certificate-authenticated requests until kube-apiserver is available again, as with token webhook authentication.

###### What are other known failure modes?

- **Trust domain mismatch.**
  - Detection: `apiserver_authentication_serviceaccount_certificate_attempts_total{result="other_trust_domain"}` increases, and `apiserver_authentication_serviceaccount_certificate_trust_anchors` is usually 0. Requests that rely on the certificates fail with `401 Unauthorized`.
  - Mitigations: make kube-controller-manager's and kube-apiserver's `--service-account-spiffe-trust-domain` match.
  - Diagnostics: kube-apiserver logs at level 4 name the certificate's trust domain and the one it expected. kube-apiserver also logs a message, at the default level, that names the signer bundles published for another trust domain.
  - Testing: covered by unit and integration tests.
- **Missing or stale trust anchors.**
  - Detection: `{result="untrusted"}` increases, and `apiserver_authentication_serviceaccount_certificate_trust_anchors` is 0.
  - Mitigations: check that the publisher is running and that the ClusterTrustBundle labels match the trust domain.
  - Diagnostics: kube-controller-manager logs from `serviceaccount-certificate-signer-controller`, which publishes the bundle.
  - Testing: covered by integration tests.
- **Signer CA expired or misconfigured.**
  - Detection: `serviceaccount_certificate_signer_requests_total{result="error"}` increases, and `serviceaccount_certificate_signer_ca_expiration_timestamp_seconds` is in the past.
  - Mitigations: rotate the CA.
  - Diagnostics: kube-controller-manager logs from `serviceaccount-certificate-signer-controller`.
  - Testing: covered by unit tests.
- **Clients that don't send their certificate.**
  - Detection: requests from opted-in clients are anonymous or rejected, and the attempts metric does not change.
  - Mitigations: check that the server advertises the service account CA, and that the client's credential environment variables name the projected files.
- **`CertificateReview` not served.**
  - Detection: kubelet's `apiserver_delegated_certificate_authn_request_total{code="404"}` increases, and kubelet logs review errors.
  - Mitigations: enable the `CertificateReview` gate and `authentication.k8s.io/v1alpha1` on kube-apiserver, or disable certificate authentication on kubelet.
  - Diagnostics: kubelet logs at level 4 show the failed reviews.
  - Testing: covered by unit tests.
- **kubelet trust domain mismatch.**
  - Detection: certificate-authenticated requests to kubelet fail with `401 Unauthorized`, and kubelet's review metric does not change.
  - Mitigations: set kubelet's `authentication.serviceAccountCertificate.trustDomain` to kube-apiserver's `--service-account-spiffe-trust-domain`.
  - Testing: covered by unit tests.

###### What steps should be taken if SLOs are not being met to determine the problem?

1. **Locate the failing stage.** Check the signer, kube-apiserver, and kubelet metrics to see whether issuance, authentication, or review is failing.
2. **Inspect a request.** Look at the conditions on a recent PodCertificateRequest for `kubernetes.io/service-account-identity`, or create a `CertificateReview` for the failing certificate.
3. **Check configuration.** Compare the trust domain settings of kube-controller-manager, kube-apiserver, and kubelet, and the ClusterTrustBundle labels.
4. **Read the logs.** Inspect kube-controller-manager, kube-apiserver, and kubelet logs at verbosity 4.

## Implementation History

- 2026-09-29: KEP-6283 merged, establishing that platform signers carry pod information in extensions rather than in the Subject.
- 2026-12-07: Initial KEP draft.
- 2026-12-21: Added the `CertificateReview` API and kubelet authentication.
- 2026-12-22: Split the feature gates by component, added the `CertificateReview` extensibility rules, and aligned the signer design with the alpha implementation.
- 2026-12-23: Aligned the `CertificateReview`, kubelet, and test plan details with the alpha implementation, and added the OIDC-style discovery alternative.
- 2026-12-25: Removed the `certificates.k8s.io/version` label from the published ClusterTrustBundle, added a check that the pod runs on the node that the certificate names, made trust domain mismatches visible in metrics and logs, renamed the client-go feature gate to `ClientsAllowServiceAccountCertificates`, let client-go also read separate key and certificate chain files, and moved the authenticator ahead of the `--client-ca-file` authenticator in kube-apiserver and kubelet.

## Drawbacks

- **Another CA.** The signer adds a CA that operators must provision, protect, and rotate.
- **Trust domain configuration.** Operators must choose and configure a SPIFFE trust domain consistently across components.
- **Handshake changes.** kube-apiserver's TLS handshake changes: it requests client certificates and advertises more CAs, which slightly enlarges the `CertificateRequest` message. kubelet's handshake changes in the same way when certificate authentication is enabled.
- **Verification cost.** Certificate authentication costs more per request than cached token authentication until a verification cache is added.
- **A larger KEP.** The `CertificateReview` API needs API review, and kubelet authentication needs sig-node review, so this KEP has more approvers than a signer-only KEP would.

## Alternatives

- **Implement the reserved `kubernetes.io/kube-apiserver-client-pod` signer.**
  - Rejected: the certificates are general-purpose SPIFFE workload identities, used for pod-to-pod mTLS and federation as well as for kube-apiserver. A name tied to kube-apiserver clients would mislead relying parties and third-party implementers.
- **Name the signer `kubernetes.io/service-account` or `kubernetes.io/service-account-certificates`.**
  - Rejected: `kubernetes.io/service-account` is easy to confuse with existing names for service account tokens, such as the `kubernetes.io/service-account-token` Secret type and the `kubernetes.io/service-account.name` and `kubernetes.io/service-account.uid` Secret annotations.
  - Rejected: a `-certificates` suffix is redundant, because every signer issues certificates. Existing `kubernetes.io` signers are named for what the certificate is for (`kube-apiserver-client`, `kubelet-serving`, `kube-apiserver-serving`, `service-serving`). `kubernetes.io/service-account-identity` follows that pattern: the certificate is the service account's workload identity.
- **Sign workload certificates with the `--client-ca-file` CA.**
  - Rejected: that CA authenticates nodes and control-plane components through `CommonName` and `Organization`. Letting a high-volume, workload-driven issuance path sign with it would make any issuance bug a control-plane credential, and would put workload trust on the same rotation schedule as control-plane trust.
- **Put pod information in the Subject (`CN`, `O`, `uid`).**
  - Rejected for the reasons given in the KEP-6283 review: the Subject is interpreted by the generic certificate authenticator, and pod information belongs in a Kubernetes-specific extension.
- **Encode `PodIdentity` as an ASN.1 `SEQUENCE` instead of JSON.**
  - Considered. JSON is easier for relying parties to parse and to extend. The extension is small, so encoding efficiency doesn't matter.
- **Label trust bundles with a version, for example `certificates.k8s.io/version: live`, to mark the bundles that verifiers should use now.**
  - Deferred: with a single value, no consumer would need to read it, and CA rotation works within one bundle that holds both the old and the new CA. A version label can be added with a second value if staged trust bundles become necessary. The publisher adds missing labels when it updates its bundle, so existing clusters would pick it up.
- **Use the SPIFFE path `/ns/<namespace>/sa/<name>`, as some service meshes do.**
  - Rejected: a Kubernetes-defined path, `/serviceaccount/<namespace>/<name>`, avoids implying compatibility with any particular mesh's authorization model.
- **Rely on an external SPIFFE implementation or service mesh.**
  - Rejected as the only option: it adds a mandatory dependency and doesn't integrate with kube-apiserver authentication. This KEP's signer can still be replaced by such an implementation.
- **Define an OIDC-style discovery scheme for X.509 certificates instead of using SPIFFE.**
  - Considered: certificates would carry the cluster's service account issuer URL, and the issuer's discovery document would point to its trust anchors. A relying party configured with only the issuer URL could then fetch and refresh the trust anchors, as it does for token signing keys today. This would reuse `--service-account-issuer` instead of adding a trust domain setting, and would make federation and CA rotation automatic.
  - Rejected: no TLS library, proxy, or service mesh supports such a scheme, so every relying party would need new code. That defeats the main reason to issue standard SPIFFE certificates. Discovery also only works where relying parties can reach the issuer URL, which many clusters don't allow. Federation can be automated without a new format: a multi-cluster controller can keep the federation ClusterTrustBundles current, for example from a peer's SPIFFE bundle endpoint.
- **Authenticate federated trust domains to kube-apiserver.**
  - Deferred: identities from other clusters would need their own username mapping and policy. Admin-configurable SPIFFE authenticators can address this later.
  - This KEP keeps that option open: the identity is in the SPIFFE ID, pod and node details are in a non-critical extension, and the built-in authenticator only handles the local trust domain. A future configurable authenticator must not accept the local trust domain, just as JWT authenticators can't use a `--service-account-issuer` value. Otherwise, a certificate that fails the built-in pod and service account checks could be accepted by the configurable authenticator instead.
- **Let kubelet verify certificates locally, without `CertificateReview`.**
  - Rejected: kubelet can verify the chain against the ClusterTrustBundle, but it can't check the pod and service account, because the node authorizer only lets it read the pods on its own node. A certificate would then keep working against kubelet after its pod is deleted, unlike in kube-apiserver.
- **Review certificates through the existing `TokenReview` API, for example by passing the certificate chain as the token.**
  - Rejected: `TokenReview` is defined for bearer tokens. Its `spec.token` is a secret, and its `audiences` don't apply to certificates. Mixing the two credential types in one API would make its documentation, audit policies, and authorization confusing.
- **Leave `CertificateReview` and kubelet authentication to a follow-up KEP.**
  - Considered: that would shrink this KEP. They are included because designing `CertificateReview` together with its first consumer, kubelet, keeps the API grounded in a real use case, and because kubelet is one of the main places where workloads send bearer tokens today.
- **Review every certificate type that kube-apiserver accepts, as `TokenReview` does for tokens.**
  - Deferred: the request and response would stay as simple, but the rules would not:
    - authenticating-proxy certificates only mean something together with the proxy's `X-Remote-*` headers, so they can't be reviewed from a certificate alone;
    - making `--client-ca-file` certificates reviewable would expose node, administrator, and control-plane identities to every caller of the API, which needs its own security review and an administrator opt-in;
    - one certificate could match several authenticators if their trust overlaps, which needs ordering rules;
    - future administrator-configured X.509 authenticators would each need a decision on whether they are reviewable.
  - The [extensibility rules](#extensibility) let these types be added later, each behind an explicit caller opt-in.
- **Name the API `ServiceAccountCertificateReview`.**
  - Rejected: with the [extensibility rules](#extensibility), the generic name lets other certificate types be added later, as `TokenReview` covers every kind of token.

## Infrastructure Needed (Optional)

None.
