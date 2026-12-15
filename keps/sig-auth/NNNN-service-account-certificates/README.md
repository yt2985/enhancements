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
  - [Notes/Constraints/Caveats (Optional)](#notesconstraintscaveats-optional)
  - [Risks and Mitigations](#risks-and-mitigations)
- [Design Details](#design-details)
  - [Overview](#overview)
  - [Certificate Profile](#certificate-profile)
  - [The PodIdentity Extension](#the-podidentity-extension)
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

Together, these changes will give workloads a proof-of-possession alternative to bearer service account tokens for talking to kube-apiserver. They will also give workloads a platform-provided identity for pod-to-pod mutual TLS, within a cluster and across clusters.

## Motivation

Service account tokens are bearer credentials: whoever holds a token can use it. A workload must send its token to every server it authenticates to, so each of those servers receives a credential that it could replay against any other service that accepts the token, until the token expires or its pod is deleted. Audience-scoped, time-bound tokens limit where and for how long a token can be replayed, but the server that receives a token still holds a reusable secret.

[KEP-4317](https://kep.k8s.io/4317) added PodCertificateRequests and the `podCertificate` projected volume source. Kubelet generates a private key for the pod, a signer issues a certificate for it, and the private key never leaves the node. [KEP-3257](https://kep.k8s.io/3257) added ClusterTrustBundles for distributing trust anchors, and [KEP-6283](https://kep.k8s.io/6283) used both APIs to add a platform signer for serving certificates, `kubernetes.io/service-serving`.

Kubernetes still has no platform signer for workload identity, and kube-apiserver has no way to authenticate a pod by certificate:

- **No signer exists.** KEP-4317 shipped the PodCertificateRequest API and kubelet support first, and left the built-in signer to future work. It reserved a name for that signer in the documentation of the `signerName` field ([`PodCertificateRequestSpec`](https://github.com/kubernetes/kubernetes/blob/master/staging/src/k8s.io/api/certificates/v1/types.go)): `kubernetes.io/kube-apiserver-client-pod`, for "client certificates understood by kube-apiserver". No implementation of that signer exists.
- **The existing certificate path doesn't fit workloads.** kube-apiserver's only certificate authenticator trusts `--client-ca-file`. It maps `Subject.CommonName` to the username and `Subject.Organization` to groups, without further checks, and that CA authenticates nodes and control-plane components. It is not a suitable trust root for workload certificates.
- **Workloads depend on external systems today.** Workloads that want certificate-based identity must deploy SPIFFE/SPIRE, a service mesh, or a custom certificate controller. Each has its own identity format, its own trust distribution, and no integration with kube-apiserver authentication.

A built-in service account signer will close these gaps:

- **Proof of possession.** A client will prove that it holds the private key during the TLS handshake, so relying parties will never receive a reusable secret.
- **Familiar identity.** kube-apiserver will map the certificate's SPIFFE ID to the same user that a service account token authenticates as: username `system:serviceaccount:<namespace>:<name>`, in the groups `system:serviceaccounts` and `system:serviceaccounts:<namespace>`. RBAC bindings whose subject is the service account will match that username, so existing RBAC rules will apply unchanged (see [User Info](#user-info)).
- **Standard format.** The certificates will be standard SPIFFE X.509-SVIDs, which existing SPIFFE-aware libraries and proxies already support for pod-to-pod mTLS.
- **Federation without shared secrets.** Clusters will exchange only trust anchors, through labeled ClusterTrustBundles.

### Goals

- Deliver service account certificates to pods through the `podCertificate` projected volume source.
- Include the identity information of a pod-bound service account token: the service account namespace, name, and UID, the pod name and UID, and the node name and UID.
- Authenticate the certificates to kube-apiserver with the same checks it applies to pod-bound tokens. On every request, kube-apiserver verifies that the pod and service account named in the certificate still exist with the same UIDs. A certificate therefore stops working as soon as its pod is deleted, or its service account is deleted or recreated, without certificate revocation lists.
- Make the certificates usable for pod-to-pod mTLS within a cluster, and across clusters through ClusterTrustBundle federation.
- Allow client-go to use the certificates for in-cluster authentication, behind an explicit opt-in.
- Allow platform operators to replace the built-in signer with their own implementation of `kubernetes.io/service-account-identity`, for example one that keeps the CA key in a hardware security module, without changing kube-apiserver. This goal is why kube-apiserver loads trust anchors from ClusterTrustBundles rather than from a file, and why this KEP defines the certificate profile that every implementation must follow.
- Keep the design compatible with a future admin-configurable SPIFFE X.509 authenticator, similar to structured JWT authentication, that could accept certificates from other trust domains or issuers. The authenticator in this KEP is fixed: it accepts only `kubernetes.io/service-account-identity` certificates from the cluster's own trust domain.

### Non-Goals

- Sharing one SPIFFE trust domain across multiple clusters. Each cluster is its own trust domain, set with `--service-account-spiffe-trust-domain` (see [Notes/Constraints/Caveats](#notesconstraintscaveats-optional)). Operators who want one trust domain for several clusters can run their own signer.
- Authenticating certificates from peer (federated) trust domains to kube-apiserver.
- A `CertificateReview` API in `authentication.k8s.io`. Like `TokenReview` for tokens, it would let a relying party send a certificate to kube-apiserver and get back the authenticated user, including the pod and service account checks. This KEP doesn't need it: pod-to-pod relying parties verify certificates against the ClusterTrustBundle, and certificates expire within 24 hours. A new review API also needs its own API review, so it is left to a follow-up KEP.
- Authenticating service account certificates to kubelet. Components such as metrics collectors call the kubelet API with service account tokens today, and kubelet validates them with `TokenReview`. Certificate support would build on `CertificateReview`, so it is left to a follow-up KEP.
- Automatically injecting service account certificates into pods, or replacing automatic token injection.
- New or changed fields in the PodCertificateRequest or ClusterTrustBundle APIs. The only API change is to the documentation comment of `PodCertificateRequestSpec.signerName`, which will describe `kubernetes.io/service-account-identity` instead of the unimplemented reserved name.

## Proposal

This KEP has four parts:

1. **Signer.** A new kube-controller-manager controller will issue certificates for PodCertificateRequests that target `kubernetes.io/service-account-identity`.
2. **Trust anchors.** A new kube-controller-manager controller will publish the signer's trust anchors in ClusterTrustBundles, labeled with the cluster's SPIFFE trust domain.
3. **kube-apiserver authentication.** kube-apiserver will load those trust anchors and authenticate service account certificates as the service account.
4. **client-go.** client-go will be able to use a projected service account certificate as its in-cluster credential.

Pods will opt in by mounting a `podCertificate` projection with `signerName: kubernetes.io/service-account-identity`. Nothing will change for pods that don't.

### User Stories (Optional)

#### Story 1: A controller authenticates to kube-apiserver without a bearer token

A platform team runs an in-cluster controller. Their compliance program asks them to remove long-lived and bearer credentials from workloads. They:

1. Set `automountServiceAccountToken: false` on the pod.
2. Mount a `podCertificate` projection for `kubernetes.io/service-account-identity`.
3. Project the kube-apiserver trust bundle at the standard in-cluster path, so that client-go can still verify kube-apiserver.
4. Set `K8S_SPIFFE_CREDENTIALS` so that client-go uses the certificate.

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

### Notes/Constraints/Caveats (Optional)

- **The trust domain must be configured consistently.** kube-controller-manager and kube-apiserver must use the same `--service-account-spiffe-trust-domain`. The default, `cluster.local`, is only appropriate for single, isolated clusters. Clusters that federate, or whose certificates are seen by any shared relying party, must use globally unique trust domains (for example, a DNS name the organization controls). Otherwise their SPIFFE IDs collide.
- **The reserved `kubernetes.io/kube-apiserver-client-pod` name.** That name was reserved for a signer whose certificates kube-apiserver understands. This KEP uses `kubernetes.io/service-account-identity` instead, because the certificates are general-purpose workload identities, not only kube-apiserver client certificates (see [Alternatives](#alternatives)). The PodCertificateRequest API documentation will be updated to describe `kubernetes.io/service-account-identity` and to remove the unimplemented reservation.
- **Kubelet support is required.** Pods can only receive certificates on nodes whose kubelet supports `podCertificate` projected volumes.
- **Authentication is not authorization.** kube-apiserver authorizes service account certificates through RBAC, exactly as it does service account tokens. Pod-to-pod relying parties must authorize SPIFFE IDs themselves. A valid certificate only proves which workload is calling.

### Risks and Mitigations

- **A rogue trust anchor.** Anyone who can publish a ClusterTrustBundle for `kubernetes.io/service-account-identity` with the local trust-domain labels can mint certificates that authenticate as any service account.
  - **Mitigation:** creating or updating a signer-linked ClusterTrustBundle requires the `attest` verb on the signer ([KEP-3257](https://kep.k8s.io/3257)), and the default policy grants it only to the signer controller. Documentation calls out `attest` on `kubernetes.io/service-account-identity` as a privileged permission, equivalent to the ability to impersonate service accounts.
- **Signer CA key compromise.** An attacker who holds the CA key can mint certificates for any service account.
  - **Mitigation:** the authenticator also requires the referenced pod and service account to exist with matching UIDs. A forged certificate must therefore name a live pod of the target service account, as a stolen pod-bound token must.
  - **Mitigation:** certificates last at most 24 hours, and the CA can be rotated without downtime (see [CA Rotation](#ca-rotation)).
- **Sharing a CA with `--client-ca-file`.** If an operator configures the same CA for `--client-ca-file` and this signer, any certificate that CA issues with a non-empty `Subject` (for example, through a signer bug) would be accepted by the generic certificate authenticator, which maps `CommonName` and `Organization` to a user and groups.
  - **Mitigation:** the signer never sets a `Subject`.
  - **Mitigation:** kube-apiserver keeps the two trust sources isolated, and warns and exposes a metric if they overlap (see [Isolation from the Client CA](#isolation-from-the-client-ca)).
  - **Mitigation:** documentation requires a dedicated CA.
- **Theft of a pod's private key.** An attacker who reads the key from the pod's volume can use the certificate until the pod is deleted or the certificate expires, the same exposure as a stolen token file. This matters more for workloads that run untrusted code, such as AI agents that call tools.
  - **Mitigation:** unlike a token, the key is never sent over the network, so it cannot leak through relying parties, proxies, or logs.
  - **Future work:** keeping the private key out of the pod would remove this exposure, for example by having kubelet or a node agent hold the key and sign on the pod's behalf. That changes how PodCertificateRequest delivers keys for every signer, so it is out of scope here. Nothing in this KEP's certificate profile or authenticator depends on where the key is stored.
- **Trust-domain collisions.** Two clusters with the same trust domain produce indistinguishable SPIFFE IDs.
  - **Mitigation:** documentation requires unique trust domains for federation.
  - **Mitigation:** kube-apiserver never authenticates peer trust domains.
- **Clients that select certificates by acceptable CA.** Clients such as Go's `crypto/tls` only send a client certificate whose issuer appears in the server's list of acceptable CAs.
  - **Mitigation:** kube-apiserver adds the service account trust anchors to the advertised list (see [TLS Handshake](#tls-handshake)).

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
| Validity | `notBefore` is backdated by up to 5 minutes for clock skew. The lifetime is `min(spec.maxExpirationSeconds, 86400)` seconds, so certificates never last longer than 24 hours, as the PodCertificateRequest API requires for `kubernetes.io` signers. |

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

### Signer in kube-controller-manager

#### Configuration

The signer is enabled by the `ServiceAccountCertificateSigner` feature gate. It is configured with the following new kube-controller-manager flags:

| Flag | Description |
| :---- | :---- |
| `--service-account-spiffe-trust-domain` | The SPIFFE trust domain for issued certificates. Defaults to `cluster.local`. |
| `--service-account-certificate-signing-cert` | A PEM file with the signing CA certificate, optionally followed by intermediate certificates. The certificates after the first are appended to each issued chain. |
| `--service-account-certificate-signing-key` | A PEM file with the signing CA's private key. Must be a different file from the certificate. |
| `--service-account-certificate-trust-bundle` | Optional. A PEM file with the trust anchors to publish. Defaults to the root of the signing chain. Setting it lets operators stage a new root before switching to it. |

The flag names avoid `--service-account-signing-key-file`, which kube-apiserver already uses for the service account token signing key. The files are reloaded when they change, as the CSR signing controllers' files are, so CA rotation does not need a restart. If the signing files are not set, the signer controllers do not start.

#### Issuance

The signing controller, `service-account-podcertificaterequest-signing-controller`, watches PodCertificateRequests with `spec.signerName=kubernetes.io/service-account-identity`. For each unissued request it does the following, in order:

1. **Unsupported key type:** if the public key in `spec.stubPKCS10Request` uses a key type the signer does not support, it sets `Denied` with reason `UnsupportedKeyType`. The built-in signer supports every key type that kube-apiserver accepts for PodCertificateRequests. ML-DSA types are supported only when the `PodCertificateMLDSA` feature gate is enabled.
2. **Unrecognized annotations:** if `spec.unverifiedUserAnnotations` is not empty, it sets `Denied` with reason `InvalidUnverifiedUserAnnotations`. This signer defines no annotations.
3. **Stale bindings:** it looks up the pod and service account in its informer caches, falling back to a live read. If either no longer exists, or its UID differs from the request, it sets `Failed`.
4. **Issuance:** otherwise it issues a certificate with the profile above and sets `status.certificateChain`, `notBefore`, `notAfter`, and `beginRefreshAt`.

**Refresh time.** `beginRefreshAt` is set to about half of the lifetime after `notBefore`, with up to 10% random jitter to spread refresh load. It always satisfies the API's requirement of being at least 10 minutes after `notBefore` and at least 10 minutes before `notAfter`.

**Request validation.** The signer relies on kube-apiserver's PodCertificateRequest validation and admission ([KEP-4317](https://kep.k8s.io/4317)). That validation verifies the PKCS#10 signature, and the node authorizer and NodeRestriction ensure that a kubelet can only request certificates for pods bound to its node, with identity fields that match those pods.

#### RBAC

The bootstrap policy adds a controller role, `system:controller:service-account-certificate-signer`, with these permissions:

- `get`, `list`, and `watch` on `pods` and `serviceaccounts`;
- `get`, `list`, and `watch` on `podcertificaterequests`, and `update` on `podcertificaterequests/status`;
- `sign` and `attest` on `signers` named `kubernetes.io/service-account-identity`;
- `create`, `update`, `delete`, `list`, and `watch` on `clustertrustbundles`;
- events.

This mirrors the role of the `kubernetes.io/service-serving` signer from [KEP-6283](https://kep.k8s.io/6283).

#### CA Rotation

Operators rotate the signing CA without downtime:

1. **Stage the new root.** Add the new root to `--service-account-certificate-trust-bundle`. The publisher updates the ClusterTrustBundle, and kube-apiserver and projected trust bundles pick it up.
2. **Switch signing.** Once the bundle has propagated, switch `--service-account-certificate-signing-cert` and `--service-account-certificate-signing-key` to the new CA. New certificates chain to the new root, and existing certificates still verify against the old root.
3. **Remove the old root.** After the maximum certificate lifetime (24 hours) plus propagation time has passed, remove the old root from the trust bundle.

### Trust Anchor Distribution

The publishing controller, `service-account-certificate-clustertrustbundle-publishing-controller`, maintains one ClusterTrustBundle that contains the configured trust anchors, and replaces it when the trust anchors change:

```yaml
apiVersion: certificates.k8s.io/v1
kind: ClusterTrustBundle
metadata:
  # Signer-linked bundle names must start with the signer name, with "/" replaced by ":".
  name: kubernetes.io:service-account-identity:<hash-of-trust-anchors>
  labels:
    certificates.k8s.io/version: live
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
- **`certificates.k8s.io/version`:** always `live` for bundles published by the built-in controller.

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

#### TLS Handshake

When the authenticator is enabled, kube-apiserver makes two changes to its serving TLS configuration:

1. **Request client certificates.** It always requests client certificates (`tls.RequestClientCert`), even if `--client-ca-file` is not set. Verification still happens in the authenticators, not in the handshake, so clients without certificates are unaffected.
2. **Advertise the service account roots.** It adds the subjects of the service account trust anchors to the certificate authorities it advertises in the TLS `CertificateRequest` (`tls.Config.ClientCAs`), alongside the `--client-ca-file` CAs.

The second change is required because clients such as Go's `crypto/tls` only send a client certificate whose issuer appears in that list. The advertisement is a hint for client certificate selection. It does not make the generic certificate authenticator trust these CAs.

#### Authentication Algorithm

The authenticator is a new request authenticator, added to the authenticator chain directly after the existing `--client-ca-file` authenticator.

**Selection.** It acts only on requests whose leaf client certificate has a URI SAN with the `spiffe` scheme and the local trust domain. It ignores all other requests, so they continue to other authenticators.

**Validation.** For selected certificates, it does the following, and rejects the request at the first failure:

1. **Chain:** verify the chain against the trust source pool, using the intermediates the client presented, with the `clientAuth` extended key usage, at the current time.
2. **SPIFFE ID:** require exactly one URI SAN, whose path is `/serviceaccount/<namespace>/<name>` with a valid namespace name and service account name.
3. **PodIdentity extension:** parse the extension. Require its `namespace` and `serviceAccountName` to equal the SPIFFE ID's.
4. **Live objects:** validate the service account and pod with the same rules, and the same informer-backed `ServiceAccountTokenGetter`, that kube-apiserver uses for pod-bound service account tokens:
   - the service account exists, its UID equals `serviceAccountUID`, and it has not been deleted;
   - the pod exists, its UID equals `podUID`, and it has not been deleted.

   As with pod-bound tokens, the node name and UID are passed through to the user info without a node lookup.

Because of step 4, deleting the pod or recreating the service account revokes the certificate immediately, without CRLs or OCSP.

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

client-go gains opt-in support, gated by the client-go feature gate `InClusterServiceAccountCertificates`. While the gate is alpha, workloads enable it with the `KUBE_FEATURE_InClusterServiceAccountCertificates=true` environment variable.

- **Opt-in.** When the gate is enabled and the `K8S_SPIFFE_CREDENTIALS` environment variable is set, `rest.InClusterConfig()` uses the credential bundle at that path as its client certificate. The bundle is the PEM file written by a `podCertificate` projection's `credentialBundlePath`, containing the private key followed by the certificate chain.
- **Rotation.** client-go uses its existing file-based client certificate rotation, which reloads the files and rotates connections when the certificate changes. Reading the key and chain from a single file means client-go never pairs a new key with an old certificate during rotation.
- **No token.** When this mode is used, client-go does not send the service account token.
- **Server trust is unchanged.** client-go still verifies kube-apiserver with the CA bundle at the standard in-cluster path. Pods that disable token automounting must project a kube-apiserver trust bundle at that path themselves, for example the `kubernetes.io/kube-apiserver-serving` ClusterTrustBundle or the `kube-root-ca.crt` ConfigMap.

Beta will align the environment variable's contents with the SPIFFE Filesystem Delivery directory layout once that specification is final. Client libraries only need the credential bundle from it, not its trust anchors.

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

- `k8s.io/kubernetes/pkg/controller/certificates/serviceaccountsigner` (new): certificate profile, lifetime capping, `beginRefreshAt` bounds, deny and fail paths, and file reload.
- `k8s.io/kubernetes/pkg/controller/certificates/clustertrustbundlepublisher`: bundle naming, labels, and updates on trust bundle changes.
- `k8s.io/apimachinery/pkg/apis/asn1`: the `PodIdentity` OID.
- `k8s.io/apiserver/pkg/authentication/request/serviceaccountcert` (new): selection, chain verification, SPIFFE ID parsing, extension parsing, consistency checks, live-object validation, and user info.
- `k8s.io/apiserver/pkg/server/dynamiccertificates`: acceptable-CA advertisement and the `RequestClientCert` setting.
- `k8s.io/kubernetes/pkg/kubeapiserver/authenticator`: authenticator chain placement and client CA overlap detection.
- `k8s.io/client-go/rest`: in-cluster configuration with `K8S_SPIFFE_CREDENTIALS`, with the gate on and off.

#### Integration tests

- `test/integration/serviceaccountcertificates` (new):
  - The signer issues a certificate with the specified profile for a PodCertificateRequest, and denies unsupported key types and unknown annotations.
  - The publisher creates the labeled ClusterTrustBundle.
  - A request made with an issued certificate authenticates as the service account with the specified extras.
  - Deleting the pod, or recreating the service account, makes the certificate stop authenticating.
  - A certificate for another trust domain, or signed by an untrusted CA, does not authenticate.
  - A `--client-ca-file` certificate is not accepted by the service account authenticator, and a service account certificate is not accepted by the `--client-ca-file` authenticator.
  - The serving TLS configuration advertises the service account roots.
  - The client CA overlap metric reports overlapping configurations.
- `test/integration/kubelet/podcertificatemanager_integration_test.go`: extended with the new signer.

#### e2e tests

- `test/e2e/auth/projected_podcertificate.go`: extended so that a pod mounts a `kubernetes.io/service-account-identity` certificate and calls `SelfSubjectReview` with it, and the response names the pod's service account and pod.
- A new test in `test/e2e/auth` runs pod-to-pod mTLS with service account certificates and the projected ClusterTrustBundle, and checks that the server observes the client's SPIFFE ID.

### Graduation Criteria

#### Alpha

- The signer, the trust anchor publisher, the kube-apiserver authenticator, and the client-go support are implemented behind feature gates.
- Unit and integration tests are complete.
- Documentation describes trust domain configuration and the requirement for a dedicated CA.

#### Beta

- e2e tests are complete and stable in testgrid.
- All metrics in this KEP are implemented.
- client-go's credential location is aligned with the SPIFFE Filesystem Delivery layout, or the KEP is updated to explain why not.
- Authentication latency for certificate-authenticated requests is measured. A verification cache is added if needed to keep it comparable to cached token authentication.
- At least one platform has validated a third-party implementation of the signer against the certificate profile.
- Upgrade, downgrade, and re-upgrade are tested manually and documented.
- A decision is recorded on whether `CertificateReview` and kubelet authentication will be proposed in follow-up KEPs.

#### GA

- At least two releases at beta, with feedback from real-world use and no unresolved issues.
- Conformance tests cover certificate authentication to kube-apiserver.

### Upgrade / Downgrade Strategy

- **Upgrade.**
  1. Enable `ServiceAccountCertificateAuthentication` on kube-apiserver.
  2. Configure and enable the signer on kube-controller-manager.
  3. Only then opt workloads in.

  Enabling the signer alone is safe. Pods can use the certificates for pod-to-pod mTLS before kube-apiserver authenticates them.
- **Downgrade.**
  1. Opt workloads out of client-go certificate authentication.
  2. Then disable the kube-apiserver feature gate.

  If the gate is disabled first, workloads that authenticate only with certificates receive `401 Unauthorized`. If the signer is disabled, new PodCertificateRequests for `kubernetes.io/service-account-identity` are not issued, so new pods that mount the projection cannot start, and running pods keep their current certificates until they expire.

### Version Skew Strategy

- **kube-apiserver and kube-controller-manager.** The signer and the authenticator communicate only through the PodCertificateRequest and ClusterTrustBundle APIs, which are GA. A newer kube-controller-manager with an older kube-apiserver issues certificates that work for pod-to-pod mTLS but do not authenticate to kube-apiserver.
- **Kubelet.** Pods that mount the projection need a kubelet that supports `podCertificate` projected volumes. This is an existing PodCertificateRequest requirement, and this KEP adds no kubelet changes.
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
  - Feature gate name: `InClusterServiceAccountCertificates`
  - Components depending on the feature gate: client-go (in workloads)
- [x] Other
  - Describe the mechanism: the signer also requires `--service-account-certificate-signing-cert` and `--service-account-certificate-signing-key`. Workloads opt in per pod through the `podCertificate` projection and `K8S_SPIFFE_CREDENTIALS`.
  - Will enabling / disabling the feature require downtime of the control plane? Changing feature gates and flags requires restarting the affected component.
  - Will enabling / disabling the feature require downtime or reprovisioning of a node? No.

###### Does enabling the feature change any default behavior?

Only in one way: with `ServiceAccountCertificateAuthentication` enabled, kube-apiserver requests client certificates and advertises additional acceptable CAs in TLS handshakes. Clients that don't present certificates are unaffected. Certificates are issued only to pods that mount the projection, and only clients that opt in use them.

###### Can the feature be disabled once it has been enabled (i.e. can we roll back the enablement)?

Yes.

- **Authentication gate:** disabling it makes kube-apiserver stop authenticating service account certificates. Workloads that depend on them must switch back to tokens first.
- **Signer gate:** disabling it stops issuance and renewal. Pods that mount the projection cannot start, and existing certificates expire within 24 hours.
- **ClusterTrustBundles:** published bundles remain until an operator deletes them.

###### What happens if we reenable the feature if it was previously rolled back?

Issuance resumes for pending and new PodCertificateRequests, and kube-apiserver authenticates certificates again. Certificates issued before the rollback that are still valid authenticate again.

###### Are there any tests for feature enablement/disablement?

Yes:

- Unit tests cover the controllers, the authenticator, and client-go with their gates on and off.
- Integration tests verify that kube-apiserver rejects service account certificates when the authentication gate is disabled, and accepts them after it is re-enabled.

### Rollout, Upgrade and Rollback Planning

###### How can a rollout or rollback fail? Can it impact already running workloads?

- **Missing signer configuration.** If the signer is enabled without its CA files, the controllers do not start, and pods that mount the projection stay in `ContainerCreating`.
- **Trust domain mismatch.** If kube-controller-manager and kube-apiserver use different trust domains, every certificate fails authentication.
- **Gate disabled before workloads opt out.** Disabling the authentication gate before workloads opt out breaks those workloads' access to kube-apiserver.

Workloads that don't use the feature are not affected.

###### What specific metrics should inform a rollback?

- **Signer errors:** an increase in `serviceaccount_certificate_signer_requests_total{result="error"}` or `{result="failed"}`.
- **Authentication failures:** an increase in `apiserver_authentication_serviceaccount_certificate_attempts_total` with a result other than `success`.
- **Overlapping trust:** `apiserver_authentication_serviceaccount_certificate_client_ca_overlap` greater than zero.

###### Were upgrade and rollback tested? Was the upgrade->downgrade->upgrade path tested?

Not yet. This will be tested manually before beta, and the results will be recorded here.

###### Is the rollout accompanied by any deprecations and/or removals of features, APIs, fields of API types, flags, etc.?

No. The unimplemented `kubernetes.io/kube-apiserver-client-pod` reservation is removed from the PodCertificateRequest API documentation, but no implementation exists to remove.

### Monitoring Requirements

###### How can an operator determine if the feature is in use by workloads?

- **Certificates issued:** `serviceaccount_certificate_signer_requests_total{result="issued"}` is increasing.
- **Certificates used:** `apiserver_authentication_serviceaccount_certificate_attempts_total{result="success"}` is increasing.
- **Audit logs:** events show `authentication.kubernetes.io/credential-id` values that start with `X509SHA256=` for service account users.

###### How can someone using this feature know that it is working for their instance?

- [x] API .status
  - Other field: PodCertificateRequests for `kubernetes.io/service-account-identity` get the `Issued` condition and a populated `status.certificateChain`.
- [x] Other (treat as last resort)
  - Details: a pod calls `SelfSubjectReview` with its certificate, and the response names its service account, with the pod name and UID in the extras.

###### What are the reasonable SLOs (Service Level Objectives) for the enhancement?

- **Issuance:** 99% of PodCertificateRequests for `kubernetes.io/service-account-identity` are issued within 5 seconds of creation, when the signer is healthy.
- **Authentication:** 99.9% of authentication attempts with a valid, live certificate succeed.

###### What are the SLIs (Service Level Indicators) an operator can use to determine the health of the service?

- [x] Metrics
  - Metric name: `serviceaccount_certificate_signer_requests_total{result}`
  - Metric name: `serviceaccount_certificate_signer_issuance_duration_seconds`
  - Metric name: `apiserver_authentication_serviceaccount_certificate_attempts_total{result}`
  - Metric name: `apiserver_authentication_serviceaccount_certificate_duration_seconds`
  - Components exposing the metric: kube-controller-manager (signer metrics), kube-apiserver (authentication metrics)

###### Are there any missing metrics that would be useful to have to improve observability of this feature?

The following metrics are added by this KEP:

- `serviceaccount_certificate_signer_ca_expiration_timestamp_seconds`: the expiry of the signing CA.
- `apiserver_authentication_serviceaccount_certificate_trust_anchors`: the number of trust anchors loaded.
- `apiserver_authentication_serviceaccount_certificate_client_ca_overlap`: whether the service account trust source overlaps `--client-ca-file`.

### Dependencies

###### Does this feature depend on any specific services running in the cluster?

- **PodCertificateRequest API and `podCertificate` projected volumes ([KEP-4317](https://kep.k8s.io/4317)).**
  - Usage description: issuing and delivering certificates.
  - Impact of its outage on the feature: new certificates are not issued.
  - Impact of its degraded performance or high-error rates on the feature: slower issuance and renewal.
- **ClusterTrustBundle API and projection ([KEP-3257](https://kep.k8s.io/3257)).**
  - Usage description: distributing trust anchors to kube-apiserver and pods.
  - Impact of its outage on the feature: trust anchor changes don't propagate. Already-loaded anchors keep working.
  - Impact of its degraded performance or high-error rates on the feature: delayed CA rotation.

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

###### Will enabling / using this feature result in introducing new API types?

No.

###### Will enabling / using this feature result in any new calls to the cloud provider?

No.

###### Will enabling / using this feature result in increasing size or count of the existing API objects?

- **PodCertificateRequests:** about one per certificate renewal for each participating pod, each up to a few kilobytes. The existing PodCertificateRequest cleaner deletes them.
- **ClusterTrustBundles:** one per trust domain, plus one for each federated peer.

###### Will enabling / using this feature result in increasing time taken by any operations covered by existing SLIs/SLOs?

Requests authenticated with service account certificates add chain verification, which takes tens of microseconds for ECDSA keys, plus cached object lookups. This will be measured before beta.

###### Will enabling / using this feature result in non-negligible increase of resource usage (CPU, RAM, disk, IO, ...) in any components?

- **kube-apiserver:** CPU for chain verification on certificate-authenticated requests. TLS session reuse amortizes handshakes.
- **kube-controller-manager:** CPU for signing, proportional to the issuance rate.

###### Can enabling / using this feature result in resource exhaustion of some node resources (PIDs, sockets, inodes, etc.)?

No. Node-side work is the existing PodCertificateRequest projection.

### Troubleshooting

###### How does this feature react if the API server and/or etcd is unavailable?

- **Issuance:** stops. Existing certificates remain usable for pod-to-pod mTLS until they expire.
- **kube-apiserver authentication:** keeps using its loaded trust anchors and cached objects, and falls back to live lookups exactly as pod-bound token validation does.

###### What are other known failure modes?

- **Trust domain mismatch.**
  - Detection: `apiserver_authentication_serviceaccount_certificate_attempts_total{result="invalid_identity"}` increases. Requests fail with `401 Unauthorized`.
  - Mitigations: make kube-controller-manager's and kube-apiserver's `--service-account-spiffe-trust-domain` match.
  - Diagnostics: kube-apiserver logs at level 4 name the trust domain it expected.
  - Testing: covered by integration tests.
- **Missing or stale trust anchors.**
  - Detection: `{result="untrusted"}` increases, and `apiserver_authentication_serviceaccount_certificate_trust_anchors` is 0.
  - Mitigations: check that the publisher is running and that the ClusterTrustBundle labels match the trust domain.
  - Diagnostics: kube-controller-manager logs from the publishing controller.
  - Testing: covered by integration tests.
- **Signer CA expired or misconfigured.**
  - Detection: `serviceaccount_certificate_signer_requests_total{result="error"}` increases, and `serviceaccount_certificate_signer_ca_expiration_timestamp_seconds` is in the past.
  - Mitigations: rotate the CA.
  - Diagnostics: kube-controller-manager logs from the signing controller.
  - Testing: covered by unit tests.
- **Clients that don't send their certificate.**
  - Detection: requests from opted-in clients are anonymous or rejected, and the attempts metric does not change.
  - Mitigations: check that the server advertises the service account CA, and that the client uses the projected credential bundle.

###### What steps should be taken if SLOs are not being met to determine the problem?

1. **Locate the failing stage.** Check the signer and authentication metrics to see whether issuance or authentication is failing.
2. **Inspect a request.** Look at the conditions on a recent PodCertificateRequest for `kubernetes.io/service-account-identity`.
3. **Check configuration.** Compare the trust domain flags and the ClusterTrustBundle labels.
4. **Read the logs.** Inspect kube-controller-manager and kube-apiserver logs at verbosity 4.

## Implementation History

- 2026-06-03: Pre-KEP "Service Account Certificates" drafted.
- 2026-09-29: KEP-6283 merged, establishing that platform signers carry pod information in extensions rather than in the Subject.
- 2026-12-07: Initial KEP draft.

## Drawbacks

- **Another CA.** The signer adds a CA that operators must provision, protect, and rotate.
- **Trust domain configuration.** Operators must choose and configure a SPIFFE trust domain consistently across components.
- **Handshake changes.** kube-apiserver's TLS handshake changes: it requests client certificates and advertises more CAs, which slightly enlarges the `CertificateRequest` message.
- **Verification cost.** Certificate authentication costs more per request than cached token authentication until a verification cache is added.

## Alternatives

- **Implement the reserved `kubernetes.io/kube-apiserver-client-pod` signer.**
  - Rejected: the certificates are general-purpose SPIFFE workload identities, used for pod-to-pod mTLS and federation as well as for kube-apiserver. A name tied to kube-apiserver clients would mislead relying parties and third-party implementers.
- **Name the signer `kubernetes.io/service-account` (as in the pre-KEP) or `kubernetes.io/service-account-certificates`.**
  - Rejected: `kubernetes.io/service-account` is easy to confuse with existing names for service account tokens, such as the `kubernetes.io/service-account-token` Secret type and the `kubernetes.io/service-account.name` and `kubernetes.io/service-account.uid` Secret annotations.
  - Rejected: a `-certificates` suffix is redundant, because every signer issues certificates. Existing `kubernetes.io` signers are named for what the certificate is for (`kube-apiserver-client`, `kubelet-serving`, `kube-apiserver-serving`, `service-serving`). `kubernetes.io/service-account-identity` follows that pattern: the certificate is the service account's workload identity.
- **Sign workload certificates with the `--client-ca-file` CA.**
  - Rejected: that CA authenticates nodes and control-plane components through `CommonName` and `Organization`. Letting a high-volume, workload-driven issuance path sign with it would make any issuance bug a control-plane credential, and would put workload trust on the same rotation schedule as control-plane trust.
- **Put pod information in the Subject (`CN`, `O`, `uid`).**
  - Rejected for the reasons given in the KEP-6283 review: the Subject is interpreted by the generic certificate authenticator, and pod information belongs in a Kubernetes-specific extension.
- **Encode `PodIdentity` as an ASN.1 `SEQUENCE` instead of JSON.**
  - Considered. JSON, as proposed in the pre-KEP, is easier for relying parties to parse and to extend. The extension is small, so encoding efficiency doesn't matter.
- **Use the SPIFFE path `/ns/<namespace>/sa/<name>`, as some service meshes do.**
  - Rejected: a Kubernetes-defined path, `/serviceaccount/<namespace>/<name>`, avoids implying compatibility with any particular mesh's authorization model.
- **Rely on an external SPIFFE implementation or service mesh.**
  - Rejected as the only option: it adds a mandatory dependency and doesn't integrate with kube-apiserver authentication. This KEP's signer can still be replaced by such an implementation.
- **Authenticate federated trust domains to kube-apiserver.**
  - Deferred: identities from other clusters would need their own username mapping and policy. Admin-configurable SPIFFE authenticators can address this later.

## Infrastructure Needed (Optional)

None.
