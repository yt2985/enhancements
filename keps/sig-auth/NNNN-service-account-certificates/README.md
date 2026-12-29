# KEP-NNNN: Service Account Certificates

<!-- toc -->
- [Release Signoff Checklist](#release-signoff-checklist)
- [Summary](#summary)
- [Motivation](#motivation)
  - [Goals](#goals)
  - [Non-Goals](#non-goals)
- [Proposal](#proposal)
  - [User Stories (Optional)](#user-stories-optional)
    - [Story 1: In-cluster controller without bearer tokens](#story-1-in-cluster-controller-without-bearer-tokens)
    - [Story 2: Pod-to-pod mTLS within and across clusters](#story-2-pod-to-pod-mtls-within-and-across-clusters)
    - [Story 3: Platform-supplied custom signer](#story-3-platform-supplied-custom-signer)
    - [Story 4: Authenticating to kubelet and other relying parties with live pod checks](#story-4-authenticating-to-kubelet-and-other-relying-parties-with-live-pod-checks)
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
    - [Configuration and Trust Source](#configuration-and-trust-source)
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
    - [Trust Anchors, TLS Handshake, and Authentication Flow](#trust-anchors-tls-handshake-and-authentication-flow)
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
  - [ ] (R) [all GA Endpoints](https://github.com/kubernetes/community/pull/1806) must be hit by [Conformance Tests](https://github.com/kubernetes/community/blob/master/contributors/devel/sig-architecture/conformance-tests.md) within one minor version of promotion to GA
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

This KEP proposes a built-in [PodCertificateRequest](https://kep.k8s.io/4317) signer,
`kubernetes.io/service-account-identity`, that issues short-lived
[SPIFFE X.509-SVIDs](https://github.com/spiffe/spiffe/blob/main/standards/X509-SVID.md) to pods.
Each certificate carries the same identity information as a pod-bound service account token:

- a SPIFFE URI SAN, `spiffe://<trust-domain>/serviceaccount/<namespace>/<name>`;
- a non-critical Kubernetes `PodIdentity` X.509 extension naming the pod, service account, and
  node, with their UIDs.

Unlike a token, a certificate identifies the cluster by SPIFFE trust domain rather than issuer URL
and needs no audience because use requires possessing the private key.

kube-controller-manager signs certificates and publishes trust anchors in
[ClusterTrustBundles](https://kep.k8s.io/3257). kube-apiserver authenticates them as the service
account with the same live pod and service account checks used for pod-bound tokens. client-go
gains opt-in support for authenticating in-cluster with the projected certificate. A new
`CertificateReview` API in `authentication.k8s.io` lets kubelet and other relying parties delegate
certificate authentication (including live pod checks) to kube-apiserver, mirroring `TokenReview`.

## Motivation

Service account tokens are bearer credentials: every server a workload calls receives a secret that
can be replayed until it expires or the pod is removed. Audience scoping and short lifetimes limit
exposure, but relying parties still receive a reusable credential.

[KEP-4317](https://kep.k8s.io/4317) (PodCertificateRequests and `podCertificate` projected volumes),
[KEP-3257](https://kep.k8s.io/3257) (ClusterTrustBundles), and [KEP-6283](https://kep.k8s.io/6283)
(`kubernetes.io/service-serving`) established Kubernetes-native certificate issuance and trust
distribution, with private keys generated by kubelet and never leaving the node. However, workload
identity remains incomplete:

- **No workload identity signer:** KEP-4317 reserved `kubernetes.io/kube-apiserver-client-pod` in
  API docs but shipped no signer. Workloads needing certificate identity must deploy external
  systems (SPIRE, service meshes, or custom controllers) that do not integrate with kube-apiserver
  authentication.
- **No workload certificate authenticator:** kube-apiserver's `--client-ca-file` authenticator maps
  `Subject.CommonName`/`Organization` directly to users/groups without live pod checks, and shares
  trust with nodes and control-plane components.
- **No delegated certificate review:** components such as metrics collectors present bearer tokens
  to every kubelet so kubelet can verify them via `TokenReview`, exposing reusable tokens to every
  node. Relying parties cannot ask kube-apiserver whether a certificate's pod is still live.

A built-in `kubernetes.io/service-account-identity` signer, kube-apiserver authenticator, and
`CertificateReview` API give workloads proof-of-possession authentication to kube-apiserver and
kubelet (preserving existing service account RBAC unchanged), standard SPIFFE X.509-SVIDs for
pod-to-pod mTLS and cross-cluster federation, and live pod/service-account revocation for all
relying parties.

### Goals

- Issue short-lived SPIFFE X.509-SVIDs to pods via `podCertificate` projected volumes, carrying the
  service account, pod, and node names and UIDs.
- Authenticate those certificates to kube-apiserver with the same `UserInfo` and live pod/service
  account checks (including deletion leeway) as pod-bound service account tokens, without CRLs.
- Enable pod-to-pod mTLS within a cluster and across clusters via labeled ClusterTrustBundles.
- Support opt-in in-cluster service account certificate authentication in client-go.
- Add `CertificateReview` (`authentication.k8s.io`) so kubelet and other servers can delegate
  certificate authentication and live-object checks to kube-apiserver.
- Authenticate service account certificates on the kubelet API via `CertificateReview`.
- Allow operators to substitute a custom signer for `kubernetes.io/service-account-identity` (for
  example, HSM-backed) without changing kube-apiserver, by sourcing trust from ClusterTrustBundles
  and specifying a strict certificate profile.
- Remain forward-compatible with a future admin-configurable SPIFFE X.509 authenticator for
  external/federated trust domains.

### Non-Goals

- Sharing one SPIFFE trust domain across multiple clusters (each cluster configures its own
  `--service-account-spiffe-trust-domain`; operators wanting a shared trust domain can run a custom
  signer).
- Authenticating certificates from federated/peer trust domains in kube-apiserver, kubelet, or
  `CertificateReview`.
- Exporting trust anchors to external non-Kubernetes services (external controllers can export the
  standard SPIFFE ClusterTrustBundles without changes here).
- Reviewing `--client-ca-file` or authenticating-proxy certificates in `CertificateReview`.
- Enabling delegated certificate authentication in servers other than kube-apiserver and kubelet
  (shared client-side support lives in `k8s.io/apiserver` for other servers to adopt later).
- Automatically injecting service account certificates into pods or replacing automatic token
  injection.
- Changing PodCertificateRequest or ClusterTrustBundle schemas (only the doc comment on
  `PodCertificateRequestSpec.signerName` is updated to document
  `kubernetes.io/service-account-identity` instead of the unimplemented reserved name).

## Proposal

This KEP has five parts, in implementation dependency order:

1. **Signer and trust anchors:** a kube-controller-manager controller
   (`serviceaccount-certificate-signer-controller`) signs `kubernetes.io/service-account-identity`
   PodCertificateRequests and publishes trust anchors in ClusterTrustBundles labeled with the
   cluster's SPIFFE trust domain.
2. **kube-apiserver authentication:** kube-apiserver loads those trust anchors, advertises them in
   TLS handshakes, and authenticates matching client certificates as the named service account.
3. **client-go:** client-go opts in to using the projected certificate files for in-cluster
   authentication instead of the service account token.
4. **CertificateReview API:** kube-apiserver serves `CertificateReview`
   (`authentication.k8s.io/v1alpha1`), applying the same authentication and live-object checks as
   part 2.
5. **kubelet authentication:** kubelet accepts service account certificates on its API and
   authenticates them via `CertificateReview`.

Pods opt in by mounting a `podCertificate` projection for
`kubernetes.io/service-account-identity`; pods that do not opt in are unaffected.

### User Stories (Optional)

#### Story 1: In-cluster controller without bearer tokens

A platform team removes bearer tokens from an in-cluster controller to satisfy compliance rules.
They set `automountServiceAccountToken: false`, project a `kubernetes.io/service-account-identity`
certificate and the kube-apiserver trust bundle, and configure client-go to use the certificate.
kube-apiserver authenticates the controller as `system:serviceaccount:<namespace>:<name>` so
existing RBAC bindings continue working, and revokes access once the pod is terminated/deleted.

#### Story 2: Pod-to-pod mTLS within and across clusters

A gRPC service requires mTLS without deploying a service mesh. Both peers mount their service
account certificate and the `kubernetes.io/service-account-identity` ClusterTrustBundle, then
authorize callers by SPIFFE ID (for example,
`spiffe://cluster-a.example.com/serviceaccount/shop/checkout`).
To federate with `cluster-b.example.com`, a multi-cluster controller copies cluster B's trust
anchors into cluster A as a ClusterTrustBundle labeled with cluster B as peer trust domain; pods
selecting by their workload trust domain trust both clusters without sharing private keys.

#### Story 3: Platform-supplied custom signer

A managed Kubernetes provider keeps CA keys in an external KMS/HSM. It disables the built-in signer
and runs its own controller issuing certificates that conform to the
[Certificate Profile](#certificate-profile) and publishing trust anchors with the labels in
[Trust Anchor Distribution](#trust-anchor-distribution). kube-apiserver and kubelet authenticate
those certificates with no provider-specific code.

#### Story 4: Authenticating to kubelet and other relying parties with live pod checks

A monitoring agent scrapes `/metrics/resource` and `/stats/summary` from 5,000 kubelets. Instead of
sending a replayable service account token to every node, it presents its service account
certificate. Each kubelet verifies the chain locally, calls `CertificateReview` on kube-apiserver
to confirm the pod and service account are still live, caches the result, and authorizes via
`SubjectAccessReview` using existing RBAC rules. Application servers with similar revocation
requirements can call `CertificateReview` directly after completing a TLS handshake.

### Risks and Mitigations

| Risk | Mitigation |
| :--- | :--- |
| **Rogue trust anchor:** publishing a local-domain ClusterTrustBundle for this signer allows minting certificates for any service account. | Writing a signer-linked ClusterTrustBundle requires `attest` on `kubernetes.io/service-account-identity` ([KEP-3257](https://kep.k8s.io/3257)), granted by default only to the signer controller. Docs flag `attest` as equivalent to service account impersonation. |
| **Signer CA key compromise:** an attacker with the CA key can sign arbitrary certificates. | kube-apiserver requires the named pod and service account to exist with matching UIDs and pod bindings (matching bound-token blast radius). Certificates expire within 24 hours and the CA rotates without downtime (see [CA Rotation](#ca-rotation)). |
| **Unauthorized issuance:** any principal with `create` on `podcertificaterequests` in a namespace can request certs for pods in that namespace. | By default only nodes hold this permission, restricted by `NodeRestriction` to pods on that node. Docs flag `create` on `podcertificaterequests` as privileged. |
| **CA shared with `--client-ca-file`:** a signer bug setting `Subject` could mint generic admin/node credentials. | Signer always sets an empty `Subject`; trust pools remain strictly isolated; kube-apiserver logs a warning and increments an overlap metric if any anchor matches or chains to `--client-ca-file` or `--requestheader-client-ca-file`; docs require a dedicated CA. |
| **Private key theft from pod filesystem:** malicious code inside a pod can use the key until pod deletion or cert expiry (same as a token file). | Unlike a token, the private key never traverses the network and cannot leak via relying parties, proxies, or logs. Keeping keys off the pod filesystem (node-held signing) is separate future work and requires no changes to this certificate profile or authenticator. |
| **Trust-domain collisions:** two clusters sharing a trust domain (e.g., default `cluster.local`) produce colliding SPIFFE IDs. | Docs require globally unique trust domains for federated or multi-cluster environments. kube-apiserver, `CertificateReview`, and kubelet authenticate only the local trust domain. |
| **Review without proof of possession:** certificates are public; reviewing a cert from a header/body without TLS verification enables spoofing. | API and client docs mandate reviewing only chains from completed TLS handshakes; kubelet reviews only its own TLS connection's peer chain. |
| **Cached review delays revocation in kubelet:** deleted pods remain authorized in kubelet until cache expiry. | Default `cacheTTL` is 2 minutes (matching `TokenReview` webhook caching) and results are never cached past `notAfter`. |
| **Review load / DoS on kube-apiserver:** kubelets send reviews for uncached chains. | kubelet verifies chains locally against ClusterTrustBundles first, deduplicates concurrent misses, caches normalized chains in a bounded LRU cache, and requests are governed by API Priority and Fairness (load matches `TokenReview`). |
| **Client CA advertisement overflow / selection:** Go's `crypto/tls` requires the server to advertise matching CAs, but TLS caps `certificate_authorities` at 65,535 bytes. | kube-apiserver and kubelet advertise service account roots in `certificate_authorities`, capping advertised Subject DNs at 32 KiB (deterministic order, warning logged on truncation) while keeping all anchors active for verification. |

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
    API->>API: Verify chain, parse SPIFFE ID & PodIdentity, check live pod & service account
```

### Certificate Profile

All implementations of `kubernetes.io/service-account-identity` (built-in or third-party) must
issue certificates matching this profile. Encoding, validation, and strict parsing are implemented
once in a shared library (`k8s.io/apiserver/pkg/authentication/serviceaccount/certificate`) used by
kube-controller-manager, kube-apiserver, kubelet, and third-party signers.

| Field | Requirement |
| :--- | :--- |
| Version | X.509 v3. |
| Serial number | At least 128 bits of cryptographic randomness. |
| Subject | Empty. Pod data lives only in `PodIdentity`, never `CommonName` or `Organization`. |
| Subject Alternative Name | Critical (RFC 5280 requirement for empty Subject). Exactly one URI: `spiffe://<trust-domain>/serviceaccount/<namespace>/<name>`. No DNS, IP, or email SANs. |
| Trust domain grammar | Non-empty, lowercase letters, digits, `.`, `-`, `_`, and a valid Kubernetes label value (at most 63 characters, starting and ending with an alphanumeric character) so it fits ClusterTrustBundle labels. |
| Key Usage | Critical. `digitalSignature`, plus `keyEncipherment` for RSA keys. |
| Extended Key Usage | `serverAuth` and `clientAuth` (per X.509-SVID spec when EKU is present). `serverAuth` lets SPIFFE peers reuse one SVID in either TLS role without risking Service impersonation, because no DNS SANs are present. |
| Basic Constraints | Critical. `CA:FALSE`. |
| Key Identifiers | Subject Key Identifier and Authority Key Identifier present. |
| `PodIdentity` extension | Non-critical. Present once (see [The PodIdentity Extension](#the-podidentity-extension)). |
| Validity | `notBefore = floor(now - 2m)` (truncated to whole seconds for clock skew and PCR status parity); `notAfter = notBefore + min(spec.maxExpirationSeconds, 86400)`, ensuring total validity span never exceeds 24 hours as required by the PCR API for `kubernetes.io` signers. |

### The PodIdentity Extension

The `PodIdentity` extension binds a certificate to one pod instance, enabling pod-scoped
invalidation without CRLs:

- **OID:** `1.3.6.1.4.1.57683.3` (next suffix under Kubernetes' CNCF PEN after user UID
  `1.3.6.1.4.1.57683.2` in `k8s.io/apimachinery/pkg/apis/asn1`).
- **Criticality:** non-critical, so generic SPIFFE verifiers ignore it.
- **Encoding:** a single primitive DER `UTF8String` containing a UTF-8 JSON object. Duplicate
  extensions, duplicate JSON keys, case mismatches, or missing required fields are rejected;
  unknown JSON fields are ignored for forward compatibility.

| JSON field | Source |
| :--- | :--- |
| `namespace` | Pod namespace; must equal the SPIFFE ID namespace. |
| `serviceAccountName` | `spec.serviceAccountName`; must equal the SPIFFE ID name. |
| `serviceAccountUID` | `spec.serviceAccountUID`. |
| `podName` | `spec.podName`. |
| `podUID` | `spec.podUID`. |
| `nodeName` | `spec.nodeName`. |
| `nodeUID` | `spec.nodeUID`. |

Example:

```json
{"namespace":"shop","serviceAccountName":"checkout","serviceAccountUID":"6f0e…","podName":"checkout-7d9c8-x2k4q","podUID":"0b5a…","nodeName":"node-17","nodeUID":"3c1d…"}
```

### Signer in kube-controller-manager

#### Configuration

Enabled by the `ServiceAccountCertificateSigner` feature gate with four kube-controller-manager
flags (avoiding `--service-account-signing-key-file`, which kube-apiserver uses for tokens):

| Flag | Description |
| :--- | :--- |
| `--service-account-spiffe-trust-domain` | Cluster SPIFFE trust domain (default `cluster.local`). Must satisfy the trust domain grammar above. |
| `--service-account-certificate-signing-cert` | PEM file with the signing CA certificate. Uses the first certificate in the file; the built-in generic signer writes `[leaf, signingCert]` into `status.certificateChain`. Custom signers may instead emit multi-level intermediate chains or omit self-signed roots (per SPIFFE X.509-SVID). |
| `--service-account-certificate-signing-key` | PEM file with the signing CA private key (must be a separate file from the certificate). |
| `--service-account-certificate-trust-bundle` | PEM file of trust anchors to publish (may include staged roots during CA rotation). |

All three PEM files must be provided together (matching `kubernetes.io/service-serving`); if none
are set, the controller does not start. Files are dynamically reloaded on change for restart-free
CA rotation.

#### Issuance

`serviceaccount-certificate-signer-controller` runs both the signer (reusing the generic
PodCertificateRequest controller from [KEP-6283](https://kep.k8s.io/6283)) and the trust-anchor
publisher. It relies on kube-apiserver's PCR validation and `NodeRestriction` admission
([KEP-4317](https://kep.k8s.io/4317)) for PKCS#10 proof-of-possession and node scoping, then runs
these checks in order before signing:

| Check | Behavior on failure |
| :--- | :--- |
| Pod existence / UID | Retried with backoff by the generic controller (cleaned up on pod GC). |
| Pod binding (`pod.spec.serviceAccountName`, `pod.spec.nodeName`) | `Denied` (`PodServiceAccountMismatch` / `PodNodeMismatch`), protecting against non-node callers bypassing `NodeRestriction`. |
| Positive expiration (`spec.maxExpirationSeconds <= 0` if set) | `Denied` (`InvalidMaxExpirationSeconds`). |
| Stub PKCS#10 parsing & emptiness (no subject, attributes, or extensions) | `Denied` (`InvalidStubPKCS10Request`), per PCR API rules for built-in signers. |
| Key type (RSA, ECDSA, Ed25519; ML-DSA when `PodCertificateMLDSA` is enabled) | `Denied` (`UnsupportedKeyType`) with supported key types in message. |
| `spec.unverifiedUserAnnotations` non-empty | `Denied` (`InvalidUnverifiedUserAnnotations`); this signer defines none. |
| Service account lookup (informer cache, confirmed via live `get` on miss/mismatch) | `Denied` (`ServiceAccountUIDMismatch`) if SA exists with a different UID; retried with backoff if not yet found. |
| Active signing CA loaded and unexpired | Retriable error (increments `serviceaccount_certificate_signer_requests_total{result="error"}`). |

On success, it populates `status.certificateChain`, `notBefore`, `notAfter`, and
`beginRefreshAt` (at 60% of lifetime, satisfying the API's ≥10m margins for ≥1h certificates).

#### RBAC

When `ServiceAccountCertificateSigner` is enabled, bootstrap policy creates
`system:controller:serviceaccount-certificate-signer-controller` with:

- `get` on `serviceaccounts` (live confirmation read; pod/SA informers use kube-controller-manager's
  shared informers);
- `get`, `list`, `watch` on `podcertificaterequests`, and `update` on
  `podcertificaterequests/status`;
- `sign` and `attest` on `signers` named `kubernetes.io/service-account-identity`;
- `create`, `update`, `delete`, `list`, `watch` on `clustertrustbundles`;
- `create`, `patch`, `update` on `events`.

#### CA Rotation

Zero-downtime rotation follows three steps:

1. **Stage new root:** add the new root to `--service-account-certificate-trust-bundle` and wait
   for ClusterTrustBundle propagation to kube-apiserver, kubelets, and projected volumes.
2. **Switch signing:** update `--service-account-certificate-signing-cert` and
   `--service-account-certificate-signing-key` to the new CA.
3. **Remove old root:** after 24 hours (maximum certificate lifetime) plus propagation time, remove
   the old root from the trust bundle.

### Trust Anchor Distribution

The publisher maintains one ClusterTrustBundle for the local trust domain:

```yaml
apiVersion: certificates.k8s.io/v1
kind: ClusterTrustBundle
metadata:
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

Following the draft [SPIFFE Filesystem Delivery](https://github.com/spiffe/spiffe/pull/376) model:

- `certificates.k8s.io/workload-trust-domain`: trust domain of workloads consuming the bundle.
- `certificates.k8s.io/peer-trust-domain`: trust domain whose certificates the bundle validates.

**Ownership:** the publisher manages only bundles for `kubernetes.io/service-account-identity`
where *both* labels equal the local trust domain. Additional local anchors belong in
`--service-account-certificate-trust-bundle`. Other bundles (such as federated peers or bundles
from a previous trust domain name) are left untouched.

Pods mount both credentials and trust bundles using a projected volume:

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

An operator or multi-cluster controller creates a ClusterTrustBundle with
`spec.signerName: kubernetes.io/service-account-identity`, `workload-trust-domain: <local>`, and
`peer-trust-domain: <peer>` (requiring `attest` on the signer). Pods selecting by
`workload-trust-domain` automatically receive both local and peer roots, while kube-apiserver and
kubelet ignore federated bundles because they filter for `peer-trust-domain=<local>`.

### Authentication to kube-apiserver

#### Configuration and Trust Source

Enabled by the `ServiceAccountCertificateAuthentication` feature gate and
`--service-account-spiffe-trust-domain` (default `cluster.local`, must match
kube-controller-manager).

kube-apiserver builds a dynamic trust anchor pool from ClusterTrustBundles matching
`spec.signerName=kubernetes.io/service-account-identity` and both trust-domain labels equal to the
local trust domain, reading from its shared ClusterTrustBundle informer. Sourcing trust from
ClusterTrustBundles decouples kube-apiserver from the signer implementation and picks up CA
rotations without restarts.

#### TLS Handshake

When enabled, kube-apiserver:

1. Always requests client certificates (`tls.RequestClientCert`), even without `--client-ca-file`;
   verification stays in the authenticator chain so clients without certificates are unaffected.
2. Appends the service account trust anchor Subject DNs to the TLS `CertificateRequest`
   `certificate_authorities` list alongside `--client-ca-file`, so clients like Go's `crypto/tls`
   select and send their service account certificate. To prevent overflowing TLS's 65,535-byte
   `certificate_authorities` limit, advertised Subject DNs from service account anchors are capped
   at **32 KiB**, selected deterministically (sorted by ClusterTrustBundle name, then certificate
   order in the bundle) with a warning logged on truncation. All loaded anchors remain active for
   verification and overlap checks.

#### Authentication Algorithm

The authenticator runs after the front-proxy authenticator and directly before `--client-ca-file`.
Running ahead of `--client-ca-file` prevents valid short-lived service account certificates from
being recorded in `apiserver_client_certificate_expiration_seconds` (which triggers false
`KubeClientCertificateExpiration` alerts) and ensures valid service account certificates are
handled as service accounts even if a CA is accidentally shared.

**Selection:** only leaf certificates with a `spiffe` URI SAN in the local trust domain are
claimed; all other requests pass through. Leaf certificates naming a *different* SPIFFE trust
domain still pass through, but log both trust domains at V(4) and increment
`apiserver_authentication_serviceaccount_certificate_attempts_total{result="other_trust_domain"}`
so trust-domain mismatches are observable.

**Validation (stops at first failure):**

1. **Chain verification:** reject any certificate in the chain with an RSA modulus > 8192 bits
   (matching Go's `crypto/tls` bound against CPU exhaustion); verify the leaf against the local
   trust pool with `clientAuth` EKU at current time, adding only non-self-signed client-presented
   intermediates.
2. **SPIFFE ID:** require exactly one URI SAN matching `/serviceaccount/<namespace>/<name>` with
   valid object names.
3. **`PodIdentity` extension:** parse strictly (single primitive DER `UTF8String`) and confirm
   `namespace` and `serviceAccountName` match the SPIFFE ID.
4. **Live object checks:** using the same informer-backed lookup and deletion rules as pod-bound
   service account tokens:
   - the service account exists with matching `serviceAccountUID` and has not passed the 1-minute
     leeway after `deletionTimestamp`;
   - the pod exists with matching `podUID`, has not passed the 1-minute leeway after
     `deletionTimestamp`, and has `pod.spec.serviceAccountName` and `pod.spec.nodeName` matching
     the certificate.

   The 1-minute deletion leeway matches pod-bound tokens so terminating pods can complete graceful
   shutdown (`preStop` hooks); once removed from API storage, authentication fails immediately.
   Because a signer may be external (or compromised), kube-apiserver explicitly verifies
   `pod.spec.serviceAccountName` and `pod.spec.nodeName` against the already-fetched `Pod`. As with
   pod-bound tokens, no live `Node` lookup is performed, so `nodeUID` is trusted from the signer.

**Failures:** failed checks return an authenticator error and increment
`apiserver_authentication_serviceaccount_certificate_attempts_total` by reason (`untrusted`,
`invalid_identity`, `invalidated`). Subsequent authenticators still run (a valid bearer token on
the same request can still authenticate); if none succeed, kube-apiserver returns `401 Unauthorized`
and never falls back to anonymous.

The same authenticator answers `CertificateReview` requests.

#### User Info

Authenticated certificates produce the exact `UserInfo` of a pod-bound service account token so
RBAC, admission, and audit behave identically:

| Field | Value |
| :--- | :--- |
| Username | `system:serviceaccount:<namespace>:<name>` |
| UID | `serviceAccountUID` |
| Groups | `system:serviceaccounts`, `system:serviceaccounts:<namespace>`, `system:authenticated` |
| Extra `authentication.kubernetes.io/pod-name`, `pod-uid` | From `PodIdentity`. |
| Extra `authentication.kubernetes.io/node-name`, `node-uid` | From `PodIdentity`. |
| Extra `authentication.kubernetes.io/credential-id` | `X509SHA256=<hex SHA-256 of leaf>` (matching the generic X.509 authenticator). |

#### Isolation from the Client CA

- **Separate trust pools:** `--client-ca-file` never trusts service account anchors, and the
  service account authenticator never trusts `--client-ca-file`. (Certificates that fail SA
  validation still continue to `--client-ca-file`, so a dedicated CA remains mandatory.)
- **Overlap detection:** if any service account trust anchor matches or chains to
  `--client-ca-file` or `--requestheader-client-ca-file`, kube-apiserver logs a warning and reports
  the count in `apiserver_authentication_serviceaccount_certificate_client_ca_overlap`.

### client-go Support

Workloads opt in to in-cluster certificate authentication with environment variables:

| Environment variable | Purpose | Stability |
| :--- | :--- | :--- |
| `KUBE_FEATURE_ClientsAllowServiceAccountCertificates=true` | Enables the alpha client-go feature gate (off by default). | Needed only while alpha. |
| `K8S_SPIFFE_CREDENTIALS_BUNDLE=<path>` | Path to combined private key + certificate chain (`credentialBundlePath`). Recommended; takes precedence over separate files. | **Alpha-only** (subject to change before Beta). |
| `K8S_SPIFFE_KEY=<path>` and `K8S_SPIFFE_CERTIFICATE_CHAIN=<path>` | Separate key and chain paths (`keyPath`, `certificateChainPath`); must be set together. | **Alpha-only** (subject to change before Beta). |

- **Opt-in & error handling:** when the gate is enabled and credential variables are set,
  `rest.InClusterConfig()` authenticates with the certificate and sends no bearer token. Workloads
  without these variables continue using tokens unchanged, even once the gate defaults to `true` in
  Beta. Invalid configuration (missing/malformed files, mismatched key/cert, or only one of the
  separate variables set) returns an error instead of silently falling back to a token.
- **Rotation:** uses client-go's file-based TLS reloading. Combined bundles are read in a single
  file read so key and certificate are never mixed across rotations; separate files retry once if a
  mismatch occurs mid-rotation.
- **Precedence & `clientcmd`:** explicit `KUBECONFIG` takes precedence over in-cluster config as
  today. `clientcmd`'s in-cluster loader recognizes enabled SA certificate variables in tokenless
  pods (`automountServiceAccountToken: false`), and clears in-cluster client certificate settings
  when an explicit `--token` / token-file override is supplied.
- **Server trust:** kube-apiserver verification still uses the standard in-cluster CA path. Pods
  with `automountServiceAccountToken: false` must project `kube-root-ca.crt` or the
  `kubernetes.io/kube-apiserver-serving` ClusterTrustBundle there.

In Alpha, `K8S_SPIFFE_*` names the individual files written by a `podCertificate` projection.
Before Beta, client-go will either align with the finalized
[SPIFFE Filesystem Delivery](https://github.com/spiffe/spiffe/pull/376) directory layout or this
KEP will document why not. Other official client libraries (Python, Java, JS, etc.) are out of
scope for Alpha and can adopt the finalized contract in follow-up work.

### CertificateReview API

`CertificateReview` (`authentication.k8s.io/v1alpha1`) is a **cluster-scoped, create-only virtual
resource** (stored nowhere, excluded from admission webhooks and resource quota like `TokenReview`)
that lets relying parties delegate certificate authentication to kube-apiserver.

#### API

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

- `spec.certificateChain` uses a PEM `string` (consistent with
  `PodCertificateRequest.status.certificateChain` and `ClusterTrustBundle.spec.trustBundle`).
  Validation enforces: required, ≤ 64 KiB, 1–10 `CERTIFICATE` PEM blocks separated only by
  whitespace (no PEM headers or non-PEM text), and RSA keys ≤ 8192 bits.
- `audiences` is intentionally omitted because X.509 certificates are proof-of-possession
  credentials without bearer audiences.

Example response:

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

`CertificateReview` runs the exact [Authentication Algorithm](#authentication-algorithm) above
(clearing any caller-supplied `status` first) with no server-side caching:

- **HTTP `201 Created`:** returned for both `authenticated: true` (populated `UserInfo`) and
  `authenticated: false` (`error` explains why: non-SA/wrong-trust-domain certificate, untrusted
  chain, expired cert, or invalidated pod/SA).
- **HTTP `503 Service Unavailable` (`Retry-After: 1`):** returned if kube-apiserver's
  ClusterTrustBundle informer has not synced yet on startup, so delegated callers retry rather than
  caching a transient startup rejection.

#### Authorization and Enablement

- Requires `create` on `certificatereviews` (`authentication.k8s.io`).
- When the `CertificateReview` gate is enabled, bootstrap RBAC grants this permission to
  `system:auth-delegator` (alongside `tokenreviews`) and `system:node` (for kubelet).
- Served when the `CertificateReview` gate (which depends on
  `ServiceAccountCertificateAuthentication`) and
  `--runtime-config=authentication.k8s.io/v1alpha1=true` are both enabled.
- Because `CertificateReview` carries no secret, audit policies may log request bodies.

#### Extensibility

`CertificateReview` evaluates only local service account certificates in this KEP, while staying
forward-compatible with future certificate types across version skew:

1. **Generic shape:** name, request chain, and `UserInfo` are not SA-specific (pod/node details live
   in extras).
2. **Fixed default:** omitting any future type-selection field always evaluates only service account
   certificates, so upgrades never widen what existing callers accept.
3. **Opt-in expansion:** future versions may add an optional request field (e.g.,
   `spec.certificateTypes`) and a response field naming the matched type. Older apiservers ignore
   unknown fields and evaluate only SA certificates, failing safe across skew.

### Authentication to kubelet

kubelet cannot check remote pods directly because `NodeRestriction` limits it to pods on its own
node, so kubelet authenticates service account certificates via `CertificateReview` (mirroring
`TokenReview` webhook auth):

```mermaid
sequenceDiagram
    participant Client as Client pod
    participant Kubelet
    participant API as kube-apiserver
    Client->>Kubelet: TLS handshake with service account certificate
    Kubelet->>Kubelet: Verify & normalize chain against ClusterTrustBundle anchors
    Kubelet->>API: CertificateReview (on cache miss)
    API->>API: Verify chain, SPIFFE ID, PodIdentity, live pod & service account
    API-->>Kubelet: Authenticated UserInfo
    Kubelet->>API: SubjectAccessReview
    API-->>Kubelet: Allowed
    Kubelet-->>Client: Response
```

#### kubelet Configuration

Gated by `KubeletServiceAccountCertificateAuthentication` and configured in `KubeletConfiguration`
(`kubelet.config.k8s.io/v1beta1`):

```yaml
apiVersion: kubelet.config.k8s.io/v1beta1
kind: KubeletConfiguration
authentication:
  serviceAccountCertificate:
    enabled: true
    trustDomain: cluster-a.example.com
    cacheTTL: 2m
```

- `enabled` (default `false`): enables SA certificate auth on the kubelet API. Setting `true` when
  the `KubeletServiceAccountCertificateAuthentication` gate is disabled fails kubelet config
  validation at startup.
- `trustDomain` (default `cluster.local`): must satisfy the trust domain grammar and match
  kube-apiserver's `--service-account-spiffe-trust-domain`.
- `cacheTTL` (default `2m`, including when unset or `0`): cache TTL for review results; negative
  values fail config validation.

#### Trust Anchors, TLS Handshake, and Authentication Flow

- **Trust anchors & TLS:** kubelet watches ClusterTrustBundles filtered by
  `spec.signerName=kubernetes.io/service-account-identity` and both trust-domain labels (nodes
  already have ClusterTrustBundle read access for projected volumes). It requests client
  certificates and dynamically advertises the trust anchors (with the same 32 KiB Subject DN cap)
  alongside `authentication.x509.clientCAFile`, even when `clientCAFile` is unset or
  `ReloadKubeletClientCAFile` is disabled. Updates propagate immediately to serving TLS config.
- **Authenticator pipeline:** installed in kubelet's delegating authenticator (reusable client in
  `k8s.io/apiserver`) after front-proxy and directly before `clientCAFile` (same expiry-histogram
  rationale as kube-apiserver):
  1. **Select:** claim leaf certificates with a `spiffe` URI SAN in `trustDomain`; ignore others.
  2. **Local verification & normalization:** verify the chain against local trust anchors
     (`clientAuth` EKU, RSA ≤ 8192 bits) and keep only `[leaf, verifiedIntermediates...]`, dropping
     extra unrelated certs and the trailing trusted root. Untrusted chains fail locally without
     calling kube-apiserver.
  3. **Cache & review:** look up the SHA-256 hash of the normalized verified chain in a bounded LRU
     expiring cache (default 4,096 entries). On miss, deduplicate concurrent in-flight reviews for
     the same chain, call `CertificateReview` with exponential-backoff retry on transient errors
     and a bounded timeout (30s), and cache the result for `min(cacheTTL, time until notAfter)`.
     Denied reviews always return a non-nil error so requests never fall through to anonymous.
  4. **Authorize:** authorize the returned `UserInfo` (with pod/node extras) via
     `SubjectAccessReview`.
- **Availability:** when kube-apiserver is unreachable or does not serve `CertificateReview`,
  uncached SA certificate requests fail closed; cached entries and other auth methods keep working.
- **Metrics:** kubelet exposes `apiserver_delegated_certificate_authn_request_total{code}` and
  `apiserver_delegated_certificate_authn_request_duration_seconds{code}`, mirroring the existing
  `apiserver_delegated_authn_*` `TokenReview` metrics.

### Relationship to Other Signers

- **`kubernetes.io/service-serving` ([KEP-6283](https://kep.k8s.io/6283)):** issues `serverAuth`-only
  certificates with DNS SANs and no URI SANs or `PodIdentity` extension, so they can never pass the
  service account authenticator. Sharing a CA between both signers is safe if published in both
  bundles, though separate CAs remain simpler operationally.
- **CSR signers (`kubernetes.io/kube-apiserver-client`, `kube-apiserver-client-kubelet`):** use
  `--client-ca-file` trust and are unaffected.

### Test Plan

[x] I/we understand the owners of the involved components may require updates to
existing tests to make this code solid enough prior to committing the changes necessary
to implement this enhancement.

#### Prerequisite testing updates

None.

#### Unit tests

New packages (`serviceaccount/certificate`, `serviceaccountsigner`, `serviceaccountcert`,
`certificatereview`) have unit tests covering the full certificate profile, signer deny/retry and
metric paths, chain/live-object/overlap/cap logic, `CertificateReview` validation and storage, and
delegated LRU/dedup caching. Modified existing packages cover feature-gate toggles, flag/config
validation, client-go bundle/separate-file rotation and `clientcmd` overrides, authenticator chain
ordering, and bootstrap RBAC.

Baseline unit-test coverage of modified existing packages (to be populated when implementation PRs
open):

- `k8s.io/kubernetes/pkg/controller/certificates/podcertssigner`: TBD
- `k8s.io/kubernetes/pkg/controller/certificates/clustertrustbundlepublisher`: TBD
- `k8s.io/kubernetes/pkg/kubeapiserver/authenticator`: TBD
- `k8s.io/kubernetes/pkg/kubeapiserver/options`: TBD
- `k8s.io/client-go/rest`, `transport`, `tools/clientcmd`: TBD
- `k8s.io/kubernetes/pkg/apis/authentication/validation`: TBD
- `k8s.io/apiserver/pkg/authentication/authenticatorfactory`: TBD
- `k8s.io/kubernetes/cmd/kubelet/app` and `pkg/kubelet/apis/config/validation`: TBD
- `k8s.io/kubernetes/plugin/pkg/auth/authorizer/rbac/bootstrappolicy`: TBD

#### Integration tests

- `test/integration/serviceaccountcertificates` (new):
  - End-to-end issuance, ClusterTrustBundle publication, and kube-apiserver authentication with
    expected `UserInfo` extras and denial of unknown annotations.
  - Pod deletion (after leeway) and service account recreation invalidate certificates; untrusted
    CAs, wrong trust domains, and cross-CA isolation (`--client-ca-file`) are enforced.
  - TLS CA advertisement, trust-anchor rotation across ClusterTrustBundle updates, and client-CA
    overlap metric reporting.
  - client-go in-cluster loading and live rotation reload for both combined bundles and separate
    key/chain files.
  - `CertificateReview` success/denial paths, RBAC enforcement, and `404` when gate or API version
    is disabled.
  - Delegated kubelet-style authentication (including padded-chain normalization, deleted-pod
    rejection, and immediate TLS CA propagation on ClusterTrustBundle rotation).
- `test/integration/kubelet/podcertificatemanager_integration_test.go`: extend with
  `kubernetes.io/service-account-identity` before Beta.

#### e2e tests

- Extend `test/e2e/auth/projected_podcertificate.go`: pod mounts a
  `kubernetes.io/service-account-identity` certificate and checks identity via `SelfSubjectReview`.
- Add `test/e2e/auth` tests for: (1) pod-to-pod mTLS verifying peer SPIFFE ID with the projected
  ClusterTrustBundle; (2) scraping kubelet `nodes/metrics` with a service account certificate and
  verifying denial after removing RBAC; (3) `CertificateReview` returning service account, pod, and
  node identity.

### Graduation Criteria

All five component feature gates target Alpha together in v1.39. If API review or scale validation
for `CertificateReview` / kubelet needs additional time, the core gates
(`ServiceAccountCertificateSigner`, `ServiceAccountCertificateAuthentication`,
`ClientsAllowServiceAccountCertificates`) may graduate to Beta ahead of `CertificateReview` and
`KubeletServiceAccountCertificateAuthentication`.

#### Alpha

- All five components implemented behind their feature gates, with `CertificateReview` at
  `authentication.k8s.io/v1alpha1`.
- Unit and integration tests passing.
- Docs covering trust-domain setup, dedicated CA requirement, and TLS proof-of-possession rules.

#### Beta

- e2e tests complete and stable in TestGrid; all KEP metrics implemented.
- client-go credential contract aligned with finalized SPIFFE Filesystem Delivery (or KEP updated
  with rationale).
- kube-apiserver certificate verification latency benchmarked; verification cache added if needed.
- At least one third-party signer validated against the certificate profile.
- Manual upgrade → downgrade → re-upgrade tested and recorded in PRR.
- `CertificateReview` promoted to `authentication.k8s.io/v1beta1` (disabled by default per beta API
  policy), and kubelet review scale/latency measured on a large cluster.

#### GA

- At least two releases in Beta with real-world feedback and no unresolved issues.
- `CertificateReview` at `authentication.k8s.io/v1`.
- Conformance tests cover kube-apiserver SA certificate authentication and `CertificateReview`.

### Upgrade / Downgrade Strategy

- **Upgrade:** (1) Enable `ServiceAccountCertificateAuthentication` on kube-apiserver (plus
  `CertificateReview` and `--runtime-config=authentication.k8s.io/v1alpha1=true` if using
  kubelet/delegated auth); (2) configure and enable the signer on kube-controller-manager (safe to
  enable standalone for pod-to-pod mTLS); (3) enable kubelet gate/config node pool by node pool;
  (4) opt workloads in.
- **Downgrade:** reverse order—opt workloads back to tokens, disable kubelet cert auth, then
  disable kube-apiserver gates/API version and signer. Disabling kube-apiserver auth first returns
  `401` to cert-only clients; disabling the signer prevents new opted-in pods from starting and
  lets running pods' certs expire within 24h.

### Version Skew Strategy

- **kube-apiserver ↔ kube-controller-manager:** communicate solely through GA
  `PodCertificateRequest` and `ClusterTrustBundle` APIs. A newer KCM with an older apiserver still
  supports pod-to-pod mTLS.
- **kubelet projection:** requires a kubelet supporting `podCertificate` volumes (existing PCR
  requirement).
- **kubelet auth ↔ kube-apiserver:** kubelets up to n-3 without this feature keep accepting tokens,
  so kubelet clients must retain token fallback during node rollouts. Enabling cert auth on kubelet
  against an apiserver without `CertificateReview` rejects cert-authenticated requests.
- **client-go:** opting in against an apiserver without the authenticator yields `401 Unauthorized`.

## Production Readiness Review Questionnaire

### Feature Enablement and Rollback

###### How can this feature be enabled / disabled in a live cluster?

- [x] Feature gate (also fill in values in `kep.yaml`)
  - Feature gate name: `ServiceAccountCertificateSigner`
  - Components depending on the feature gate: `kube-controller-manager` (depends on
    `ClusterTrustBundle`, `PodCertificateRequest`)
- [x] Feature gate (also fill in values in `kep.yaml`)
  - Feature gate name: `ServiceAccountCertificateAuthentication`
  - Components depending on the feature gate: `kube-apiserver` (depends on `ClusterTrustBundle`)
- [x] Feature gate (also fill in values in `kep.yaml`)
  - Feature gate name: `CertificateReview`
  - Components depending on the feature gate: `kube-apiserver` (depends on
    `ServiceAccountCertificateAuthentication`)
- [x] Feature gate (also fill in values in `kep.yaml`)
  - Feature gate name: `KubeletServiceAccountCertificateAuthentication`
  - Components depending on the feature gate: `kubelet` (depends on `ClusterTrustBundle`)
- [x] Feature gate (also fill in values in `kep.yaml`)
  - Feature gate name: `ClientsAllowServiceAccountCertificates`
  - Components depending on the feature gate: `client-go` (in workloads)
- [x] Other
  - Describe the mechanism: signer also requires its three CA/bundle flags; `CertificateReview` also
    requires `--runtime-config=authentication.k8s.io/v1alpha1=true`; kubelet also requires
    `authentication.serviceAccountCertificate.enabled: true`; workloads opt in per pod via volume
    projection and client-go env vars.
  - Will enabling / disabling the feature require downtime of the control plane? Requires rolling
    restart of modified control-plane components.
  - Will enabling / disabling the feature require downtime or reprovisioning of a node? No; kubelet
    restart does not restart running pods.

###### Does enabling the feature change any default behavior?

Only when enabled:

- kube-apiserver (and kubelet when configured) requests client certificates in TLS handshakes and
  advertises service account trust anchors; clients without client certificates are unaffected.
- `system:auth-delegator` and `system:node` gain `create` on `certificatereviews`.

Pods without `podCertificate` projections and client-go workloads without credential env vars are
unchanged (even after `ClientsAllowServiceAccountCertificates` defaults to `true` in Beta).

###### Can the feature be disabled once it has been enabled (i.e. can we roll back the enablement)?

Yes, by disabling the gates/config and restarting components in downgrade order (workloads →
kubelet → kube-apiserver `CertificateReview` & `ServiceAccountCertificateAuthentication` → signer).
Published ClusterTrustBundles remain until deleted by an operator.

###### What happens if we reenable the feature if it was previously rolled back?

Issuance resumes for pending/new PodCertificateRequests, and still-valid previously issued
certificates authenticate again.

###### Are there any tests for feature enablement/disablement?

Yes: unit tests cover gate on/off in KCM, kube-apiserver, kubelet, and client-go; integration tests
verify kube-apiserver auth rejection when disabled and `404` on `CertificateReview` when either the
gate or API version is disabled. Live enable → disable → re-enable e2e testing is planned for Beta.

### Rollout, Upgrade and Rollback Planning

###### How can a rollout or rollback fail? Can it impact already running workloads?

- Missing signer CA files: signer controller does not start; opted-in pods stay `ContainerCreating`.
- Trust domain mismatch across KCM, kube-apiserver, or kubelet: cert-authenticated requests fail
  with `401`.
- Disabling apiserver auth or `CertificateReview` before workloads/kubelets opt out: cert-only
  requests fail with `401` (in kubelet after `cacheTTL`).

Workloads not using the feature are unaffected.

###### What specific metrics should inform a rollback?

- Elevated `serviceaccount_certificate_signer_requests_total{result=~"error|denied"}`.
- Elevated `apiserver_authentication_serviceaccount_certificate_attempts_total{result!="success"}`.
- Non-zero `apiserver_authentication_serviceaccount_certificate_client_ca_overlap`.
- Elevated kubelet `apiserver_delegated_certificate_authn_request_total{code!="201"}`.

###### Were upgrade and rollback tested? Was the upgrade->downgrade->upgrade path tested?

Not yet; will be tested manually and recorded here before Beta.

###### Is the rollout accompanied by any deprecations and/or removals of features, APIs, fields of API types, flags, etc.?

No. Only the unimplemented `kubernetes.io/kube-apiserver-client-pod` doc comment is replaced.

### Monitoring Requirements

###### How can an operator determine if the feature is in use by workloads?

- Increasing `serviceaccount_certificate_signer_requests_total{result="issued"}`,
  `apiserver_authentication_serviceaccount_certificate_attempts_total{result="success"}` (`source`
  is `tls` or `review`), and kubelet `apiserver_delegated_certificate_authn_request_total`.
- Audit events showing `authentication.kubernetes.io/credential-id` starting with `X509SHA256=` on
  `system:serviceaccount:*` users.

###### How can someone using this feature know that it is working for their instance?

- [x] API .status
  - Condition name: `Issued` on `PodCertificateRequest` with populated `status.certificateChain`.
  - Other field: `CertificateReview` returns `status.authenticated: true` with the pod's service
    account.
- [x] Other (treat as last resort)
  - Details: pod calls `SelfSubjectReview` (or kubelet `nodes/metrics` with RBAC) using its
    certificate and receives its service account identity and pod extras.

###### What are the reasonable SLOs (Service Level Objectives) for the enhancement?

- **Issuance:** 99% of `kubernetes.io/service-account-identity` PodCertificateRequests issued
  within 5s when the signer is healthy.
- **Authentication:** 99.9% of valid, live service account certificate attempts succeed in
  kube-apiserver and (when kube-apiserver is available) in kubelet.

###### What are the SLIs (Service Level Indicators) an operator can use to determine the health of the service?

- [x] Metrics
  - Metric name:
    - `serviceaccount_certificate_signer_requests_total{result}` (`issued`, `denied`, `error`)
    - `serviceaccount_certificate_signer_issuance_duration_seconds`
    - `serviceaccount_certificate_signer_ca_expiration_timestamp_seconds`
    - `apiserver_authentication_serviceaccount_certificate_attempts_total{result, source}`
      (`result`: `success`, `untrusted`, `invalid_identity`, `invalidated`, `other_trust_domain`;
      `source`: `tls`, `review`)
    - `apiserver_authentication_serviceaccount_certificate_duration_seconds{result}`
    - `apiserver_authentication_serviceaccount_certificate_trust_anchors`
    - `apiserver_authentication_serviceaccount_certificate_client_ca_overlap`
    - `apiserver_delegated_certificate_authn_request_total{code}`
    - `apiserver_delegated_certificate_authn_request_duration_seconds{code}`
  - Components exposing the metric: `kube-controller-manager` (first 3), `kube-apiserver` (next 4),
    `kubelet` / delegated apiservers (last 2).

###### Are there any missing metrics that would be useful to have to improve observability of this feature?

- **Per-trust-domain failure counters:** intentionally omitted from
  `apiserver_authentication_serviceaccount_certificate_attempts_total` to avoid unbounded label
  cardinality from arbitrary untrusted client certificates (mismatched trust domains are logged at
  V(4) instead).
- **kubelet review cache hit/miss ratio:** not included in Alpha because cache misses are already
  visible via `apiserver_delegated_certificate_authn_request_total`; will be evaluated if Beta
  scale testing shows cache sizing needs tuning.

### Dependencies

###### Does this feature depend on any specific services running in the cluster?

- **PodCertificateRequest API & `podCertificate` volumes ([KEP-4317](https://kep.k8s.io/4317)):**
  outage halts new issuance/renewal; degradation slows issuance.
- **ClusterTrustBundle API & projection ([KEP-3257](https://kep.k8s.io/3257)):** outage halts
  trust-anchor updates while loaded anchors keep working; degradation delays CA rotation.
- **kube-apiserver `CertificateReview` (for kubelet auth):** outage causes kubelet to reject
  uncached cert requests (tokens keep working); degradation slows first request per cert per node.

### Scalability

###### Will enabling / using this feature result in any new API calls?

- **kube-controller-manager:** watches PodCertificateRequests filtered by signer name; one status
  update per issuance (~2/day per opted-in pod); reads pods/SAs from shared informers (live `get`
  on SA only on cache miss/mismatch); writes ClusterTrustBundle only on CA change.
- **kube-apiserver:** reuses its existing shared ClusterTrustBundle informer (no new API watch) and
  existing informer-backed pod/SA getter; zero writes.
- **kubelet:** opens a dedicated ClusterTrustBundle watch filtered by signer name and trust-domain
  labels; sends at most one `CertificateReview` per unique verified chain per `cacheTTL` (e.g., one
  collector scraping 5,000 nodes ≈ 42 QPS at 2m TTL, matching `TokenReview`).

###### Will enabling / using this feature result in introducing new API types?

Yes: `CertificateReview` (`authentication.k8s.io/v1alpha1`), cluster-scoped, create-only virtual
resource (0 stored objects).

###### Will enabling / using this feature result in any new calls to the cloud provider?

No.

###### Will enabling / using this feature result in increasing size or count of the existing API objects?

- **PodCertificateRequests:** ~1 per renewal per opted-in pod (a few KiB each), garbage-collected
  by the existing PCR cleaner.
- **ClusterTrustBundles:** 1 for the local trust domain, plus 1 per federated peer.

###### Will enabling / using this feature result in increasing time taken by any operations covered by existing SLIs/SLOs?

- **kube-apiserver:** adds X.509 chain verification (tens to hundreds of microseconds for ECDSA)
  plus cached pod/SA lookups per request; benchmarked before Beta.
- **kubelet:** uncached cert requests wait one `CertificateReview` RTT (same as `TokenReview`).

###### Will enabling / using this feature result in non-negligible increase of resource usage (CPU, RAM, disk, IO, ...) in any components?

- **kube-apiserver:** CPU for chain verification (TLS session reuse amortizes handshakes).
- **kube-controller-manager:** signing CPU proportional to issuance rate.
- **kubelet:** chain verification CPU and memory for the bounded 4,096-entry review cache.

###### Can enabling / using this feature result in resource exhaustion of some node resources (PIDs, sockets, inodes, etc.)?

No. Node usage is bounded by existing PCR projections and kubelet's 4,096-entry LRU cache.

### Troubleshooting

###### How does this feature react if the API server and/or etcd is unavailable?

- **Issuance:** stops; existing certificates continue working for pod-to-pod mTLS until expiry.
- **kube-apiserver:** continues with loaded trust anchors and cached objects, matching bound tokens.
- **kubelet:** serves cached cert results until expiry, then fails closed until apiserver recovers.

###### What are other known failure modes?

- **Trust domain mismatch (KCM ↔ kube-apiserver):**
  - Detection: `attempts_total{result="other_trust_domain"}` rises; `trust_anchors` is often `0`.
  - Mitigations: align `--service-account-spiffe-trust-domain` across KCM and kube-apiserver.
  - Diagnostics: kube-apiserver V(4) logs record presented vs. expected trust domain.
  - Testing: unit and integration tests.
- **Missing/stale trust anchors:**
  - Detection: `attempts_total{result="untrusted"}` rises and `trust_anchors == 0`.
  - Mitigations: verify signer controller health and ClusterTrustBundle labels.
  - Diagnostics: `serviceaccount-certificate-signer-controller` logs.
  - Testing: integration tests.
- **Expired/misconfigured signing CA:**
  - Detection: `serviceaccount_certificate_signer_requests_total{result="error"}` rises and
    `ca_expiration_timestamp_seconds` is in the past.
  - Mitigations: rotate CA files.
  - Diagnostics: `serviceaccount-certificate-signer-controller` logs.
  - Testing: unit tests.
- **Client not sending certificate:**
  - Detection: opted-in client requests hit anonymous/401 with zero change in `attempts_total`.
  - Mitigations: verify server advertises the SA CA and client env vars point to projected files.
  - Diagnostics: client TLS logs and server `certificate_authorities` cap warnings.
  - Testing: integration tests.
- **`CertificateReview` disabled or kubelet trust-domain mismatch:**
  - Detection: kubelet `apiserver_delegated_certificate_authn_request_total{code="404"}` rises (API
    disabled), or kubelet returns `401` with zero review metrics (trust-domain mismatch).
  - Mitigations: enable `CertificateReview` + `authentication.k8s.io/v1alpha1` on apiserver, or
    align kubelet `trustDomain`.
  - Diagnostics: kubelet error logs.
  - Testing: unit and integration tests.

###### What steps should be taken if SLOs are not being met to determine the problem?

1. Check signer, kube-apiserver, and kubelet metrics to isolate issuance vs. auth vs. review.
2. Inspect `PodCertificateRequest` conditions or submit a failing chain to `CertificateReview`.
3. Verify matching trust domains across KCM, kube-apiserver, kubelet, and ClusterTrustBundle labels.
4. Inspect component logs at verbosity 4.

## Implementation History

- 2026-12: Initial provisional KEP covering signer, kube-apiserver auth, client-go,
  `CertificateReview`, and kubelet auth, targeting Alpha in v1.39.

## Drawbacks

- **Additional CA lifecycle:** operators must provision, secure, and rotate a dedicated workload CA.
- **Cross-component trust-domain config:** trust domain must match across KCM, kube-apiserver, and
  kubelet.
- **TLS handshake overhead:** servers request client certs and advertise SA trust anchors (capped at
  32 KiB of Subject DNs).
- **Per-request verification CPU:** without a verification cache, kube-apiserver verifies the chain
  on each request (~100 µs ECDSA P-256 / ~800 µs P-384 vs. ~1–2 µs cached bearer token; chains
  carrying a self-signed root also incur extra verification work in front-proxy). A verification
  cache is evaluated before Beta.
- **Multi-SIG review scope:** bundling `CertificateReview` and kubelet requires SIG-Auth, API
  Review, and SIG-Node sign-off.

## Alternatives

- **RFC 8705 mTLS certificate-bound access tokens:** binds existing service account JWTs (`cnf` /
  `x5t#S256`) to the client cert, preserving JWT audiences and OIDC discovery. Rejected because it
  still requires minting/rotating/transmitting bearer tokens alongside certificates, lacks broad
  proxy/mesh support for pod-to-pod mTLS, and does not produce standalone standard SPIFFE
  X.509-SVIDs.
- **OIDC-style X.509 discovery (reusing `--service-account-issuer`):** would avoid trust-domain
  configuration and automate federation discovery. Rejected because no TLS library or service mesh
  implements it (defeating standard SPIFFE interop) and many clusters block relying parties from
  reaching the issuer URL.
- **Reuse `--client-ca-file` CA:** rejected because any signer bug with a non-empty `Subject` could
  impersonate control-plane/node identities, and it couples workload and control-plane CA rotation.
- **Rely solely on external SPIFFE / service mesh:** rejected as the only option because it adds a
  heavy mandatory dependency without native kube-apiserver auth; custom signers remain supported.
- **Authenticate federated trust domains in kube-apiserver:** deferred because receiving clusters
  cannot read remote pods/SAs for live `PodIdentity` revocation and need configurable username
  mapping. Keeping `PodIdentity` non-critical and scoping the built-in authenticator strictly to the
  local trust domain leaves room for a future configurable SPIFFE authenticator (which must reject
  the local trust domain so revoked local certs cannot bypass live checks).
- **Local-only verification in kubelet (no `CertificateReview`):** rejected because
  `NodeRestriction` prevents kubelet from reading pods on other nodes, so deleted pods would keep
  authenticating until certificate expiry.
- **Reuse `TokenReview` for certificates:** rejected because `spec.token` is secret-handled and
  `audiences` do not apply, muddying audit policies and authorization.
- **Split `CertificateReview` and kubelet into a separate KEP:** considered to narrow review scope.
  Kept together so `CertificateReview` is designed alongside its primary consumer (kubelet) and
  addresses the major bearer-token exposure on kubelet APIs; feature gates may still graduate
  independently if needed.
- **Review all kube-apiserver certificate types in `CertificateReview`:** deferred because
  front-proxy certs depend on HTTP headers, exposing `--client-ca-file` node/admin identities needs
  dedicated security review and opt-in, and multi-authenticator overlap requires ordering rules. The
  [Extensibility](#extensibility) rules allow opt-in expansion later.

Smaller naming and encoding choices considered:

| Option | Decision & Rationale |
| :--- | :--- |
| Signer name `kubernetes.io/kube-apiserver-client-pod` | Rejected: misleading for general-purpose SPIFFE mTLS/federation identities. |
| Signer name `kubernetes.io/service-account` or `-certificates` | Rejected: former collides with SA token naming; `-certificates` is redundant with existing signer names (`service-serving`, `kube-apiserver-client`). |
| Pod info in X.509 `Subject` (`CN`/`O`/`uid`) | Rejected (per KEP-6283): `Subject` is interpreted by the generic `--client-ca-file` authenticator. |
| `PodIdentity` as ASN.1 `SEQUENCE` instead of JSON | Rejected: JSON is far easier for relying parties to parse and extend; size overhead is negligible. |
| SPIFFE path `/ns/<ns>/sa/<name>` | Rejected: `/serviceaccount/<namespace>/<name>` avoids implying compatibility with any specific service mesh's authz model. |
| `certificates.k8s.io/version: live` trust-bundle label | Deferred: single value adds no consumer benefit; CA rotation already uses one multi-root bundle. |
| API name `ServiceAccountCertificateReview` | Rejected: generic `CertificateReview` supports future opt-in certificate types without a second API. |

## Infrastructure Needed (Optional)

None.
