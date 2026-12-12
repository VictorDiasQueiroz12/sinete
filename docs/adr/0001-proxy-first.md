# 1. Filter by site on the server (proxy first)

Status: accepted

This records the original proxy flow. [ADR 0016](0016-native-first-vault-boundary.md)
describes the native flow now on `main` and proposes retiring the legacy
deployment without transferring its portal guarantees to native signing.

## Context

To block a certificate outside e-CAC we must know, for each signature, which
site it is for. A TLS client signature covers only a handshake hash. A
virtual token on the PC can only report the site the PC claims.

## Decision

The main mode is a TLS proxy on the server (the edge), used only for the
policy's domains. The edge connects to the portal itself, verifies its
certificate, and asks the vault to sign the handshake hash. The virtual token
(KSP, PKCS#11) arrives in phase 4 for desktop programs, decided by signed
executable and attested device, not by site.

## Consequences

- Site filtering cannot be bypassed from the PC, and the history records
  every request.
- PCs need the company CA and a PAC file.
- Portals that renegotiate TLS 1.2 need a client that renegotiates: the edge uses AWS-LC's libssl (BoringSSL lineage, the same libcrypto as rustls) for the applications the pack marks `renegotiates`, in `sinete-reneg-ffi` (decision record G14).
