# Country packs

A country pack is a data file, `packs/<id>/pack.toml`, that lists the public
hosts of well-known portals of one country (or region) and documents its
certificate profile. Packs contain no code. The edge reads them with
`sinete_packs::packs` (`crates/sinete-packs/src/packs.rs`).

A pack only **offers** applications. Nothing is enabled until the edge
configuration names each application id:

```toml
[[edge.proxy.packs]]
path = "/usr/share/sinete/packs/br-icp/pack.toml"
applications = ["br/ecac", "br/esocial"]
include_draft = false        # default; drafts are refused
observation = []             # ids (among `applications`) in observation mode
```

## Packs in this repository

| Pack | Applications | Confirmed | Notes |
|---|---|---|---|
| `br-icp` | e-CAC with its gov.br login hosts, eSocial, SEFAZ-SP NF-e (production and homologation), NFS-e São Paulo (draft) | 4 of 5 | ICP-Brasil profile in `[certificate_profile]` |
| `es-fnmt` | FNMT-RCM sede, AEAT sede, AEAT procedure hosts | 2 of 3 | FNMT policy OIDs in comments |
| `eu-eidas` | none | — | EU trust list pointers and the ETSI qualified profile, as comments |
| `pt` | Portal das Finanças, acesso.gov.pt, Autenticação.gov | 0 of 3 | Logins use Cartão de Cidadão / Chave Móvel Digital, not TLS client certificates |
| `mx-sat` | SAT CFDI portal, SAT login | 0 of 2 | e.firma signs in the web page (.cer/.key), not a TLS client certificate |

Sinete's proxy can only use a vault certificate where the portal asks for a
**TLS client certificate** (ADR 0001). The Portuguese and Mexican portals
authenticate otherwise, so their entries stay `draft` even where the host is
documented: enabling them would proxy the traffic but no vault certificate
would ever be used.

## Format

Every table rejects unknown fields; a typo is an error, never a silently
ignored entry.

```toml
id = "xx-name"            # required: lowercase letters, digits, '-', ≤ 64
name = "Country · Scheme" # required: display name
locale = "xx-XX"          # optional: BCP 47 locale of the portals
timezone = "Area/City"    # optional: IANA time zone

[certificate_profile]     # optional; today only the ICP-Brasil fields
person_data_oid = "..."
company_cnpj_oid = "..."
company_responsible_oid = "..."

[[application]]
id = "xx/portal"          # required: <namespace>/<name>, each part as the pack id; unique in the pack
name = "Portal"           # required, not empty
hosts = ["www.portal.xx"] # required, at least one; exact names, no wildcards, unique in the pack
port = 443                # optional, default 443
status = "confirmed"      # required: "confirmed" or "draft"
sources = ["https://..."] # required (https://) for confirmed; optional for draft
observe_domains = ["portal.xx"]  # optional: domains recorded in observation mode
renegotiates = false      # optional: the portal asks for the certificate in a TLS 1.2 renegotiation
passthrough_hosts = ["captcha.third.example"]  # optional: see below

[upstream_trust]          # optional
intermediates = ["-----BEGIN CERTIFICATE-----\n..."]  # PEM intermediate CAs
```

`passthrough_hosts` are exact third-party hosts a portal loads resources from
(a captcha script, for example). The edge serves them through the same tunnel
machinery as the application, so the history records them and the browser has
no other path to the internet, but they never get a client certificate and the
vault never lists or signs for them (the vault's parser does not read this
field). The session is verified against the application's first host. A host
may appear once in the whole pack, in `hosts` or in `passthrough_hosts`.
Their names also have to be inside the tenant portal CA's name constraints
(see `docs/upgrade.md`).

`[upstream_trust] intermediates` lists intermediate CA certificates that real
portals fail to send. The edge adds them to the chain a portal sent and then
verifies as usual: the chain must still end at a configured trust anchor, and
name, validity and signatures are still checked. They are never trust anchors.
Take a missing intermediate from the `caIssuers` entry of the portal's leaf
certificate.

Each certificate must be a CA (Basic Constraints `cA = true`) and valid now;
the pack is refused otherwise, so an end-entity or expired certificate cannot
be listed. The intermediates are pack-global: the edge offers all of them when
it builds the chain of any portal of any enabled pack. They only add path
candidates, the chain still has to end at a trust anchor and match the host,
but they are not limited to the hosts of the pack's own applications.

The edge asks for a client certificate only where the portal does: for each
listed host it first opens a connection that sends no certificate. A host that
sends a `CertificateRequest` in the handshake takes the certificate path (the
vault lists, the user chooses if needed, the request is recorded, the vault
signs). A host that does not is served over that connection, without any vault
call, and its record carries no certificate. So a pack can list every host of
a login flow and only the hosts that ask cost a signature.

That first connection is a TLS handshake with the portal, and it can happen
before anything about the request is recorded. It carries no request data (no
header, path or body), but the portal sees a connection from the Edge's
address. To keep that small the Edge remembers the answer, asks or does not ask,
per application and host for ten minutes, so one handshake serves many
tunnels; and each device may have at most four of these handshakes running and
thirty per minute, after which the request gets `429`. The request itself is
recorded before any part of it is sent.

`renegotiates = true` marks a portal whose first handshake has no
CertificateRequest: it sends a HelloRequest after the first request and asks
for the certificate in the second handshake (IIS with per-path
`SslNegotiateCert`). Rustls cannot do that, so the edge reaches only these
applications with the renegotiating connector (`sinete-portal`
`proxy::renegotiate`, backed by AWS-LC's libssl in `sinete-reneg-ffi`): TLS 1.2
only, one renegotiation per connection, and only when the server asks. Every
other application keeps the rustls connector. Measure a portal before setting
the field (one request without credentials shows whether a HelloRequest
follows); a wrong `true` only makes the connection TLS 1.2 only.

The certificate profile fields are shaped for ICP-Brasil (holder data in
`otherName` OIDs). Other profiles (Spanish NIF in `serialNumber`, Mexican RFC
in `x500UniqueIdentifier`, eIDAS semantics identifiers) are written as
comments in their packs until the loader grows generic fields; the edge does
not use the profile yet.

## Rules for `confirmed`

An application is `confirmed` only when **every host** in it is named in a
public document from the portal's owner or another official body (law,
gazette, manual, help page), and that document is in `sources`. A document
that only mentions the portal, or a third-party guide, library or blog post,
is not enough: such entries are `draft` (sources may still be listed, for
reviewers).

Hosts seen in browser traffic but not in documentation are `draft`. The way
to complete a list is to enable the application in **observation mode**
(`observation = ["xx/portal"]` with `include_draft = true` in a test
organization): the edge tunnels and records unlisted hosts under
`observe_domains` without any client certificate, and the recorded history
shows which hosts the full login really uses.

## Contributing a pack or an entry

1. Copy `packs/br-icp/pack.toml` as a template; keep the header comment
   that explains the pack.
2. For each host, cite the source next to the entry (title and URL) and in
   `sources`. Prefer documents on the authority's own domain. Note when a
   page states the address and when it only links to it.
3. Say how the portal authenticates. If it does not ask for a TLS client
   certificate, the entry stays `draft` and the comment says why.
4. Record certificate profile OIDs with their source; mark them as not
   verified when they come from secondary sources.
5. Check the file with the real loader. The `br-icp` pack has a unit test in
   `crates/sinete-packs/src/packs.rs`; for other packs, parse them with
   `sinete_packs::packs::Pack::load` (for example from a test) before opening
   the pull request.
6. In the pull request, list what was confirmed and from which document.
   Moving an entry from `draft` to `confirmed`, or adding a host to a
   confirmed entry, needs a reviewer who checked the source.

Packs are excluded from the spell check (`typos.toml`), because they carry
names in the country's language.
