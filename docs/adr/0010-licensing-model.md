# 10. Licensing model

Status: accepted

## Context

ADR 0007 chose the licenses: AGPL-3.0-only for the server and Apache-2.0 for
the shared and PC-side code. Ryro will also offer Sinete as a hosted service,
and the code stays open source for organizations that run their own.

The AGPL does not stop a third party from hosting Sinete. It requires that
party to publish its changes. A license that forbids hosting, such as the
Elastic License 2.0, is not open source by the Open Source Initiative's
definition. Grafana Labs keeps its server open source under the AGPL and
relies on three more pieces: a contributor license agreement, a trademark
policy and commercial licenses.

## Decision

Keep the licenses of ADR 0007 and add the pieces that were missing.

- **Default license.** A file that is not in an Apache-2.0 crate or in
  `proto/` is AGPL-3.0-only. This covers documentation, deployment files and
  country packs, which had no stated license.
- **Wire contracts.** `proto/` and `sinete-proto` move from AGPL-3.0-only to
  Apache-2.0. A client written by someone else can use the contracts and the
  generated code without becoming AGPL. Ryro wrote all of this code, so no
  one else has to agree to the change.
- **Contributor license agreement.** A contribution from outside Ryro is
  merged only after its author agrees to `CLA.md`. The author keeps the
  copyright and gives Ryro a license that includes the right to sublicense.
- **Trademark policy.** `TRADEMARKS.md` reserves the Sinete name and logo.
  A fork or a hosted service run by someone else needs its own name.
- **Commercial licenses.** Ryro can license the server under other terms to
  an organization that cannot meet the AGPL.

No license that restricts hosting is adopted.

## Consequences

- Sinete stays open source. A third party may host it, under its own name,
  and must publish its changes to the server.
- Ryro can keep the code that only its hosted service needs, such as sign-up
  and billing, outside this repository. This holds while every outside
  contribution comes with the agreement, so the agreement has to be in place
  before the first one.
- `sinete-proto` depends only on permissively licensed crates, and the rule
  that Apache-2.0 crates never depend on AGPL-3.0 crates now applies to it.
- Third-party dependencies stay permissive (`deny.toml`), so none of them
  limits how Ryro licenses the server.
- Agreement is recorded by a checkbox in the pull request. A tool that blocks
  the merge without it is a later step.
- Registering the trademark and naming a contact for commercial licenses are
  outside this repository.
