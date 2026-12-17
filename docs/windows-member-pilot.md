# Windows x64 member pilot

This is the interactive qualification for [#138]. A gateway smoke, an MSI
lifecycle test, Developer Mode, a preview ZIP or the headless lab in [#132]
does not qualify it. The pilot does not require merging [#132].

## Prepare and record the candidate

1. Prepare a supported, licensed Windows x64 client VM. Install Windows and
   browser updates, verify the edition and activation status, and create a
   standard Windows account for the member. Use a separate administrator
   account for operations that need elevation; run the member journey as the
   standard user. Take a clean snapshot before installing Sinete, creating its
   device profile or exposing the test certificate to the member. Record the
   edition, version and build (`winver`), the browser version and architecture
   (x64 Edge or Chrome), and the endpoint policy in effect. Do not record
   product keys, account passwords or PINs.
2. Use the tagged [release workflow]'s `release` artifact for authorized
   prepublication validation and the published release for the distributed
   download check. If the release artifact expires before validation, record
   the blocker and request a new authorized candidate; do not use a PR
   artifact. Record the tag, source commit, run or release URL, download
   channel, selected MSI name, SHA-256 and Authenticode status (publisher and
   timestamp if signed). Mark the download check blocked until the release is
   published, even if an authorized prepublication test can run. After
   publication, check that a member can obtain the correct MSI and that its
   digest matches the tested bytes.
3. On Windows, compare the downloaded MSI's hash to the matching line in
   `SHA256SUMS` from the same release assembly. Verify [build provenance]
   separately from Authenticode. A good digest or attestation does not make an
   unsigned MSI trusted by endpoint policy. Stop and record a blocker if the
   build is not approved for the VM, verification fails or policy blocks
   download, install or native provider load. Do not change SmartScreen,
   Smart App Control, WDAC or browser policy, or remove download markers.

   ```powershell
   $msi = Get-Item -LiteralPath '.\sinete-windows-x86_64.msi' # use the selected filename
   Get-FileHash -LiteralPath $msi.FullName -Algorithm SHA256
   Get-AuthenticodeSignature -LiteralPath $msi.FullName |
       Select-Object Status, StatusMessage, SignerCertificate, TimeStamperCertificate
   ```

4. Deploy disposable [Custody] from the same release with the Vault and
   Console pinned to the exact registry digest, the candidate gateway
   configuration, a fresh database and a test OIDC IdP. Record the deployed
   image reference, the gateway revision and IdP version. Use a lab HTTPS
   origin reachable from the guest and trusted by its normal system trust
   policy. The loopback defaults in the [local Keycloak lab] cannot serve a
   separate VM as-is. Confirm that the guest can reach the lab origin and the
   IdP over HTTPS without browser certificate warnings before installing the
   MSI. Use distinct disposable member, administrator and auditor accounts and
   separate browser sessions. [Bootstrap the organization] beforehand; do not
   give the member or auditor administrator rights.
5. Import a synthetic RSA A1 test certificate into the Vault through
   **Certificados**. Enable native use for the disposable organization, but
   leave the certificate without any native grant (including organization-wide
   grants). Prepare a disposable HTTPS application that requires TLS client
   authentication and accepts only the test client identity. Do not import
   the test PFX on Windows. Use a compatible test chain and a browser/profile
   where existing policy allows the interactive picker; do not override an
   automatic selection policy. The application must let the tester force a
   new full TLS handshake (no reused connection or TLS resumption). An
   already authenticated page is not evidence of a new signature.

## Run the journey

| Case | Action | Required observation |
| --- | --- | --- |
| First run and expiry | Install the candidate MSI using the normal elevation prompt. Open **Sinete** from Start in the standard user's session. Enter only the lab Vault URL. Let the first pairing code expire without confirming it, then start again. | Record the actual expired-code message and how the member recovers. No manually supplied configuration, device key or CA file. |
| Pair and wait | With a fresh code, open Sinete in the browser, use the member's work SSO test account, and confirm the code in **Computadores**. Do not release yet. | The member sees the pending administrator release state. Record what it says and where the member is directed next. |
| Release without a grant | In a separate session the administrator opens **Computadores** and selects **Liberar** for the member's device. Wait for the app to show the released state, then visit the test application. | Release does not grant access: capture the empty certificate state, what the application shows (including if no picker appears), no authenticated handshake and no successful native-use event for the attempt. Do not expect a policy-denial row if the browser never requested a signature. |
| Grant and use | The administrator opens the test certificate's usage page in **Certificados**, selects the member under **Dar uso nativo**, and publishes. Record the grant's confirmation setting and complete any required prompt as the member. After reconciliation, visit the test application and select the test certificate in the application's Windows-backed picker. | Capture the picker and the application's successful *new* certificate-authenticated connection. A certificate appearing in the picker alone does not pass. |
| Audit | A separate auditor signs in and opens **Histórico** (`/history`); renew the auditor privilege if prompted. Correlate the administrator's grant and the successful native use to the recorded test UTC window, including the actor, certificate/version and device wherever shown. | The auditor can find the matching decision. The Vault records successful native use as `sinete.certificate.used_native`. If it exists in the ledger but the auditor cannot find it in the product, record that as an audit UI failure, not a pass. |
| Withdraw grant | While the member remains signed in and after a successful use, select **Retirar uso nativo**. Immediately start a new full handshake; if the identity is still visible, select it. Then observe the next successful reconciliation. | No new successful signature after withdrawal. Show that the test identity disappears from the member's Windows store and a fresh picker after reconciliation. |
| Revoke device | Re-grant and first establish a new successful use. From the separate admin session revoke the device in **Computadores**. Immediately retry a new full handshake, then let the client process revocation. | No new successful signature after revocation. Record what the member sees and when Sinete-managed identities are removed. A successful handshake before revocation is not a counterexample. |
| Sign out | Re-pair and release as needed, re-establish an authorized certificate, and select **Sair** in the desktop app while the identity is present. | Verify Sinete-managed identities are removed in the member's session, without deleting unrelated certificates. |
| Missing native provider | Use a separate disposable VM snapshot with the same candidate installed. With the lab owner's approval, close the browser and app and unregister only Sinete's provider using the installed `%ProgramFiles%\Sinete\sinete-ksp-setup.exe unregister` as a lab administrator. Launch from Start as the standard member and pair/release with a valid grant if needed. Restore the snapshot after the check. | Record the actual missing-component message and recovery instruction. No usable test identity or successful signature. Do not simulate this by weakening endpoint policy or switching to Developer Mode. |

For cleanup checks, compare the synthetic public certificate thumbprints in
the standard user's `certmgr.msc` (Personal and, where applicable, Intermediate
Certification Authorities) before and after. Use a uniquely issued test chain
and check only Sinete-managed entries; independently trusted certificates
should remain. Record the UTC time of the effective admin action, first fresh
attempt, and disappearance. If the stale identity disappears before it can be
selected, record that no post-change signing request was observed; do not
claim the browser exercised the Vault's denial path. A cached browser result
or network failure is not proof of policy refusal.

## Report and tear down

Post the candidate metadata and a row per case to [#138]: `PASS`, `FAIL`,
`BLOCKED` or `NOT RUN`, UTC time, actual text/screens, application outcome,
matching audit entry and follow-up link, as applicable. Note separately
whether the published download and the candidate VM journey were exercised.
Attach redacted screenshots or short transcripts for the member, admin and
auditor handoffs. File one issue per confirmed UX or packaging failure with
the candidate digest, Windows/app versions if relevant, steps and the
expected versus observed result.

Crop and inspect screenshots before upload. Do not attach PFX files, passwords,
private keys, pairing codes, callback URLs, session material, raw HTTP traces
or complete logs/ledger dumps. Replace identifiers consistently across
evidence so entries can still be matched. Sign out and destroy the disposable
VM snapshots, deployment, accounts and certificate materials according to the
lab's retention policy.

[#138]: https://github.com/ryro-hq/sinete/issues/138
[#132]: https://github.com/ryro-hq/sinete/pull/132
[release workflow]: ../.github/workflows/release.yml
[build provenance]: releases.md#binary-releases
[Custody]: ../deploy/custody-gateway/README.md
[local Keycloak lab]: ../deploy/local-sso/README.md
[Bootstrap the organization]: self-hosted-bootstrap.md
