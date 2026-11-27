# Threat model

Working draft, reviewed on every significant change (STRIDE).

## Assets

1. Private keys of imported certificates.
2. The audit history and the recorded session content.
3. Policies and grants.
4. Users' sessions on government portals.

## Compromise scenarios

| Compromised | Attacker can | What limits the damage |
|---|---|---|
| User's PC | Use that user's sessions, within that user's rules and hours | The key is never on the PC. Periodic reauthentication, device revocation, full history |
| Edge | Request signatures for users with active sessions, within what rules allow | The vault verifies every user token itself. The edge holds no keys and is rate limited |
| Console | See configuration, metadata, and history the compromised role allows | No keys; the vault applies changes only with an admin's passkey signature |
| SSO provider | Log in to the console as an employee | The Sinete passkey is still required to administer, and policies can require it for use |
| Database or bucket copy | Nothing usable | Everything encrypted; KEKs live outside the database |
| Malicious admin | Propose a rule for themselves | Quorum approval, immediate alert, ledger record |
| Curious auditor | Read other people's sessions | Second-person approval to open content; every read is recorded |
| Database superuser | Edit or delete history | The chain breaks and TSA-stamped checkpoints expose the divergence |

## Out of scope for 1.0

- A3 certificates on tokens or smart cards (the key cannot leave the hardware).
- A compromised vault host with root access; mitigated later by enclaves.
