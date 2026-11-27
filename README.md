# Trusted issuers and age claims on Midnight

This repository is an **executable explanation of credential issuance and verification**, plus a compiled Compact circuit for the private age check. The executable demo currently runs in Node; it does **not** generate or submit a zero-knowledge proof. Do not treat its `true` result as a Midnight chain verification.

## Run the working part

Requires Node 22 or later. There are no third-party dependencies.

```sh
npm run demo
npm test
```

The demo creates an issuer Ed25519 key pair and a holder Ed25519 key pair. The issuer signs a credential containing a credential ID, issuer key ID, holder key ID, birth day, and expiry day. The holder signs a fresh verifier challenge. The verifier checks the issuer signature, its trusted-issuer set, revocation set, expiry, holder signature, challenge, and age threshold.

The signed bytes are produced by [`signedBody`](src/credential.js): UTF-8 fields in a fixed order, each preceded by a four-byte big-endian length. `midnight-age-v1` is the domain and format version. Modifying any signed field invalidates the issuer signature. The issuer ID is SHA-256 of the DER-encoded public key, so swapping the supplied public key does not silently change identity.

This uses a simple public-key allowlist as its trust policy. A valid signature means a particular key signed the exact credential body. It does **not** establish that the issuer is honest about someone's birth date. The allowlist is the verifier's independent decision to accept assertions from that key. Removing a key removes trust in its credentials; adding a credential ID to `revokedIds` blocks that one credential. A verifiable credential here is an issuer-signed claim document, not an X.509 certificate or CA chain.

## Where the zero-knowledge proof belongs

On Midnight, the holder would feed the credential and holder secret to a Compact witness on their own machine. A Compact circuit would recompute the signed body, verify the issuer signature against a public trusted key, verify holder possession, check revocation and expiry against public ledger state, and assert `age >= 18`. The compiler produces proving and verifying keys. The holder's proof server creates a proof, and the chain verifies it using the contract's verifying key. The birth date and signatures need not be published. See [Midnight's private-contract guide](https://docs.midnight.network/guides/build-a-private-smart-contract) and [identity overview](https://docs.midnight.network/concepts/identity).

[`contracts/age-gate.compact`](contracts/age-gate.compact) implements the circuit and ledger trust policy. It compiled successfully with Compact 0.36.1, including proving-key generation, but it has **not been deployed or called**. It uses Jubjub signatures, so the current Node Ed25519 credentials cannot be presented to it. The current Node verifier sees the birth date and offers no zero-knowledge privacy. A chain client, matching Jubjub issuer signer, and proof-server transaction integration remain necessary. Midnight's released credential packages use Jubjub Schnorr for their Compact proof checks; using those packages is the preferred direction for the chain integration.

For a chain implementation, pin the Ledger 9 stack to [Compact 0.36.1, runtime 0.21.0, Midnight.js 5.0.1, wallet SDK 2.0.1, and proof server 9.0.2](https://docs.midnight.network/relnotes/ledger-9). The compiler was installed under `/tmp` for validation, and the compiled circuit generated proving assets. The official proof server 9.0.2 passed its `/health` check on Docker. No transaction or local proof was exercised.

## Trust and privacy checklist

| Check | Current Node demo | Intended Compact circuit |
| --- | --- | --- |
| Issuer signed exact claim | Ed25519 `verify` | Jubjub Schnorr verification |
| Issuer trusted | `trustedIssuers` set | Public on-chain issuer-key set |
| Holder owns credential | Fresh Ed25519 challenge response | Holder-secret or signature check in proof |
| Not expired | Verifier-supplied `today` | Chain block-time predicate |
| Not revoked | `revokedIds` set | Public on-chain status set |
| Age at least 18 | Verifier reads birth date | Private predicate in proof |

Credential IDs and revocation entries would be public and linkable if placed directly on chain. A production design needs a privacy-preserving status mechanism and a reviewed holder-binding and replay policy. Midnight's credential libraries explicitly leave issuer trust, status, and freshness policy to the application; [the identity documentation](https://docs.midnight.network/concepts/identity) describes that boundary.
