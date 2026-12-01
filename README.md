# One-file auth walkthrough

Read [src/demo.js](src/demo.js) from top to bottom. It puts the wallet, service,
and issuer steps in one file, in the order they happen. The separate
[Compact contract](contracts/authorization.compact) is the intended Midnight
proof rule; Compact is a different language and cannot run inside the JS file.

```sh
npm ci
npm run demo        # SMS
npm run demo email  # email
npm test
```

The five printed steps mean:

1. **Enroll:** wallet creates a service-specific key; service stores its public key.
2. **Sign in:** wallet signs a new challenge with the same private key.
3. **Issue:** SMS/email issuer sends an OTP and signs a credential after checking it.
4. **Simulate proof:** JS checks the credential and adds a *receipt* to a `Set`.
5. **Authorize:** service finds its request ID in that receipt set.

A **receipt** here means “this request passed.” It contains the requested
channel (`sms` or `email`) and the service's random request ID. It does not
contain the phone number, email address, OTP, or credential. The demo's Set is
only a stand-in for Midnight's public contract state. **This demo generates no
ZK proof and submits no transaction.** Since all three parties run in one
process, it also does not provide real privacy isolation. The issuer record and
service result have no shared credential identifier, which illustrates the
intended protocol, but end-to-end collusion resistance is not verified here.

The issuer must know the phone number or email address to send the OTP. It
does not see the service ID, request ID, or enrolled account key. The wallet
keeps a secret and receives a credential signed by the issuer. The intended
Compact circuit privately checks the signature and secret, then records the
request ID and channel in public state. The service would check that confirmed
state for its own pending request.

To make this a real Midnight implementation, wire the wallet to the local
proof server and deploy the contract, then replace the demo's `receipts` Set
with a confirmed contract-state lookup. The required matching versions are in
Midnight's [Ledger 9 compatibility guide](https://docs.midnight.network/relnotes/ledger-9).
