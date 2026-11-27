import { keyPair, keyId, issue, requestChallenge, signPresentation, verifyPresentation } from './credential.js';

const issuer = keyPair(); // trusted party 
const holder = keyPair(); // the user
// In a real issuance flow, the issuer checks the person's birth date before
// signing it. A proof cannot make an issuer's false claim true.
const today = Math.floor(Date.now() / 86400000);
const credential = issue({ issuerKeys: issuer, holderPublicKey: holder.publicKey, birthDay: today - 25 * 365, expiresDay: today + 30 });
const policy = { trustedIssuers: new Set([keyId(issuer.publicKey)]), revokedIds: new Set(), today };
// These sets stand in for the public issuer and revocation registries in the
// Compact contract. Removing the key or adding the ID rejects the credential.
const challenge = requestChallenge(); // just 32 random bytes in hex. Since random, fresh each time. Makes sure holder can't replay an old proof
// runs on user device, since it needs privatekey of user. Challenge sent over network
const holderSignature = signPresentation(credential, holder.privateKey, challenge);
// This verifier reads the birth date. Privacy requires a matching Compact
// credential format and an actual Midnight proof transaction.
console.log('Issuer key ID:', credential.issuer);
console.log('Credential held privately:', JSON.stringify(credential, null, 2));
console.log('Verifier result:', verifyPresentation(credential, holder.publicKey, challenge, holderSignature, policy));
console.log('This Node demo checks signatures and policy. It does not create a zero-knowledge proof.');
