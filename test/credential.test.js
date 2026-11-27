import test from 'node:test';
import assert from 'node:assert/strict';
import { keyPair, keyId, issue, requestChallenge, signPresentation, verifyPresentation } from '../src/credential.js';

function fixture(birthDay = 10000) {
  const issuer = keyPair(), holder = keyPair(), today = 21000;
  const credential = issue({ issuerKeys: issuer, holderPublicKey: holder.publicKey, birthDay, expiresDay: 22000 });
  const challenge = requestChallenge();
  const holderSignature = signPresentation(credential, holder.privateKey, challenge);
  const policy = { trustedIssuers: new Set([keyId(issuer.publicKey)]), revokedIds: new Set(), today };
  const check = (c = credential, h = holder, ch = challenge, sig = holderSignature) => verifyPresentation(c, h.publicKey, ch, sig, policy);
  return { credential, holder, policy, check };
}

test('valid issued claim and holder proof', () => assert.equal(fixture().check(), true));
test('altered claim fails issuer signature', () => { const f = fixture(); assert.throws(() => f.check({ ...f.credential, birthDay: 9000 }), /signature/); });
test('untrusted issuer fails', () => { const f = fixture(); f.policy.trustedIssuers.clear(); assert.throws(() => f.check(), /not trusted/); });
test('revoked credential fails', () => { const f = fixture(); f.policy.revokedIds.add(f.credential.id); assert.throws(() => f.check(), /revoked/); });
test('expired credential fails', () => { const f = fixture(); f.policy.today = 23000; assert.throws(() => f.check(), /expired/); });
test('underage holder fails', () => { const f = fixture(15000); assert.throws(() => f.check(), /Under 18/); });
test('wrong holder fails', () => { const f = fixture(); assert.throws(() => f.check(f.credential, keyPair()), /Wrong holder/); });
test('new challenge rejects old response', () => { const f = fixture(); assert.throws(() => f.check(f.credential, f.holder, requestChallenge()), /holder signature/); });
