import { createHash, generateKeyPairSync, sign, verify, randomBytes, createPublicKey } from 'node:crypto';

// The issuer signs this exact byte sequence. Length prefixes prevent ambiguous
// field boundaries; the version label prevents reuse in another protocol.
export function signedBody({ id, issuer, holder, birthDay, expiresDay }) {
  return Buffer.concat(['midnight-age-v1', id, issuer, holder, String(birthDay), String(expiresDay)].map((field) => {
    const data = Buffer.from(field, 'utf8');
    const length = Buffer.alloc(4);
    length.writeUInt32BE(data.length);
    return Buffer.concat([length, data]);
  }));
}

export function keyPair() {
  // Node's Ed25519 keys are for the local teaching demo. The Compact circuit
  // uses Jubjub Schnorr, so these keys cannot be passed to that circuit.
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return { publicKey: publicKey.export({ format: 'pem', type: 'spki' }), privateKey: privateKey.export({ format: 'pem', type: 'pkcs8' }) };
}

export function keyId(publicKey) {
  // Hash the canonical DER form, rather than the PEM text (whose whitespace
  // can vary), to identify the same public key consistently.
  return createHash('sha256').update(createPublicKey(publicKey).export({ format: 'der', type: 'spki' })).digest('hex');
}

export function issue({ issuerKeys, holderPublicKey, birthDay, expiresDay, id = randomBytes(16).toString('hex') }) {
  // The holder key ID and expiry are inside the signed body. Changing either
  // after issuance must invalidate the credential.
  const body = { id, issuer: keyId(issuerKeys.publicKey), holder: keyId(holderPublicKey), birthDay, expiresDay };
  return { ...body, issuerPublicKey: issuerKeys.publicKey, signature: sign(null, signedBody(body), issuerKeys.privateKey).toString('base64') };
}

export function verifyCredential(credential, { trustedIssuers, revokedIds, today }) {
  // Signature validity and issuer trust answer different questions: the first
  // proves which key signed; the allowlist says whether we accept that key.
  if (![today, credential.birthDay, credential.expiresDay].every(Number.isSafeInteger)) throw Error('Invalid date');
  if (credential.issuer !== keyId(credential.issuerPublicKey)) throw Error('Issuer key ID mismatch');
  if (!trustedIssuers.has(credential.issuer)) throw Error('Issuer is not trusted');
  if (revokedIds.has(credential.id)) throw Error('Credential is revoked');
  if (today > credential.expiresDay) throw Error('Credential is expired');
  if (credential.birthDay > today) throw Error('Birth date is in the future');
  const signature = Buffer.from(credential.signature, 'base64');
  // Rebuild the body from received claims. Never verify a caller-supplied
  // precomputed digest that could describe different claims.
  if (signature.length !== 64 || !verify(null, signedBody(credential), credential.issuerPublicKey, signature)) throw Error('Invalid issuer signature');
  return true;
}

// A verifier should issue a fresh challenge for each presentation and keep
// track of challenges it has already accepted.
export const requestChallenge = () => randomBytes(32).toString('hex');

export function signPresentation(credential, holderPrivateKey, challenge) {
  // This proves possession of the holder key bound into the issuer's signature.
  // The credential ID and challenge bind the response to one request.
  return sign(null, Buffer.from(`midnight-presentation-v1:${credential.id}:${challenge}`), holderPrivateKey).toString('base64');
}

export function verifyPresentation(credential, holderPublicKey, challenge, holderSignature, policy) {
  // Check issuer authorization and credential status before holder possession.
  verifyCredential(credential, policy);
  if (credential.holder !== keyId(holderPublicKey)) throw Error('Wrong holder');
  if (!/^[0-9a-f]{64}$/.test(challenge)) throw Error('Invalid challenge');
  const message = Buffer.from(`midnight-presentation-v1:${credential.id}:${challenge}`);
  const signature = Buffer.from(holderSignature, 'base64');
  if (signature.length !== 64 || !verify(null, message, holderPublicKey, signature)) throw Error('Invalid holder signature');
  // Approximate year length is adequate for this teaching demo; a real age
  // policy should compare calendar dates, including leap-day birthdays.
  if (policy.today - credential.birthDay < 18 * 365.2425) throw Error('Under 18');
  return true;
}
