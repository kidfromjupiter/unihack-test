// Run: npm run demo        (SMS)
//      npm run demo email  (email)
// Read this file from top to bottom. It plays all three roles in one process:
// service, wallet, and issuer. The last step SIMULATES a Midnight proof.

import { generateKeyPairSync, randomBytes, randomInt, sign, verify } from 'node:crypto';
import {
  CompactTypeField, CompactTypeVector, degradeToTransient, jubjubSampleScalar,
  jubjubSchnorrSign, jubjubSchnorrVerify, jubjubSchnorrVerifyingKey, persistentHash,
} from '@midnight-ntwrk/compact-runtime';

const randomId = () => randomBytes(32).toString('hex');
const fieldType = new CompactTypeVector(2, CompactTypeField);
const credentialType = new CompactTypeVector(4, CompactTypeField);
const commitmentOf = (secret) => persistentHash(fieldType, [1n, secret]);
const nullifierOf = (secret, serial) => Buffer.from(persistentHash(fieldType, [secret, serial])).toString('hex');

// A signature covers a list of clearly separated values. The first value
// names the purpose, so an enrollment signature cannot be used for sign-in.
function message(...values) {
  return Buffer.concat(values.map((value) => {
    const bytes = Buffer.from(String(value));
    const length = Buffer.alloc(4);
    length.writeUInt32BE(bytes.length);
    return Buffer.concat([length, bytes]);
  }));
}
const signWith = (key, ...values) => sign(null, message(...values), key);
const checkWith = (key, signature, ...values) => verify(null, message(...values), key, signature);

function credentialMessage(credential) {
  return [
    credential.channel === 'sms' ? 1n : 2n,
    credential.serial,
    degradeToTransient(credential.commitment),
    BigInt(credential.expiresAt),
  ];
}

export function runDemo(channel = 'sms', say = console.log) {
  if (!['sms', 'email'].includes(channel)) throw Error('Choose sms or email');
  const serviceId = 'demo-service';
  const destination = channel === 'sms' ? '+15550000123' : 'person@example.test';

  //====================================================================================================
  // STEP 1 — ENROLLMENT
  // Wallet: make a new key pair for this service. The private key stays here.
  const walletKey = generateKeyPairSync('ed25519');
  // Service: send a fresh one-time challenge.
  const enrollChallenge = randomId();
  // Wallet: sign the challenge and service ID. Service: check the signature.
  const enrollmentSignature = signWith(walletKey.privateKey, 'enroll', serviceId, enrollChallenge);
  if (!checkWith(walletKey.publicKey, enrollmentSignature, 'enroll', serviceId, enrollChallenge)) throw Error('Enrollment failed');
  // Service: assign a permanent user ID and remember the public key.
  const user = { id: randomId(), publicKey: walletKey.publicKey };
  say('1. Enrolled: service stored the wallet public key beside a user ID.');
  //====================================================================================================

  //====================================================================================================
  // STEP 2 — SIGN-IN
  // A new challenge stops an old signature from being replayed.
  const signInChallenge = randomId();
  const signInSignature = signWith(walletKey.privateKey, 'signin', serviceId, signInChallenge);
  if (!checkWith(user.publicKey, signInSignature, 'signin', serviceId, signInChallenge)) throw Error('Sign-in failed');
  const session = randomId(); // Service would store this with an expiry.
  say('2. Signed in: wallet answered a fresh challenge with its private key.');
  //====================================================================================================

  //====================================================================================================
  // STEP 3 — OTP ISSUANCE
  // Wallet: choose a secret. Send only its commitment to the issuer.
  const walletSecret = BigInt(`0x${randomBytes(31).toString('hex')}`);
  const commitment = commitmentOf(walletSecret);
  // Issuer: knows the destination, sends a code, and checks the entered code.
  const otp = String(randomInt(1_000_000)).padStart(6, '0');
  const deliveredOtp = otp; // Mock delivery: a real issuer would send SMS/email.
  if (deliveredOtp !== otp) throw Error('Wrong OTP');
  // Issuer: sign a credential. It contains NO service ID, request ID, or phone/email.
  const issuerSecret = jubjubSampleScalar(); // dont need to know how jubjubSampleScalar works
  const issuerPublicKey = jubjubSchnorrVerifyingKey(issuerSecret); // dont need to know how jubjubSchnorrVerifyingKey works
  const credential = {
    channel,
    serial: BigInt(`0x${randomBytes(31).toString('hex')}`),
    commitment,
    expiresAt: Date.now() + 10 * 60_000,
  };
  credential.signature = jubjubSchnorrSign(credentialType, credentialMessage(credential), issuerSecret);
  // The issuer's private record contains the destination. The service never gets it.
  const issuerRecord = { destination, credential };
  say(`3. Issued: ${channel} issuer checked an OTP and signed a wallet credential.`);
  //====================================================================================================

  //====================================================================================================
  // STEP 4 — AUTHORIZATION
  // Service: ask for one proof of the requested channel, tied to this session.
  const requestId = randomId();
  const requestSignature = signWith(walletKey.privateKey, 'authorize', serviceId, requestId, channel);
  if (!session || !checkWith(user.publicKey, requestSignature, 'authorize', serviceId, requestId, channel)) throw Error('Wrong account');

  // +++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++
  // ++++++++++++++++++++++ PRIVATE COMPACT CIRCUIT ++++++++++++++++++++
  // +++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++
  //
  // Everything until "receipts.add" below stands in for a PRIVATE Compact
  // circuit. The real circuit is contracts/authorization.compact. This JS code
  // does not make a ZK proof, so do not treat it as private verification.
  if (credential.channel !== channel || credential.expiresAt < Date.now()) throw Error('Credential expired or wrong channel');
  if (!jubjubSchnorrVerify(credentialType, credentialMessage(credential), issuerPublicKey, credential.signature)) throw Error('Bad issuer signature');
  if (!Buffer.from(commitmentOf(walletSecret)).equals(Buffer.from(credential.commitment))) throw Error('Wrong wallet secret');
  const nullifier = nullifierOf(walletSecret, credential.serial);
  const usedNullifiers = new Set(); // Public chain state in the intended design.
  if (usedNullifiers.has(nullifier)) throw Error('Credential already used');
  usedNullifiers.add(nullifier);

  // "receipts" is a pretend public chain result. It records ONLY the channel
  // and request ID, meaning "this request passed the credential checks".
  // It does not contain the destination, OTP, credential, or wallet secret.
  const receipts = new Set();
  receipts.add(`${channel}:${requestId}`);
  //
  // +++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++
  // +++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++

  say('4. Simulated proof: recorded a public receipt; no Midnight transaction happened.');

  // Service: look for its exact request ID and channel in confirmed results.
  // In this demo the Set above substitutes for a real Midnight state lookup.
  const authorized = receipts.has(`${channel}:${requestId}`);
  if (!authorized) throw Error('No matching receipt');
  say('5. Authorized: service found the matching receipt for this signed-in user.');

  return { authorized, channel, userId: user.id, issuerRecord, requestId, nullifier, receipts };
}

if (process.argv[1]?.endsWith('/demo.js')) runDemo(process.argv[2] || 'sms');
