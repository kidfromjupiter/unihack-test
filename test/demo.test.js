import test from 'node:test';
import assert from 'node:assert/strict';
import { runDemo } from '../src/demo.js';

for (const channel of ['sms', 'email']) {
  test(`${channel} walkthrough completes without sharing a request identifier with the issuer`, () => {
    const result = runDemo(channel, () => {});
    assert.equal(result.authorized, true);
    assert.ok(result.receipts.has(`${channel}:${result.requestId}`));
    assert.notEqual(result.issuerRecord.credential.serial.toString(), result.nullifier);
    assert.equal(result.issuerRecord.destination.includes('@'), channel === 'email');
    const issuerRecord = JSON.stringify(result.issuerRecord, (_, value) => typeof value === 'bigint' ? value.toString() : value);
    assert.equal(issuerRecord.includes(result.requestId), false);
    assert.equal(issuerRecord.includes(result.nullifier), false);
  });
}

test('unknown channel is rejected', () => assert.throws(() => runDemo('pigeon', () => {}), /Choose sms or email/));
