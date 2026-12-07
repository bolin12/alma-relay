import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac } from 'node:crypto';
import {
    AUTO_LOCATION_HINTS,
    BIN,
    decodeBinary,
    encodeBinary,
    selectLocationHint,
    sha256hex,
    turnCredentials,
    validAutoHint,
    verifyRelayToken,
} from '../shared.mjs';

function signJwt(secret, payload) {
    const b64u = obj => Buffer.from(JSON.stringify(obj)).toString('base64url');
    const body = `${b64u({ alg: 'HS256', typ: 'JWT' })}.${b64u(payload)}`;
    const sig = createHmac('sha256', secret).update(body).digest('base64url');
    return `${body}.${sig}`;
}

describe('binary framing fast path', () => {
    it('round-trips ASCII and multi-byte UTF-8 stream ids with binary and string payloads', () => {
        const raw = new Uint8Array([0, 1, 2, 255, 128]);
        for (const id of ['h1', 'w42-987654', '流-🚀-9']) {
            const encBin = encodeBinary(BIN.WBIN, id, raw);
            const decBin = decodeBinary(encBin);
            assert.equal(decBin.kind, BIN.WBIN);
            assert.equal(decBin.id, id);
            assert.deepEqual(Array.from(decBin.data), Array.from(raw));

            const encTxt = encodeBinary(BIN.WTEXT, id, 'hello 世界');
            const decTxt = decodeBinary(encTxt);
            assert.equal(decTxt.kind, BIN.WTEXT);
            assert.equal(decTxt.id, id);
            assert.equal(Buffer.from(decTxt.data).toString('utf8'), 'hello 世界');
        }
        assert.equal(decodeBinary(new Uint8Array([1])), null);
        assert.equal(decodeBinary(new Uint8Array([1, 5, 97, 98])), null);
    });
});

describe('sha256hex LUT', () => {
    it('matches node:crypto sha256 exactly', async () => {
        for (const input of ['', 'abc', 'token-0123456789abcdef', '中文测试']) {
            const got = await sha256hex(input);
            const want = createHash('sha256').update(input).digest('hex');
            assert.equal(got, want);
        }
    });
});

describe('WebCrypto key caching & rotation', () => {
    it('invalidates cached HS256 verification key when secret rotates', async () => {
        const exp = Math.floor(Date.now() / 1000) + 600;
        const tokA = signJwt('secret-A', { sub: 'u1', aud: 'alma-relay', exp });
        const tokB = signJwt('secret-B', { sub: 'u2', aud: 'alma-relay', exp });
        assert.equal((await verifyRelayToken(tokA, 'secret-A'))?.sub, 'u1');
        assert.equal(await verifyRelayToken(tokA, 'secret-B'), null);
        assert.equal((await verifyRelayToken(tokB, 'secret-B'))?.sub, 'u2');
        assert.equal((await verifyRelayToken(tokA, 'secret-A'))?.sub, 'u1');
    });

    it('invalidates cached TURN HMAC-SHA1 key when secret rotates', async () => {
        const a = await turnCredentials({ TURN_URLS: 'turn:t.test:3478', TURN_SECRET: 'k1' }, 'u1');
        const b = await turnCredentials({ TURN_URLS: 'turn:t.test:3478', TURN_SECRET: 'k2' }, 'u1');
        assert.notEqual(a.iceServers[0].credential, b.iceServers[0].credential);
    });
});

describe('multi-region selectLocationHint', () => {
    it('maps continents and NA longitude into canonical macro-regions', () => {
        assert.deepEqual(AUTO_LOCATION_HINTS, ['apac', 'enam', 'wnam', 'weur']);
        assert.equal(selectLocationHint({ continent: 'AS' }), 'apac');
        assert.equal(selectLocationHint({ continent: 'OC' }), 'apac');
        assert.equal(selectLocationHint({ continent: 'EU' }), 'weur');
        assert.equal(selectLocationHint({ continent: 'AF' }), 'weur');
        assert.equal(selectLocationHint({ continent: 'SA' }), 'enam');
        assert.equal(selectLocationHint({ continent: 'NA', longitude: '-122.4' }), 'wnam');
        assert.equal(selectLocationHint({ continent: 'NA', longitude: '-74.0' }), 'enam');
        assert.equal(selectLocationHint({ continent: 'NA' }), 'enam');
        assert.equal(selectLocationHint(undefined, 'weur'), 'weur');
        assert.equal(selectLocationHint({ continent: 'T1' }, 'invalid'), 'apac');
        assert.equal(validAutoHint(' WNAM '), 'wnam');
        assert.equal(validAutoHint('auto'), null);
    });
});
