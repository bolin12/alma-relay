import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac } from 'node:crypto';
import { createServer } from 'node:http';
import {
    AUTO_LOCATION_HINTS,
    BIN,
    ackEagerForWindow,
    b64decode,
    b64encode,
    decodeBinary,
    encodeBinary,
    encodeBinaryPre,
    encodeId,
    formatAck,
    selectLocationHint,
    sha256hex,
    turnCredentials,
    validAutoHint,
    verifyRelayToken,
} from '../shared.mjs';
import { sendWithFetch } from '../apns.mjs';
import { sendFcm } from '../fcm.mjs';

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

describe('v1.8.0 performance fast paths', () => {
    it('encodeBinaryPre & decodeBinary last-ID cache handle repeated, alternating, and empty IDs', () => {
        const ids = ['w1', 'w1', 'w1', 'h99-abc', 'h99-abc', '流-🚀', '流-🚀', '', '', 'w1'];
        for (let i = 0; i < ids.length; i++) {
            const id = ids[i];
            const idBytes = encodeId(id);
            const payload = new Uint8Array([i, 255 - i, i & 0x7f]);
            const frame = encodeBinaryPre(BIN.WBIN, idBytes, payload);
            const dec = decodeBinary(frame);
            assert.equal(dec.kind, BIN.WBIN);
            assert.equal(dec.id, id);
            assert.deepEqual(Array.from(dec.data), Array.from(payload));
        }
    });

    it('formatAck matches JSON.stringify for simple and escaped stream IDs', () => {
        for (const id of ['h1', 'w_42-abc', 'a"b\\c\nd', '流-1', 'x'.repeat(80)]) {
            const got = formatAck(id, 65536);
            assert.equal(got, JSON.stringify({ t: 'ack', id, n: 65536 }));
            assert.deepEqual(JSON.parse(got), { t: 'ack', id, n: 65536 });
        }
    });

    it('ackEagerForWindow keeps 64 KiB at default 1 MiB and scales up to 512 KiB', () => {
        const KiB = 1024;
        assert.equal(ackEagerForWindow(512 * KiB), 64 * KiB);
        assert.equal(ackEagerForWindow(1024 * KiB), 64 * KiB);
        assert.equal(ackEagerForWindow(2048 * KiB), 256 * KiB);
        assert.equal(ackEagerForWindow(4096 * KiB), 512 * KiB);
        assert.equal(ackEagerForWindow(16384 * KiB), 512 * KiB);
        assert.equal(ackEagerForWindow(65536 * KiB), 512 * KiB);
        assert.equal(ackEagerForWindow(Number.NaN), 64 * KiB);
    });

    it('b64encode and b64decode match Buffer and never throw on malformed input', () => {
        for (const len of [0, 1, 2, 3, 17, 4099, 65537]) {
            const bytes = new Uint8Array(len);
            for (let i = 0; i < len; i++) bytes[i] = (i * 37 + 13) & 0xff;
            const b64 = b64encode(bytes);
            assert.equal(b64, Buffer.from(bytes).toString('base64'));
            const back = b64decode(b64);
            assert.equal(back.length, len);
            assert.equal(Buffer.compare(Buffer.from(back), Buffer.from(bytes)), 0);
        }
        assert.doesNotThrow(() => b64decode('@@not!base64@@'));
        assert.doesNotThrow(() => b64decode('abc'));
        assert.doesNotThrow(() => b64decode('='));
    });

    it('caches Cloudflare TURN credentials when TURN_CACHE_S > 0, rotates on token change, and respects 0', async () => {
        let hits = 0;
        const srv = createServer((req, res) => {
            hits++;
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ iceServers: [{ urls: [`turn:t${hits}.example:3478`], username: `u${hits}`, credential: `c${hits}` }] }));
        });
        await new Promise(r => srv.listen(0, '127.0.0.1', r));
        try {
            const { port } = srv.address();
            const base = {
                TURN_PROVIDER: 'cloudflare',
                TURN_API_URL: `http://127.0.0.1:${port}`,
                TURN_KEY_ID: 'kid-1',
                TURN_KEY_API_TOKEN: 'tok-A',
                TURN_TTL: '3600',
            };
            const first = await turnCredentials({ ...base, TURN_CACHE_S: '60' }, 'user-1');
            const second = await turnCredentials({ ...base, TURN_CACHE_S: '60' }, 'user-1');
            assert.equal(hits, 1);
            assert.equal(second.iceServers[0].username, first.iceServers[0].username);

            // Rotating API token invalidates the entry immediately.
            const rotated = await turnCredentials({ ...base, TURN_KEY_API_TOKEN: 'tok-B', TURN_CACHE_S: '60' }, 'user-1');
            assert.equal(hits, 2);
            assert.equal(rotated.iceServers[0].username, 'u2');

            // TURN_CACHE_S=0 bypasses cache on every request.
            await turnCredentials({ ...base, TURN_KEY_API_TOKEN: 'tok-B', TURN_CACHE_S: '0' }, 'user-1');
            assert.equal(hits, 3);
        } finally {
            await new Promise(r => srv.close(r));
        }
    });

    it('sendWithFetch fans out concurrently after token verification and preserves frame order', async () => {
        const signer = {
            async token() {
                return 'jwt-ok';
            },
            invalidate() {},
        };
        const mkToken = i => i.toString(16).padStart(64, '0');
        const notes = Array.from({ length: 6 }, (_, i) => ({ token: mkToken(i + 1), payload: { aps: { alert: `m${i}` } } }));

        let inFlight = 0;
        let maxInFlight = 0;
        const fakeFetch = async url => {
            inFlight++;
            maxInFlight = Math.max(maxInFlight, inFlight);
            const idx = parseInt(url.slice(-2), 16);
            // Reverse completion delay to assert strict output order preservation.
            await new Promise(r => setTimeout(r, (8 - idx) * 8));
            inFlight--;
            return new Response('', { status: 200 });
        };

        // First batch probes note[0], then fans out the remaining 5 concurrently.
        const r1 = await sendWithFetch(signer, 'now.alma.app', notes, fakeFetch);
        assert.deepEqual(
            r1.map(r => r.token),
            notes.map(n => n.token)
        );
        assert.ok(maxInFlight >= 5, `expected concurrent fanout >=5, got ${maxInFlight}`);

        // Second batch with already-verified token fans out all 6 immediately.
        maxInFlight = 0;
        const r2 = await sendWithFetch(signer, 'now.alma.app', notes, fakeFetch);
        assert.deepEqual(
            r2.map(r => r.token),
            notes.map(n => n.token)
        );
        assert.equal(maxInFlight, 6);
    });

    it('sendFcm fans out concurrently and preserves frame order', async () => {
        const sender = {
            endpoint: 'https://fcm.test/messages:send',
            async token() {
                return 'oauth-ok';
            },
        };
        const notes = Array.from({ length: 6 }, (_, i) => ({
            token: `${String(i).padStart(2, '0')}_${'a'.repeat(110)}`,
            payload: { data: { i: String(i) } },
        }));
        let inFlight = 0;
        let maxInFlight = 0;
        const fakeFetch = async (_url, init) => {
            inFlight++;
            maxInFlight = Math.max(maxInFlight, inFlight);
            const parsed = JSON.parse(init.body);
            const idx = Number(parsed.message.data.i);
            await new Promise(r => setTimeout(r, (7 - idx) * 8));
            inFlight--;
            return new Response(JSON.stringify({ name: `projects/p/messages/${idx}` }), { status: 200 });
        };
        const res = await sendFcm(sender, notes, fakeFetch);
        assert.equal(maxInFlight, 6);
        assert.deepEqual(
            res.map(r => r.token),
            notes.map(n => n.token)
        );
        assert.ok(res.every(r => r.status === 200));
    });
});
