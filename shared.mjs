// Pieces shared by both relay editions (Node and Cloudflare Workers).
// Everything here uses WebCrypto + standard globals, so it runs unchanged in
// Node >= 20 and inside a Worker.

export const VERSION = '1.7.0';

// ---------------------------------------------------------------------------
// Agent protocol versions (docs/PROTOCOL.md).
//
//   1  JSON text frames only; request bodies arrive whole, base64, in `hreq`.
//   2  Payload bytes travel in binary frames, and request bodies are streamed
//      to the desktop with a per-request credit window.
//   3  Per-stream downstream credit: the relay acknowledges (`ack`) the
//      response body / WebSocket bytes of each stream once they are on their
//      way to the phone, and the desktop keeps at most `window` bytes of a
//      stream unacknowledged. One slow phone then holds back only its own
//      stream, never the agent socket that every other stream shares.
//
// The desktop offers `proto` in `register`; the relay answers the version it
// will speak in `registered`. Either side that never mentions it speaks 1, so
// old desktops on new relays and new desktops on old relays keep working.
// ---------------------------------------------------------------------------
export const PROTOCOL = 3;

/** Negotiated version: the lower of what the desktop offers and the relay allows. */
export function negotiateProtocol(offered, relayMax = PROTOCOL) {
    const n = Math.floor(Number(offered));
    const max = Math.max(1, Math.min(PROTOCOL, Math.floor(Number(relayMax)) || PROTOCOL));
    return Number.isFinite(n) && n >= 2 ? Math.min(n, max) : 1;
}

/** Binary frame kinds (protocol 2). */
export const BIN = Object.freeze({
    HCHUNK: 1, // agent -> relay: response body bytes
    HBODY: 2, // relay -> agent: request body bytes
    WBIN: 3, // both: a binary WebSocket message
    WTEXT: 4, // both: a text WebSocket message, UTF-8
});

/** Request body bytes the relay may send ahead of the desktop's `hack`s. */
export const BODY_WINDOW = 4 * 1024 * 1024;
/** Largest request body slice the relay puts in one frame. */
export const BODY_SLICE = 256 * 1024;

/** Protocol 3: bytes of one stream the desktop may send ahead of the relay's `ack`s. */
export const STREAM_WINDOW = 1024 * 1024;
/** Smallest window a relay may advertise. */
export const MIN_STREAM_WINDOW = 64 * 1024;
const ACK_EAGER = 64 * 1024; // acknowledged at once from this many bytes
const ACK_DELAY_MS = 5; // smaller amounts are batched for this long

/** The window a relay advertises: `kb` from its configuration, or the default. */
export function streamWindow(kb) {
    const n = Math.floor(Number(kb) * 1024);
    return Number.isFinite(n) && n > 0 ? Math.max(MIN_STREAM_WINDOW, n) : STREAM_WINDOW;
}

/**
 * Protocol 3 acknowledgements, coalesced per stream: `send(id, n)` goes out
 * once a stream has ACK_EAGER bytes owed, or ACK_DELAY_MS after the first.
 */
export class AckBatcher {
    constructor(send) {
        this.send = send;
        this.owed = new Map();
        this.timer = null;
    }

    add(id, n) {
        if (!(n > 0)) return;
        const total = (this.owed.get(id) || 0) + n;
        if (total >= ACK_EAGER) {
            this.owed.delete(id);
            this.send(id, total);
            return;
        }
        this.owed.set(id, total);
        this.timer ??= setTimeout(() => this.flush(), ACK_DELAY_MS);
    }

    flush() {
        clearTimeout(this.timer);
        this.timer = null;
        const owed = [...this.owed];
        this.owed.clear();
        for (const [id, n] of owed) this.send(id, n);
    }

    clear() {
        clearTimeout(this.timer);
        this.timer = null;
        this.owed.clear();
    }
}

const textEncoder = new TextEncoder();
export const textDecoder = new TextDecoder();

/** Precomputed byte -> two-char lowercase hex lookup (avoids per-byte arrays in sha256hex). */
const HEX = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, '0'));

/** `[kind:u8][idLength:u8][id:utf8][payload]` */
export function encodeBinary(kind, id, payload) {
    const idStr = String(id);
    const bytes = typeof payload === 'string' ? textEncoder.encode(payload) : payload;
    // Fast path for pure-ASCII stream ids (e.g. "w1-482910", "h42"): avoids an intermediate Uint8Array.
    let ascii = idStr.length <= 255;
    if (ascii) {
        for (let i = 0; i < idStr.length; i++) {
            if (idStr.charCodeAt(i) >= 0x80) {
                ascii = false;
                break;
            }
        }
    }
    if (ascii) {
        const idLen = idStr.length;
        const out = new Uint8Array(2 + idLen + bytes.length);
        out[0] = kind;
        out[1] = idLen;
        for (let i = 0; i < idLen; i++) out[2 + i] = idStr.charCodeAt(i);
        out.set(bytes, 2 + idLen);
        return out;
    }
    const idBytes = textEncoder.encode(idStr);
    if (idBytes.length > 255) throw new Error('frame id too long');
    const out = new Uint8Array(2 + idBytes.length + bytes.length);
    out[0] = kind;
    out[1] = idBytes.length;
    out.set(idBytes, 2);
    out.set(bytes, 2 + idBytes.length);
    return out;
}

/** -> {kind, id, data} (data is a view into `bytes`), or null if malformed. */
export function decodeBinary(bytes) {
    const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    if (view.length < 2) return null;
    const idLen = view[1];
    const dataOff = 2 + idLen;
    if (view.length < dataOff) return null;
    let id = '';
    let ascii = true;
    for (let i = 2; i < dataOff; i++) {
        const c = view[i];
        if (c >= 0x80) {
            ascii = false;
            break;
        }
        id += String.fromCharCode(c);
    }
    if (!ascii) id = textDecoder.decode(view.subarray(2, dataOff));
    return { kind: view[0], id, data: view.subarray(dataOff) };
}

/** Macro-regions used when Cloudflare `LOCATION_HINT=auto` places each desktop near its edge. */
export const AUTO_LOCATION_HINTS = Object.freeze(['apac', 'enam', 'wnam', 'weur']);
const AUTO_HINT_SET = new Set(AUTO_LOCATION_HINTS);

/** Returns a canonical macro-region hint if valid for `auto` mode, else null. */
export function validAutoHint(value) {
    const h = String(value || '').trim().toLowerCase();
    return AUTO_HINT_SET.has(h) ? h : null;
}

/**
 * Picks the nearest Cloudflare Durable Object macro-region from `request.cf`.
 * Keeps 4 macro-regions (`apac`, `enam`, `wnam`, `weur`) so same-region traffic
 * hits local DOs in 1 hop and cross-region fallback probes at most 3 siblings.
 */
export function selectLocationHint(cf, fallback = 'apac') {
    const fb = validAutoHint(fallback) || 'apac';
    const continent = String(cf?.continent || '').trim().toUpperCase();
    switch (continent) {
        case 'AS':
        case 'OC':
            return 'apac';
        case 'EU':
        case 'AF':
            return 'weur';
        case 'SA':
        case 'AN':
            return 'enam';
        case 'NA': {
            const lon = Number(cf?.longitude);
            return Number.isFinite(lon) && lon < -100 ? 'wnam' : 'enam';
        }
        default:
            return fb;
    }
}

/** Phone-facing paths look like /c/<code>/rest?query. Never log the code. */
const CLIENT_PATH = /^\/c\/([A-Za-z0-9_-]{16,128})(\/.*)?$/;

/** Parse `/c/<code>/rest?query` -> {code, rest} or null. */
export function parseClientPath(pathWithQuery) {
    const m = CLIENT_PATH.exec(pathWithQuery || '');
    if (!m) return null;
    return { code: m[1], rest: m[2] || '/' };
}

export const isTokenHash = s => typeof s === 'string' && /^[a-f0-9]{64}$/.test(s);

export async function sha256hex(text) {
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', textEncoder.encode(text)));
    let hex = '';
    for (let i = 0; i < digest.length; i++) hex += HEX[digest[i]];
    return hex;
}

export function b64encode(bytes) {
    let binary = '';
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
        binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
    }
    return btoa(binary);
}

export function b64decode(text) {
    // Node's Buffer.from(b, 'base64') skips characters outside the alphabet
    // instead of failing, so a malformed frame must not throw here either -
    // on the wire that would take down the whole message handler.
    let binary;
    try {
        binary = atob(String(text).replace(/[^A-Za-z0-9+/=]/g, ''));
    } catch {
        binary = ''; // same as Node for input that decodes to nothing
    }
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes;
}

function b64urlDecode(s) {
    const p = s.replace(/-/g, '+').replace(/_/g, '/');
    return b64decode(p + '='.repeat((4 - (p.length % 4)) % 4));
}

/** Constant-time string compare (length leaks, content doesn't). */
export function safeEqual(a, b) {
    const x = textEncoder.encode(String(a));
    const y = textEncoder.encode(String(b));
    if (x.length !== y.length) return false;
    let diff = 0;
    for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
    return diff === 0;
}

/** WebSocket close codes a server may legally send on. */
export function sanitizeCloseCode(code) {
    const n = Number(code);
    if (n === 1000 || (n >= 3000 && n <= 4999)) return n;
    return 1000;
}

/**
 * A WebSocket close frame carries at most 125 bytes, two of them the status
 * code, so the reason has to fit in 123 UTF-8 bytes. A longer one makes
 * `close()` throw — and a throw that a `try` block only ignores leaves the
 * socket open for good. Cut the reason to `max` bytes, on a character
 * boundary.
 */
export function closeReason(reason, max = 120) {
    const text = String(reason ?? '');
    const bytes = textEncoder.encode(text);
    if (bytes.length <= max) return text;
    let end = max;
    while (end > 0 && (bytes[end] & 0xc0) === 0x80) end--; // a continuation byte
    return textDecoder.decode(bytes.subarray(0, end));
}

// ---------------------------------------------------------------------------
// Signed relay tokens (optional, for running one relay for many users).
//
// An HS256 JWT signed with RELAY_TOKEN_SECRET, audience "alma-relay", with a
// `sub` (the user id) and an optional `exp`. Mint them with any JWT library,
// or with `node scripts/mint-token.mjs <user-id>`.
// ---------------------------------------------------------------------------
export const RELAY_AUDIENCE = 'alma-relay';

let cachedVerifyKey = null; // { secret, key }
async function relayVerifyKey(secret) {
    const s = String(secret);
    if (cachedVerifyKey?.secret === s) return cachedVerifyKey.key;
    const key = await crypto.subtle.importKey('raw', textEncoder.encode(s), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
    cachedVerifyKey = { secret: s, key };
    return key;
}

/** Returns the token's claims if it is valid, unexpired and for this relay; else null. */
export async function verifyRelayToken(token, secret) {
    try {
        const parts = String(token || '').split('.');
        if (parts.length !== 3) return null;
        const key = await relayVerifyKey(secret);
        const ok = await crypto.subtle.verify('HMAC', key, b64urlDecode(parts[2]), textEncoder.encode(`${parts[0]}.${parts[1]}`));
        if (!ok) return null;
        const header = JSON.parse(textDecoder.decode(b64urlDecode(parts[0])));
        if (header.alg !== 'HS256') return null;
        const claims = JSON.parse(textDecoder.decode(b64urlDecode(parts[1])));
        if (claims.aud !== RELAY_AUDIENCE) return null;
        // RFC 7519: the current time must be strictly before exp.
        if (typeof claims.exp === 'number' && claims.exp <= Math.floor(Date.now() / 1000)) return null;
        if (!claims.sub) return null;
        return claims;
    } catch {
        return null;
    }
}

/**
 * Who may register a desktop (and mint TURN credentials).
 *   RELAY_TOKEN_SECRET set     -> a valid signed relay token is required
 *   RELAY_REGISTRATION_KEY set -> that shared key is required
 *   neither                    -> open relay (fine for personal use: a desktop
 *                                 is only reachable with its 256-bit code)
 * Returns {ok:true, subject} or {ok:false, message, code}.
 */
export async function authorize(env, presented) {
    if (env.RELAY_TOKEN_SECRET) {
        const claims = await verifyRelayToken(presented, env.RELAY_TOKEN_SECRET);
        if (!claims) return { ok: false, message: env.RELAY_TOKEN_MESSAGE || 'A valid relay token is required', reason: 'Relay token required', code: 4401 };
        return { ok: true, subject: String(claims.sub) };
    }
    if (env.RELAY_REGISTRATION_KEY && !safeEqual(presented || '', env.RELAY_REGISTRATION_KEY)) {
        return { ok: false, message: 'Invalid registration key', reason: 'Invalid registration key', code: 4003 };
    }
    return { ok: true, subject: null };
}

// ---------------------------------------------------------------------------
// TURN credentials for the phone<->desktop WebRTC stream. The relay only mints
// them; media never passes through it. Two providers, picked by TURN_PROVIDER:
//
// coturn (default) — TURN_URLS + TURN_SECRET, the TURN REST API as spoken by
//   coturn's `use-auth-secret`: username "<expiry>:<id>", credential
//   = base64(HMAC-SHA1(secret, username)).
// cloudflare — TURN_KEY_ID + TURN_KEY_API_TOKEN. Cloudflare's managed TURN
//   does not speak that scheme (a key cannot be used with turn.cloudflare.com
//   directly), so the relay mints a short-lived credential through its API and
//   passes the result through.
//
// Both return null when the chosen provider is not configured (the endpoint
// answers 404) and throw when it is configured but the mint failed, so the
// endpoint can answer 502 instead of a misleading 404.
// ---------------------------------------------------------------------------
let cachedTurnKey = null; // { secret, key }
async function turnSignKey(secret) {
    const s = String(secret);
    if (cachedTurnKey?.secret === s) return cachedTurnKey.key;
    const key = await crypto.subtle.importKey('raw', textEncoder.encode(s), { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
    cachedTurnKey = { secret: s, key };
    return key;
}

export async function turnCredentials(env, subject) {
    if (String(env.TURN_PROVIDER || 'coturn').toLowerCase() === 'cloudflare') return cloudflareTurnCredentials(env, subject);
    const urls = String(env.TURN_URLS || '')
        .split(',')
        .map(s => s.trim())
        .filter(Boolean);
    if (urls.length === 0 || !env.TURN_SECRET) return null;
    const ttl = Math.min(86400, Math.max(300, Number(env.TURN_TTL) || 43200));
    const expiresAt = Math.floor(Date.now() / 1000) + ttl;
    // The id only feeds coturn's per-user quota; it is never the account itself.
    const id = (await sha256hex(String(subject || 'anon'))).slice(0, 12);
    const username = `${expiresAt}:${id}`;
    const key = await turnSignKey(env.TURN_SECRET);
    const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, textEncoder.encode(username)));
    return { iceServers: [{ urls, username, credential: b64encode(mac) }], ttl, expiresAt };
}

/**
 * Cloudflare's TURN service mints credentials through
 * POST /v1/turn/keys/<key id>/credentials/generate-ice-servers, answered with
 * `iceServers` ready for RTCPeerConnection — but, unlike the coturn scheme,
 * without a ttl, so the relay adds the one it asked for. TURN_API_URL only
 * exists for tests, which point it at a local stand-in.
 */
async function cloudflareTurnCredentials(env, subject) {
    const keyId = String(env.TURN_KEY_ID || '');
    const token = String(env.TURN_KEY_API_TOKEN || '');
    if (!keyId || !token) return null;
    const ttl = Math.min(86400, Math.max(300, Number(env.TURN_TTL) || 43200));
    // The same pseudonymous id the coturn path uses: it only labels the
    // credential in Cloudflare's analytics, it is never the account itself.
    const id = (await sha256hex(String(subject || 'anon'))).slice(0, 12);
    const base = String(env.TURN_API_URL || 'https://rtc.live.cloudflare.com').replace(/\/+$/, '');
    let res;
    try {
        res = await fetch(`${base}/v1/turn/keys/${encodeURIComponent(keyId)}/credentials/generate-ice-servers`, {
            method: 'POST',
            headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
            body: JSON.stringify({ ttl, customIdentifier: id }),
        });
    } catch (err) {
        throw new Error(`cloudflare turn api unreachable: ${err?.message || err}`);
    }
    if (!res.ok) throw new Error(`cloudflare turn api answered ${res.status}`);
    const body = await res.json().catch(() => null);
    const servers = Array.isArray(body?.iceServers) ? body.iceServers : null;
    if (!servers || servers.length === 0) throw new Error('cloudflare turn api answered no iceServers');
    // Cloudflare lists an alternate port 53 that browsers block, and that
    // many networks drop: a client without trickle ICE waits for it to time
    // out. Every other URL reaches the same service, so leave those out.
    const port53 = url => /:53(\?|$)/.test(String(url));
    const kept = servers
        .map(s => ({ ...s, urls: (Array.isArray(s.urls) ? s.urls : [s.urls]).filter(u => !port53(u)) }))
        .filter(s => s.urls.length);
    return { iceServers: kept.length ? kept : servers, ttl, expiresAt: Math.floor(Date.now() / 1000) + ttl };
}

/** Bearer value of an Authorization header. */
export const bearerOf = header => String(header || '').replace(/^Bearer\s+/i, '').trim();
