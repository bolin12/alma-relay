// Alma Relay — Cloudflare Workers + Durable Objects edition.
//
// Same reverse-tunnel wire protocol as the Node edition (index.mjs); see
// docs/PROTOCOL.md for the frame reference. One Durable Object per desktop,
// named by its token hash:
//
//   desktop agent ──WSS /agent?th=<sha256>──▶ TunnelDO ◀── /c/<token>/* ── phone
//
// Both the agent socket and bridged phone sockets are server-accepted via the
// WebSocket Hibernation API, so an idle pairing costs ~nothing: the runtime
// auto-answers the agent's keepalive pings without waking the DO.
//
// Free-plan friendly: SQLite-backed DO class. The only storage write is the
// shared APNs provider token, once per TOKEN_TTL_MS (see apnsTokens).

import { DurableObject } from 'cloudflare:workers';
import { SharedApnsToken, apnsSignerFromEnv, apnsTopic, sendWithFetch } from '../apns.mjs';
import { fcmSenderFromEnv, deliverPush } from '../fcm.mjs';
import {
    AUTO_LOCATION_HINTS,
    BIN,
    AckBatcher,
    BODY_SLICE,
    BODY_WINDOW,
    PROTOCOL,
    VERSION,
    ackEagerForWindow,
    authorize,
    b64decode,
    b64encode,
    bearerOf,
    closeReason,
    decodeBinary,
    encodeBinary,
    encodeBinaryPre,
    encodeId,
    formatAck,
    isTokenHash,
    negotiateProtocol,
    parseClientPath,
    sanitizeCloseCode,
    selectLocationHint,
    sha256hex,
    streamWindow,
    textDecoder,
    turnCredentials,
    validAutoHint,
} from '../shared.mjs';

const HEAD_TIMEOUT_MS = 120_000;
const MB = 1024 * 1024;
// Protocol 1 base64s request bodies and phone messages into one JSON frame;
// base64 of 24 MiB is exactly 32 MiB before the JSON around it, so keep
// protocol-1 payloads at 23 MiB and the frame inside the DO's 32 MiB cap.
const MAX_BODY = 23 * MB;
const FRAME1_MAX = 23 * MB;
const CLIENT_MAX_MESSAGE = 24 * MB; // phone WebSocket message, protocol 2
// Below this a body is buffered in the Worker when it may have to be offered
// to two tunnels (see legacy tunnels); above it the Worker asks first.
const SMALL_BODY = 1 * MB;
// Phone bytes held while the desktop opens its side of a bridged socket.
const OPEN_QUEUE_MAX = 4 * MB;

/** A non-negative number from the environment, or the default. 0 means "no limit". */
const limit = (value, fallback) => {
    const n = Number(value);
    return value !== undefined && value !== '' && Number.isFinite(n) && n >= 0 ? n : fallback;
};
// Protocol 2 streams request bodies, so they are capped by MAX_BODY_MB (and
// by your plan's request size limit: 100 MB on Free and Pro), not by DO
// message size.
const streamMaxBody = env => limit(env.MAX_BODY_MB, 100) * MB || Infinity;
const stallMs = env => limit(env.STALL_TIMEOUT_S, 60) * 1000;
/** Bytes for a log line: B under a kB, then kB, then MB. */
const sizeOf = n => (n < 1024 ? `${n} B` : n < MB ? `${(n / 1024).toFixed(1)} kB` : `${(n / MB).toFixed(1)} MB`);
const relayProtocol = env => negotiateProtocol(env.RELAY_PROTOCOL || PROTOCOL);
const COALESCE_MS = 10;
// Resume (see docs/PROTOCOL.md): how long phone sockets wait for a desktop
// whose agent socket dropped to come back, and how much each may queue for it
// meanwhile. Alma's desktop is back within 4 s nine times in ten (p99 23 s).
const resumeGraceMs = env => limit(env.RESUME_GRACE_S, 30) * 1000;
const PARK_QUEUE_MAX = 1 * MB;
const TIMEOUT = Symbol('timeout');
/**
 * The next result of `read`, or TIMEOUT after COALESCE_MS. The window's
 * timer is cleared whichever side wins: pumpBody races every coalesced read
 * against this, and a buffered body answers `read` in microtasks, so one
 * uncleared 10 ms timer per iteration would exhaust workerd's 10 000 active
 * timers mid-upload — the pump throws, the phone gets a spurious 400, and
 * the connection dies reading a body after the response was sent.
 */
const readWithin = async read => {
    let handle;
    const windowed = new Promise(resolve => {
        handle = setTimeout(() => resolve(TIMEOUT), COALESCE_MS);
    });
    try {
        return await Promise.race([read, windowed]);
    } finally {
        clearTimeout(handle);
    }
};

function concatBytes(parts, length) {
    const out = new Uint8Array(length);
    let at = 0;
    for (const part of parts) {
        out.set(part, at);
        at += part.byteLength;
    }
    return out;
}

const json = (status, obj) =>
    new Response(JSON.stringify(obj), { status, headers: { 'content-type': 'application/json', 'access-control-allow-origin': '*' } });

// Marks the "no desktop in this tunnel" answer, so the worker can tell it
// from a 502 the desktop itself sent (see legacy tunnels below).
const OFFLINE_HEADER = 'x-alma-tunnel-offline';
const offline = () => {
    const res = json(502, { error: 'Desktop is offline or the connect code is invalid' });
    res.headers.set(OFFLINE_HEADER, '1');
    return res;
};

export default {
    async fetch(request, env) {
        const url = new URL(request.url);

        if (url.pathname === '/healthz') {
            const hint = locationHint(env);
            return json(200, {
                ok: true,
                edition: 'cloudflare',
                version: VERSION,
                protocol: relayProtocol(env),
                locationHint: hint || null,
                ...(hint === 'auto' ? { region: selectLocationHint(request.cf, defaultLocationHint(env)) } : {}),
            });
        }

        if (url.pathname === '/') {
            return new Response(`Alma relay ${VERSION} is running.\nUse this address in Alma → Settings → Remote Access → Use a self-hosted relay.\n`, {
                headers: { 'content-type': 'text/plain; charset=utf-8' },
            });
        }

        if (url.pathname === '/turn') {
            if (request.method !== 'POST' && request.method !== 'GET') return json(405, { error: 'Method not allowed' });
            const bearer = bearerOf(request.headers.get('authorization'));
            const auth = await authorize(env, bearer);
            if (!auth.ok) return json(401, { error: auth.message });
            let creds;
            try {
                creds = await turnCredentials(env, auth.subject || bearer);
            } catch {
                // The provider is configured but the mint failed — not the same
                // as "not configured", so not a 404.
                return json(502, { error: 'TURN credential generation failed' });
            }
            if (!creds) return json(404, { error: 'TURN not configured on this relay' });
            return json(200, creds);
        }

        if (url.pathname === '/agent') {
            if ((request.headers.get('upgrade') || '').toLowerCase() !== 'websocket') {
                return json(426, { error: 'WebSocket upgrade required' });
            }
            const th = url.searchParams.get('th') || request.headers.get('x-alma-token-hash') || '';
            if (!isTokenHash(th)) {
                return json(400, { error: 'Missing or invalid token hash (th)' });
            }
            const fwd = new Request('https://tunnel/agent', request);
            fwd.headers.set('x-alma-tunnel-role', 'agent');
            const hint = agentHintFor(env, request, url);
            return tunnelWithHint(env, th, hint).fetch(fwd);
        }

        const parsed = parseClientPath(url.pathname);
        if (!parsed) return json(404, { error: 'Not found' });

        const th = await sha256hex(parsed.code);
        const target = `https://tunnel${parsed.rest}${url.search}`;

        if (isAutoLocation(env)) {
            return routeAutoClient(env, request, th, target);
        }

        const hint = locationHint(env);
        const tunnel = tunnelWithHint(env, th, hint);
        const legacy = hint && legacyFallbackEnabled(env) ? tunnelWithHint(env, th, '') : null;
        if (!legacy) return tunnel.fetch(clientRequest(target, request));

        // A large or chunked body: buffering it here would undo streaming to
        // the desktop, so ask the hinted tunnel whether the desktop is there
        // and send the body only once. A chunked body has no content-length
        // and reads as 0 — without the `length > 0` it would take the buffer
        // below, where anything over MAX_BODY dies with a 413 instead of
        // streaming up to MAX_BODY_MB.
        const length = Number(request.headers.get('content-length'));
        if (request.body && !(length > 0 && length <= SMALL_BODY)) {
            const probe = await tunnel.fetch(new Request('https://tunnel/', { headers: { 'x-alma-tunnel-role': 'probe' } }));
            return (probe.headers.has(OFFLINE_HEADER) ? legacy : tunnel).fetch(clientRequest(target, request));
        }

        // The request may go to two tunnels, so read its body once up front
        // (the tunnel buffers it anyway). A tee'd stream does not survive the
        // first tunnel turning it down.
        let init = request;
        if (request.body) {
            const body = await request.arrayBuffer();
            if (body.byteLength > MAX_BODY) return json(413, { error: 'Request body too large' });
            init = { method: request.method, headers: request.headers, body, signal: request.signal };
        }
        const response = await tunnel.fetch(clientRequest(target, init));
        if (!response.headers.has(OFFLINE_HEADER)) return response;
        return legacy.fetch(clientRequest(target, init));
    },
};

function clientRequest(target, init) {
    const fwd = new Request(target, init);
    fwd.headers.set('x-alma-tunnel-role', 'client');
    return fwd;
}

/**
 * A Durable Object stays in the region where it was first created — by
 * default near whoever dialled in first (the desktop).
 *
 * `LOCATION_HINT` accepts:
 *   - unset / empty: un-hinted `<hash>` DO near first caller
 *   - fixed hint (e.g. `"apac"`, `"enam"`, `"weur"`): pinned `<hint>:<hash>` DO
 *     with automatic fallback to legacy un-hinted `<hash>` (unless `LEGACY_FALLBACK=0`)
 *   - `"auto"`: places each desktop in its nearest macro-region (`apac`, `enam`,
 *     `wnam`, `weur`) via `request.cf` (or optional `?hint=<region>`). Same-region
 *     phones hit local DOs in 1 hop; cross-region/traveling/migrating phones probe
 *     the remaining macro-regions (+ legacy un-hinted unless `LEGACY_FALLBACK=0`)
 *     in parallel and cache the winner per isolate for ROUTE_CACHE_TTL_MS.
 */
const locationHint = env => String(env.LOCATION_HINT || '').trim().toLowerCase();
const isAutoLocation = env => locationHint(env) === 'auto';
const defaultLocationHint = env => validAutoHint(env.DEFAULT_LOCATION_HINT) || 'apac';
const legacyFallbackEnabled = env => String(env.LEGACY_FALLBACK ?? '1').trim() !== '0';

function agentHintFor(env, request, url) {
    const configured = locationHint(env);
    if (configured !== 'auto') return configured;
    return validAutoHint(url.searchParams.get('hint')) || selectLocationHint(request.cf, defaultLocationHint(env));
}

function tunnelWithHint(env, th, hint) {
    if (!hint) return env.TUNNEL.get(env.TUNNEL.idFromName(th));
    return env.TUNNEL.get(env.TUNNEL.idFromName(`${hint}:${th}`), { locationHint: hint });
}

const ROUTE_CACHE_MAX = 4096;
const ROUTE_CACHE_TTL_MS = 120_000;
const routeCache = new Map(); // th -> { hint, at }

function routeCacheGet(th) {
    const hit = routeCache.get(th);
    if (!hit) return null;
    if (Date.now() - hit.at > ROUTE_CACHE_TTL_MS) {
        routeCache.delete(th);
        return null;
    }
    return hit.hint;
}

function routeCacheSet(th, hint) {
    if (routeCache.size >= ROUTE_CACHE_MAX && !routeCache.has(th)) {
        const oldest = routeCache.keys().next().value;
        if (oldest !== undefined) routeCache.delete(oldest);
    }
    routeCache.set(th, { hint, at: Date.now() });
}

async function probeHintOnline(env, th, hint) {
    const res = await tunnelWithHint(env, th, hint).fetch(new Request('https://tunnel/', { headers: { 'x-alma-tunnel-role': 'probe' } }));
    if (res.headers.has(OFFLINE_HEADER)) throw new Error('offline');
    return hint;
}

/** Races fallback region probes in parallel; returns first online hint, or null. */
async function firstOnlineHint(env, th, hints) {
    if (hints.length === 0) return null;
    try {
        return await Promise.any(hints.map(h => probeHintOnline(env, th, h)));
    } catch {
        return null;
    }
}

async function routeAutoClient(env, request, th, target) {
    const cached = routeCacheGet(th);
    const local = selectLocationHint(request.cf, defaultLocationHint(env));
    const primary = cached !== null ? cached : local;
    const fallbacks = [];
    for (const h of AUTO_LOCATION_HINTS) {
        if (h !== primary) fallbacks.push(h);
    }
    if (legacyFallbackEnabled(env) && primary !== '') fallbacks.push('');

    const length = Number(request.headers.get('content-length'));
    if (request.body && !(length > 0 && length <= SMALL_BODY)) {
        // Large or chunked stream: probe primary first, then siblings in parallel, so body streams once.
        const primaryProbe = await tunnelWithHint(env, th, primary).fetch(
            new Request('https://tunnel/', { headers: { 'x-alma-tunnel-role': 'probe' } })
        );
        if (!primaryProbe.headers.has(OFFLINE_HEADER)) {
            routeCacheSet(th, primary);
            return tunnelWithHint(env, th, primary).fetch(clientRequest(target, request));
        }
        routeCache.delete(th);
        const winner = await firstOnlineHint(env, th, fallbacks);
        if (winner === null) return offline();
        routeCacheSet(th, winner);
        return tunnelWithHint(env, th, winner).fetch(clientRequest(target, request));
    }

    let init = request;
    if (request.body) {
        const body = await request.arrayBuffer();
        if (body.byteLength > MAX_BODY) return json(413, { error: 'Request body too large' });
        init = { method: request.method, headers: request.headers, body, signal: request.signal };
    }
    const response = await tunnelWithHint(env, th, primary).fetch(clientRequest(target, init));
    if (!response.headers.has(OFFLINE_HEADER)) {
        routeCacheSet(th, primary);
        return response;
    }
    routeCache.delete(th);
    const winner = await firstOnlineHint(env, th, fallbacks);
    if (winner === null) return response;
    routeCacheSet(th, winner);
    return tunnelWithHint(env, th, winner).fetch(clientRequest(target, init));
}

// One APNs provider token for the whole deployment. Apple rejects a key
// whose token changes more often than every 20 min (TooManyProviderTokenUpdates),
// and a token cached on each TunnelDO was minted again by every tunnel and
// after every hibernation wake-up. The token lives in one Durable Object
// (named below, never a tunnel hash), persisted there so an eviction keeps it;
// each isolate caches it until TOKEN_TTL_MS. Should that object be
// unreachable, the isolate signs its own rather than drop the notification.
const APNS_TOKEN_OBJECT = 'apns:provider-token';
let apnsShared = null; // per isolate: {key, keyId, source}
let fcmShared = null; // per isolate: {raw, sender} — avoids re-importing RSA key & minting OAuth tokens per DO

function apnsTokenObject(env) {
    const raw = locationHint(env);
    const hint = raw === 'auto' ? defaultLocationHint(env) : raw;
    const id = env.TUNNEL.idFromName(APNS_TOKEN_OBJECT);
    return hint ? env.TUNNEL.get(id, { locationHint: hint }) : env.TUNNEL.get(id);
}

function sharedFcmSender(env) {
    if (!env.FCM_SERVICE_ACCOUNT) return null;
    if (fcmShared?.raw === env.FCM_SERVICE_ACCOUNT) return fcmShared.sender;
    const sender = fcmSenderFromEnv(env);
    fcmShared = { raw: env.FCM_SERVICE_ACCOUNT, sender };
    return sender;
}

/** The deployment's shared APNs token source, or null without an APNs key. Throws on a malformed key. */
export function apnsTokens(env, tokenObject = apnsTokenObject) {
    if (!env.APNS_KEY) return null;
    if (apnsShared?.key === env.APNS_KEY && apnsShared.keyId === env.APNS_KEY_ID) return apnsShared.source;
    const local = apnsSignerFromEnv(env);
    const source = new SharedApnsToken(async rejected => {
        try {
            const got = await tokenObject(env).apnsProviderToken(rejected);
            if (got) return got;
        } catch (err) {
            console.warn('[relay] shared APNs token unavailable, signing locally:', err instanceof Error ? err.message : err);
        }
        if (rejected) await local.refresh(rejected);
        return local.current();
    });
    apnsShared = { key: env.APNS_KEY, keyId: env.APNS_KEY_ID, source };
    return source;
}

export class TunnelDO extends DurableObject {
    constructor(ctx, env) {
        super(ctx, env);
        // In-memory only: every entry belongs to a live request/socket, and
        // the DO cannot hibernate while one is active.
        this.pending = new Map(); // id -> {enqueue, close, fail, headResolve, timer, headersSent}
        this.preOpenQueues = new Map(); // client ws id -> {frames, bytes} queued until agent sends wopened
        // Phone messages held while the desktop is away and may resume
        // (client ws id -> {bytes, items}). In memory only: if the DO is
        // evicted meanwhile they are lost, and the desktop's end-to-end
        // layer finds the gap and drops that phone's socket alone.
        this.parked = new Map();
        this.queueKeepalive = null; // timer holding the DO awake while preOpenQueues or parked has entries
        this.counter = 0;
        // Per-wake in-memory socket caches (lazily hydrated from ctx.getWebSockets on first access
        // after hibernation) so hot-path frames avoid repeated getWebSockets + deserializeAttachment FFI.
        this._agent = undefined; // undefined = unhydrated, null = none, else { ws, proto, resume, account, registeredAt }
        this._clients = null; // null = unhydrated, else Map<id, { ws, id, agentClosed }>
        this._clientByWs = new WeakMap(); // ws -> { ws, id, agentClosed }
        // Protocol 3: response body / WebSocket bytes acknowledged per stream.
        // Eager threshold scales with FLOW_STREAM_WINDOW_KB (up to 512 KiB) to cut control frames.
        const win = streamWindow(env.FLOW_STREAM_WINDOW_KB);
        this.acks = new AckBatcher((id, n) => this.sendRawToAgent(formatAck(id, n)), { eager: ackEagerForWindow(win) });
        // APNs token source (apnsTokens above); null when the deployment has
        // no APNS_KEY secret — the agent is then told `unsupported` and the
        // desktop stops trying.
        this.apns = undefined;
        // The signer behind the shared token, on the one object named
        // APNS_TOKEN_OBJECT only (apnsProviderToken).
        this.apnsLocal = undefined;
        // FCM sender (see ../../fcm.mjs) from the FCM_SERVICE_ACCOUNT secret;
        // null without one. Android notifications then come back FcmUnsupported.
        this.fcm = undefined;
    }

    /**
     * The queue lives only in this object's memory: if the DO hibernated
     * between `wopen` and `wopened`, the frames would be gone (in-memory
     * state does not survive a wake; a socket attachment holds at most
     * 16 KiB). A scheduled timer is what keeps a Durable Object awake,
     * so one runs while any queue has entries. It stops itself once the
     * last queue is gone.
     */
    syncQueueKeepalive() {
        const active = this.preOpenQueues.size > 0 || this.parked.size > 0;
        if (active && !this.queueKeepalive) {
            this.queueKeepalive = setInterval(() => {
                if (this.preOpenQueues.size === 0 && this.parked.size === 0) {
                    clearInterval(this.queueKeepalive);
                    this.queueKeepalive = null;
                }
            }, 60_000);
        } else if (!active && this.queueKeepalive) {
            clearInterval(this.queueKeepalive);
            this.queueKeepalive = null;
        }
    }

    fcmSender() {
        if (this.fcm === undefined) {
            try {
                this.fcm = sharedFcmSender(this.env);
            } catch (err) {
                console.error('[relay] FCM service account misconfigured:', err instanceof Error ? err.message : err);
                this.fcm = null;
            }
        }
        return this.fcm;
    }

    apnsSigner() {
        if (this.apns === undefined) {
            try {
                this.apns = apnsTokens(this.env);
            } catch (err) {
                console.error('[relay] APNs key misconfigured:', err instanceof Error ? err.message : err);
                this.apns = null;
            }
        }
        return this.apns;
    }

    /**
     * RPC, on the object named APNS_TOKEN_OBJECT: the deployment's provider
     * token as {token, at}, minted only when the stored one is older than
     * TOKEN_TTL_MS, or is the very token Apple called expired (`rejected`).
     */
    async apnsProviderToken(rejected = null) {
        if (this.apnsLocal === undefined) this.apnsLocal = apnsSignerFromEnv(this.env);
        const signer = this.apnsLocal;
        if (!signer) return null;
        if (!signer.cached) {
            const saved = await this.ctx.storage.get('apnsToken');
            if (saved && saved.keyId === signer.keyId && typeof saved.token === 'string') signer.cached = { token: saved.token, at: saved.at };
        }
        const before = signer.cached?.token;
        if (rejected) await signer.refresh(rejected);
        else await signer.current();
        const { token, at } = signer.cached;
        if (token !== before) await this.ctx.storage.put('apnsToken', { token, at, keyId: signer.keyId });
        return { token, at };
    }

    // Agent asked us to notify its phone(s). The desktop never sees the APNs
    // key; it only learns per-token outcomes so it can forget dead tokens.
    async handlePush(frame) {
        const id = String(frame.id || '');
        const signer = this.apnsSigner();
        const fcm = this.fcmSender();
        if (!signer && !fcm) {
            this.sendToAgent({ t: 'pushed', id, unsupported: true });
            return;
        }
        const results = await deliverPush(frame.notifications, {
            sendApns: signer ? list => sendWithFetch(signer, apnsTopic(this.env), list) : null,
            fcm,
        });
        const failed = results.filter(r => r.status !== 200).length;
        if (failed)
            console.warn(
                `[relay] push: ${failed}/${results.length} rejected`,
                results.filter(r => r.status !== 200).map(r => r.reason || r.status)
            );
        this.sendToAgent({ t: 'pushed', id, results });
    }

    nextId(prefix) {
        return `${prefix}${++this.counter}-${Math.floor(Math.random() * 1e6)}`;
    }

    agentInfo() {
        if (this._agent !== undefined) {
            if (this._agent && this._agent.ws.readyState === WebSocket.OPEN) return this._agent;
            this._agent = null;
            return null;
        }
        for (const ws of this.ctx.getWebSockets('agent')) {
            const att = ws.deserializeAttachment();
            if (att?.registered && ws.readyState === WebSocket.OPEN) {
                this._agent = {
                    ws,
                    proto: att.proto || 1,
                    resume: !!att.resume,
                    account: att.account || null,
                    registeredAt: Number(att.registeredAt) || 0,
                };
                return this._agent;
            }
        }
        this._agent = null;
        return null;
    }

    ensureClients() {
        if (this._clients) return this._clients;
        const map = new Map();
        for (const ws of this.ctx.getWebSockets('client')) {
            const att = ws.deserializeAttachment();
            if (att?.role === 'client' && att.id) {
                const cid = String(att.id);
                const rec = { ws, id: cid, idBytes: encodeId(cid), agentClosed: !!att.agentClosed };
                map.set(cid, rec);
                this._clientByWs.set(ws, rec);
            }
        }
        this._clients = map;
        return map;
    }

    agentSocket() {
        return this.agentInfo()?.ws || null;
    }

    sendRawToAgent(raw, agent = this.agentInfo()) {
        if (!agent) return false;
        try {
            agent.ws.send(raw);
            return true;
        } catch {
            return false;
        }
    }

    sendToAgent(frame, agent = this.agentInfo()) {
        if (!agent) return false;
        try {
            agent.ws.send(JSON.stringify(frame));
            return true;
        } catch {
            return false;
        }
    }

    /** Negotiated protocol of the registered agent (1 if none). */
    agentProto() {
        return this.agentInfo()?.proto || 1;
    }

    /** A binary frame (protocol 2 only). */
    sendBinaryToAgent(kind, id, payload, agent = this.agentInfo()) {
        if (!agent) return false;
        try {
            agent.ws.send(encodeBinary(kind, id, payload));
            return true;
        } catch {
            return false;
        }
    }

    /** A binary frame using pre-encoded stream id bytes (zero per-frame id scan). */
    sendBinaryPreToAgent(kind, idBytes, payload, agent = this.agentInfo()) {
        if (!agent) return false;
        try {
            agent.ws.send(encodeBinaryPre(kind, idBytes, payload));
            return true;
        } catch {
            return false;
        }
    }

    /** A phone WebSocket message (string or ArrayBuffer), in the form the agent speaks. */
    sendWsToAgent(id, message, agent = this.agentInfo(), clientRec = this.ensureClients().get(id)) {
        // The desktop is done with this socket (it answered wclose or werr):
        // the phone must not reach it any more.
        if (clientRec?.agentClosed) return;
        if (!agent) return false;
        const isBinary = typeof message !== 'string';
        if (agent.proto >= 2) {
            const kind = isBinary ? BIN.WBIN : BIN.WTEXT;
            const payload = isBinary ? new Uint8Array(message) : message;
            return clientRec?.idBytes
                ? this.sendBinaryPreToAgent(kind, clientRec.idBytes, payload, agent)
                : this.sendBinaryToAgent(kind, id, payload, agent);
        }
        return this.sendToAgent(isBinary ? { t: 'wmsg', id, b: b64encode(new Uint8Array(message)) } : { t: 'wmsg', id, s: message }, agent);
    }

    async fetch(request) {
        const role = request.headers.get('x-alma-tunnel-role');
        if (role === 'agent') return this.acceptAgent();
        if (role === 'probe') return this.agentInfo() ? new Response(null, { status: 204 }) : offline();
        if (role === 'evict') return this.handleEvict(Number(request.headers.get('x-alma-evict-at') || 0));
        if (role === 'client') {
            if ((request.headers.get('upgrade') || '').toLowerCase() === 'websocket') {
                return this.acceptClientSocket(request);
            }
            return this.tunnelHttp(request);
        }
        return json(400, { error: 'Bad tunnel request' });
    }

    /** Cross-region takeover in `LOCATION_HINT=auto` mode: close older agent (4000) & drop parked phones. */
    handleEvict(evictAt) {
        let evicted = false;
        for (const ws of this.ctx.getWebSockets('agent')) {
            const att = ws.deserializeAttachment() || {};
            if (evictAt > 0 && Number(att.registeredAt) > evictAt) continue;
            if (att.registered) {
                evicted = true;
                try {
                    ws.serializeAttachment({ role: 'agent', registered: false, replaced: true });
                } catch {
                    /* ignore */
                }
                try {
                    ws.close(4000, 'Replaced by a newer connection');
                } catch {
                    /* ignore */
                }
                if (this._agent?.ws === ws) this._agent = null;
            }
        }
        if (evicted || (!this.agentInfo() && this.ensureClients().size > 0)) {
            this.dropTunnels('Desktop reconnected');
        }
        return new Response(null, { status: 204 });
    }

    evictOtherRegions(th, myHint, registeredAt) {
        const targets = AUTO_LOCATION_HINTS.filter(h => h !== myHint);
        if (legacyFallbackEnabled(this.env) && myHint !== '') targets.push('');
        const headers = { 'x-alma-tunnel-role': 'evict', 'x-alma-evict-at': String(registeredAt) };
        return Promise.allSettled(targets.map(h => tunnelWithHint(this.env, th, h).fetch(new Request('https://tunnel/', { headers }))));
    }

    acceptAgent() {
        const pair = new WebSocketPair();
        const [client, server] = Object.values(pair);
        this.ctx.acceptWebSocket(server, ['agent']);
        server.serializeAttachment({ role: 'agent', registered: false });
        return new Response(null, { status: 101, webSocket: client });
    }

    acceptClientSocket(request) {
        const agent = this.agentSocket();
        if (!agent) return offline();

        // The Node edition caps the bridged sockets one desktop may have
        // (MAX_SOCKETS_PER_AGENT, refused with 503 at the door). Without a
        // cap here a token holder keeps opening sockets until the Durable
        // Object's own limits stop them — and during a redial every held
        // socket carries a pre-open queue as well.
        const cap = limit(this.env.MAX_SOCKETS_PER_AGENT, 256);
        const clients = this.ensureClients();
        if (cap && clients.size >= cap) {
            return json(503, { error: 'Too many WebSockets on this relay' });
        }

        const url = new URL(request.url);
        const id = this.nextId('w');
        const pair = new WebSocketPair();
        const [client, server] = Object.values(pair);
        this.ctx.acceptWebSocket(server, ['client', `c:${id}`]);
        server.serializeAttachment({ role: 'client', id });
        const rec = { ws: server, id, idBytes: encodeId(id), agentClosed: false };
        clients.set(id, rec);
        this._clientByWs.set(server, rec);
        this.preOpenQueues.set(id, { frames: [], bytes: 0 });
        this.syncQueueKeepalive();
        this.sendToAgent({ t: 'wopen', id, path: url.pathname + url.search });
        return new Response(null, { status: 101, webSocket: client });
    }

    async tunnelHttp(request) {
        const agent = this.agentInfo();
        if (!agent) return offline();

        const url = new URL(request.url);
        const id = this.nextId('h');
        // Protocol 2 streams the body after `hreq`; protocol 1 sends it whole.
        const streaming = agent.proto >= 2 && request.body !== null;
        const rawCL = Number(request.headers.get('content-length'));
        const expectedLen = Number.isFinite(rawCL) && rawCL > 0 ? rawCL : 0;

        let body = null;
        if (!streaming && request.body) {
            try {
                const buf = await request.arrayBuffer();
                if (buf.byteLength > MAX_BODY) return json(413, { error: 'Request body too large' });
                body = buf.byteLength > 0 ? new Uint8Array(buf) : null;
            } catch {
                return json(400, { error: 'Failed to read request body' });
            }
        }

        const headers = {};
        for (const [key, value] of request.headers) {
            const k = key.toLowerCase();
            if (k === 'host' || k === 'connection' || k === 'content-length' || k === 'accept-encoding' || k.startsWith('x-alma-tunnel') || k.startsWith('cf-'))
                continue;
            headers[k] = value;
        }

        // The Node edition caps the concurrent requests one desktop may have
        // (MAX_REQUESTS_PER_AGENT, refused with 503 at the door). The pending
        // entries are exactly the requests in flight here: one per phone
        // request, dropped when the response ends, fails or is cancelled.
        // The check and the set below are adjacent, so no request can slip
        // past the cap while another one is admitted.
        const requestCap = limit(this.env.MAX_REQUESTS_PER_AGENT, 256);
        if (requestCap && this.pending.size >= requestCap) {
            return json(503, { error: 'Too many concurrent requests to this desktop' });
        }

        const entry = {
            enqueue: null,
            close: null,
            fail: null,
            headResolve: null,
            headersSent: false,
            timer: null,
            credit: BODY_WINDOW, // request body bytes the desktop has room for
            wake: null, // resolves a body pump waiting for credit
            enqueued: 0, // response body bytes handed to the stream
            acked: 0, // ...and acknowledged to the desktop (protocol 3)
            declared: 0, // content-length the desktop's head promised
        };
        this.pending.set(id, entry);

        const head = new Promise(resolve => {
            entry.headResolve = resolve;
        });
        // The desktop has the whole request: from here it must answer in time.
        const armHeadTimer = () => {
            entry.timer = setTimeout(() => {
                if (this.pending.get(id) === entry && !entry.headersSent) {
                    this.pending.delete(id);
                    this.sendToAgent({ t: 'hcancel', id });
                    entry.headResolve({ status: 504, error: true, message: 'Desktop did not respond in time' });
                }
            }, HEAD_TIMEOUT_MS);
        };

        const self = this;
        // Protocol 3: bytes the phone's response has taken out of this queue
        // are acknowledged, so the desktop keeps at most its window queued
        // here for a phone that reads slowly — and only on this stream.
        const QUEUE_MARK = 256 * 1024;
        const acks = agent.proto >= 3;
        const stream = new ReadableStream(
            {
                start(controller) {
                    entry.enqueue = chunk => {
                        try {
                            controller.enqueue(chunk);
                            entry.enqueued += chunk.byteLength;
                        } catch {
                            /* client gone */
                        }
                    };
                    entry.close = () => {
                        try {
                            controller.close();
                        } catch {
                            /* already closed */
                        }
                    };
                    entry.fail = message => {
                        try {
                            controller.error(new Error(message));
                        } catch {
                            /* already closed */
                        }
                    };
                },
                pull(controller) {
                    if (!acks) return;
                    const delivered = entry.enqueued - Math.max(0, QUEUE_MARK - (controller.desiredSize ?? QUEUE_MARK));
                    if (delivered > entry.acked && self.pending.get(id) === entry) {
                        self.acks.add(id, delivered - entry.acked);
                        entry.acked = delivered;
                    }
                },
                cancel() {
                    cancelRequest();
                },
            },
            { highWaterMark: QUEUE_MARK, size: chunk => chunk.byteLength }
        );
        const cancelRequest = () => {
            if (self.pending.get(id) === entry) {
                self.pending.delete(id);
                clearTimeout(entry.timer);
                self.sendToAgent({ t: 'hcancel', id });
                entry.close?.();
                entry.wake?.();
            }
        };
        // The phone hung up (needs the enable_request_signal compatibility
        // flag; the signal survives the hop from the Worker into this DO).
        // Without it a long stream would keep the desktop busy until it ends.
        request.signal?.addEventListener?.('abort', cancelRequest);

        const sent = this.sendToAgent({
            t: 'hreq',
            id,
            method: request.method,
            path: url.pathname + url.search,
            headers,
            b: body ? b64encode(body) : undefined,
            ...(streaming ? { stream: true } : {}),
        });
        if (!sent) {
            this.pending.delete(id);
            return json(502, { error: 'Desktop disconnected from relay' });
        }
        if (streaming) this.pumpBody(id, entry, request.body, armHeadTimer, expectedLen);
        else armHeadTimer();

        const res = await head;
        if (res.error) {
            this.pending.delete(id);
            return json(res.status, { error: res.message });
        }
        entry.headersSent = true;

        const resHeaders = new Headers();
        for (const [key, value] of Object.entries(res.headers || {})) {
            const k = key.toLowerCase();
            if (k === 'connection' || k === 'keep-alive' || k === 'transfer-encoding' || k === 'content-length') continue;
            // A desktop sends multi-valued headers as a list (set-cookie);
            // appending the list itself would join them into one line.
            if (Array.isArray(value)) for (const v of value) resHeaders.append(key, v);
            else resHeaders.append(key, value);
        }

        if (res.status === 204 || res.status === 304) {
            this.pending.delete(id);
            clearTimeout(entry.timer);
            return new Response(null, { status: res.status, headers: resHeaders });
        }
        try {
            return new Response(stream, { status: res.status, headers: resHeaders });
        } catch {
            // A status outside 200-599 has no web Response. The Node edition
            // hands such a status to the phone as it is; here the phone gets
            // the relay's own answer instead of a worker-level error.
            this.sendToAgent({ t: 'hcancel', id });
            this.pending.delete(id);
            clearTimeout(entry.timer);
            entry.close?.();
            entry.wake?.();
            return json(502, { error: 'Desktop sent a response status this platform cannot represent' });
        }
    }

    /**
     * Protocol 2: stream a phone's request body to the desktop, never more
     * than BODY_WINDOW bytes ahead of its `hack`s. A desktop that reads
     * slowly slows the phone's upload down instead of filling this DO.
     */
    async pumpBody(id, entry, body, armHeadTimer, expectedLen = 0) {
        const idBytes = encodeId(id);
        const live = () => this.pending.get(id) === entry;
        const maxBody = streamMaxBody(this.env);
        const reader = body.getReader();
        const giveUp = () => reader.cancel().catch(() => {});
        const abort = (status, message) => {
            giveUp();
            if (!live()) return;
            this.pending.delete(id);
            clearTimeout(entry.timer);
            this.sendToAgent({ t: 'hcancel', id });
            if (!entry.headersSent) entry.headResolve?.({ status, error: true, message });
            else entry.fail?.(message);
        };
        // Request bodies arrive in small reads (4 KiB in workerd), and a
        // WebSocket message per read is slow. Coalesce reads into slices of
        // up to BODY_SLICE; a slice is sent early when the phone pauses, so a
        // trickling body still reaches the desktop as it comes.
        const parts = [];
        let pendingBytes = 0;
        const flush = async () => {
            if (!pendingBytes) return true;
            while (entry.credit <= 0 && live()) {
                if (!(await this.creditFor(entry))) {
                    abort(504, 'Desktop stopped reading the request body');
                    return false;
                }
            }
            if (!live()) return false;
            const slice = parts.length === 1 ? parts[0] : concatBytes(parts, pendingBytes);
            parts.length = 0;
            pendingBytes = 0;
            if (!this.sendBinaryPreToAgent(BIN.HBODY, idBytes, slice)) {
                abort(502, 'Desktop disconnected from relay');
                return false;
            }
            entry.credit -= slice.byteLength;
            return true;
        };
        let size = 0;
        let read = reader.read();
        try {
            for (;;) {
                const next = pendingBytes ? await readWithin(read) : await read;
                if (next === TIMEOUT) {
                    if (!(await flush())) return giveUp();
                    continue;
                }
                if (next.done) break;
                read = reader.read();
                if (!live()) return giveUp(); // the desktop already answered, or gave up
                const value = next.value;
                size += value.byteLength;
                if (size > maxBody) return abort(413, 'Request body too large');
                for (let offset = 0; offset < value.byteLength; ) {
                    const take = Math.min(value.byteLength - offset, BODY_SLICE - pendingBytes);
                    parts.push(value.subarray(offset, offset + take));
                    pendingBytes += take;
                    offset += take;
                    if (pendingBytes >= BODY_SLICE && !(await flush())) return giveUp();
                }
                // Flush immediately once declared Content-Length arrives instead of waiting COALESCE_MS (10 ms).
                if (expectedLen > 0 && size >= expectedLen && pendingBytes > 0 && !(await flush())) return giveUp();
            }
            if (!(await flush())) return;
        } catch {
            return abort(400, 'Failed to read request body');
        }
        if (!live()) return;
        this.sendToAgent({ t: 'hreqend', id });
        if (!entry.headersSent) armHeadTimer();
    }

    /** Resolves true when the desktop acknowledges more body, false on a stall. */
    creditFor(entry) {
        const stall = stallMs(this.env);
        return new Promise(resolve => {
            const timer = stall
                ? setTimeout(() => {
                      entry.wake = null;
                      resolve(false);
                  }, stall)
                : null;
            entry.wake = () => {
                clearTimeout(timer);
                entry.wake = null;
                resolve(true);
            };
        });
    }

    onBinaryFrame(message, proto = this.agentProto()) {
        const frame = decodeBinary(message);
        if (!frame) return;
        if (frame.kind === BIN.HCHUNK) {
            this.pending.get(frame.id)?.enqueue?.(frame.data);
            return;
        }
        if (frame.kind !== BIN.WBIN && frame.kind !== BIN.WTEXT) return;
        const client = this.clientSocket(frame.id);
        if (!client) return;
        try {
            client.send(frame.kind === BIN.WTEXT ? textDecoder.decode(frame.data) : frame.data);
            // A Workers WebSocket reports no backpressure: what it took is delivered.
            if (proto >= 3) this.acks.add(frame.id, frame.data.byteLength);
        } catch {
            /* client gone */
        }
    }

    async webSocketMessage(ws, message) {
        // Hot path: avoid ctx.getWebSockets() and ws.deserializeAttachment() FFI on every frame.
        const currentAgent = this.agentInfo();
        if (currentAgent?.ws === ws) {
            if (typeof message !== 'string' && currentAgent.proto >= 2) {
                this.onBinaryFrame(message, currentAgent.proto);
                return;
            }
        }
        let clientRec = this._clientByWs.get(ws);
        let attachment = null;
        if (!clientRec && currentAgent?.ws !== ws) {
            attachment = ws.deserializeAttachment() || {};
            if (attachment.role === 'client' && attachment.id) {
                const clients = this.ensureClients();
                clientRec = clients.get(String(attachment.id));
                if (!clientRec) {
                    const cid = String(attachment.id);
                    clientRec = { ws, id: cid, idBytes: encodeId(cid), agentClosed: !!attachment.agentClosed };
                    clients.set(cid, clientRec);
                }
                this._clientByWs.set(ws, clientRec);
            }
        }

        if (clientRec) {
            if (clientRec.agentClosed) return; // the desktop is done with it
            // Phone -> desktop traffic on a bridged socket. Protocol 1
            // base64s this into a wmsg frame: past FRAME1_MAX the frame would
            // exceed what the DO can send, and the agent connection dies.
            const bytes = typeof message === 'string' ? message.length : message.byteLength;
            const proto = currentAgent?.proto || 1;
            const cap = proto >= 2 ? CLIENT_MAX_MESSAGE : FRAME1_MAX;
            if (bytes > cap) {
                ws.close(1009, proto >= 2 ? 'Message too large' : 'Message too large for protocol 1');
                return;
            }
            const queue = this.preOpenQueues.get(clientRec.id);
            if (queue) {
                queue.frames.push(message);
                queue.bytes += bytes;
                if (queue.bytes > OPEN_QUEUE_MAX) {
                    // The desktop has not opened its side yet, so the data waits
                    // in this Durable Object's memory. Cut the phone off instead
                    // of holding on to it (the Node edition closes with 1009).
                    this.preOpenQueues.delete(clientRec.id);
                    this.syncQueueKeepalive();
                    try {
                        ws.close(1009, 'Too much data before the desktop answered');
                    } catch {
                        /* client gone */
                    }
                }
            } else if (!currentAgent) this.park(ws, clientRec.id, message);
            else this.sendWsToAgent(clientRec.id, message, currentAgent, clientRec);
            return;
        }

        const isRegisteredAgent = currentAgent?.ws === ws;
        if (!isRegisteredAgent) {
            if (!attachment) attachment = ws.deserializeAttachment() || {};
            if (attachment.role !== 'agent') return;
        }

        let frame;
        try {
            frame = JSON.parse(typeof message === 'string' ? message : textDecoder.decode(message));
        } catch {
            return;
        }

        if (frame.t === 'register') {
            // One register per socket: a second one (a retried frame) must not
            // re-run the gate and close a socket that is already admitted.
            if (isRegisteredAgent || attachment.registered || attachment.registering) return;
            ws.serializeAttachment({ ...attachment, registering: true });
            // Access gate: a signed relay token (RELAY_TOKEN_SECRET), a shared
            // key (RELAY_REGISTRATION_KEY), or open — see shared.mjs.
            const auth = await authorize(this.env, frame.key);
            // The socket may have gone away while the gate was checked.
            if (ws.readyState !== WebSocket.OPEN) return;
            if (!auth.ok) {
                ws.send(JSON.stringify({ t: 'error', message: auth.message }));
                ws.close(auth.code, auth.reason);
                return;
            }
            const account = auth.subject;
            // The DO is named by the token hash (after an optional
            // `<hint>:` prefix), so a mismatched register frame means the
            // agent dialled the wrong tunnel.
            const fullName = String(this.ctx.id.name || '');
            const colon = fullName.indexOf(':');
            const myHint = colon > 0 ? fullName.slice(0, colon) : '';
            const myHash = colon > 0 ? fullName.slice(colon + 1) : fullName;
            if (frame.tokenHash !== myHash) {
                ws.send(JSON.stringify({ t: 'error', message: 'Token hash mismatch' }));
                ws.close(4002, 'Token hash mismatch');
                return;
            }
            let replaced = false;
            const parked = !this.agentInfo() && this.ensureClients().size > 0;
            for (const other of this.ctx.getWebSockets('agent')) {
                if (other !== ws) {
                    replaced = true;
                    // Unregister first: if the old socket is half-open (the
                    // desktop's heartbeat already gave up on it), its close
                    // event may arrive minutes later or never, and must not
                    // then tear down tunnels that belong to this new agent.
                    try {
                        other.serializeAttachment({ role: 'agent', registered: false, replaced: true });
                    } catch {
                        /* ignore */
                    }
                    try {
                        other.close(4000, 'Replaced by a newer connection');
                    } catch {
                        /* ignore */
                    }
                }
            }
            // Every bridged phone socket was paired with a responder on the
            // previous agent connection, which the desktop has torn down. Left
            // open, the phone keeps sending into a socket id the new agent has
            // never heard of: the edge still answers its pings, so it never
            // redials, and every request times out (Node edition: Agent.destroy).
            //
            // Resume: a desktop that lists the phone sockets it still holds
            // (`resume`) keeps those; each phone socket's fate is its own.
            const resume = Array.isArray(frame.resume) ? new Set(frame.resume.map(String)) : null;
            let resumed = null;
            if (resume) resumed = this.resumeTunnels(resume);
            else if (replaced || parked) this.dropTunnels('Desktop reconnected');
            const proto = negotiateProtocol(frame.proto, relayProtocol(this.env));
            const registeredAt = Date.now();
            ws.serializeAttachment({ role: 'agent', registered: true, account, proto, resume: !!resume, registeredAt });
            this._agent = { ws, proto, resume: !!resume, account, registeredAt };
            // Clear any pending resume-grace alarm so the DO doesn't wake needlessly later.
            this.ctx.waitUntil(this.ctx.storage.deleteAlarm().catch(() => {}));
            ws.send(
                JSON.stringify({
                    t: 'registered',
                    proto,
                    ...(proto >= 3 ? { window: streamWindow(this.env.FLOW_STREAM_WINDOW_KB) } : {}),
                    ...(myHint ? { region: myHint } : {}),
                    ...(resumed ? { resumed: resumed.map(r => r.id) } : {}),
                })
            );
            // Only now: the desktop must know the resumed ids before their messages arrive.
            for (const { id, items } of resumed || []) for (const item of items) this.sendWsToAgent(id, item, this._agent);
            // In auto multi-region mode, evict any stale/competing registration in sibling regions
            // when this is a fresh placement (not resuming/replacing inside the same DO).
            if (isAutoLocation(this.env) && !replaced && !(resumed && resumed.length > 0)) {
                this.ctx.waitUntil(this.evictOtherRegions(myHash, myHint, registeredAt));
            }
            if (account) console.log(`[relay] agent registered for account ${account}${myHint ? ` (${myHint})` : ''}`);
            return;
        }

        if (!isRegisteredAgent && !attachment?.registered) return;

        switch (frame.t) {
            case 'push':
                await this.handlePush(frame);
                return;
            case 'hres': {
                const entry = this.pending.get(frame.id);
                if (!entry) {
                    this.sendToAgent({ t: 'hcancel', id: frame.id });
                    return;
                }
                clearTimeout(entry.timer);
                // What the desktop's head promises: hend compares against it,
                // so a response that under-delivers its content-length is
                // logged instead of silently truncating the phone's stream.
                const declared = Number((frame.headers || {})['content-length'] || 0);
                entry.declared = Number.isFinite(declared) && declared > 0 ? declared : 0;
                entry.headResolve?.({ status: frame.status || 200, headers: frame.headers || {} });
                break;
            }
            case 'hchunk': {
                const entry = this.pending.get(frame.id);
                if (!entry) return;
                // Only a base64 string is a body: a malformed frame must not
                // throw out of the handler (which would reset the tunnel).
                if (typeof frame.b !== 'string') return;
                entry.enqueue?.(b64decode(frame.b));
                break;
            }
            case 'hack': {
                const entry = this.pending.get(frame.id);
                const n = Number(frame.n);
                if (!entry || !(n > 0)) return;
                entry.credit = Math.min(BODY_WINDOW, entry.credit + n);
                if (entry.credit > 0) entry.wake?.();
                break;
            }
            case 'hend': {
                const entry = this.pending.get(frame.id);
                if (!entry) return;
                this.pending.delete(frame.id);
                clearTimeout(entry.timer);
                // The desktop may end the response before it ever sent a head.
                // The Node edition answers that with a 200 (res.end()); here
                // the head promise would otherwise never settle - the pending
                // entry is already gone, so the head timer cannot fire either.
                if (!entry.headersSent) entry.headResolve?.({ status: 200, headers: {} });
                // A desktop that ends the response short of the content-length
                // it declared truncates the phone's stream here: no error, no
                // close code, nothing the phone can act on. Log it, or this
                // class of failure is invisible on both sides.
                if (entry.declared > 0 && entry.enqueued < entry.declared) {
                    console.log(`[relay] response ${frame.id} ended after ${sizeOf(entry.enqueued)} of the ${sizeOf(entry.declared)} it declared; the phone's stream is short`);
                }
                entry.close?.();
                entry.wake?.(); // a body still being pumped stops
                break;
            }
            case 'herr': {
                const entry = this.pending.get(frame.id);
                if (!entry) return;
                this.pending.delete(frame.id);
                clearTimeout(entry.timer);
                entry.wake?.();
                if (!entry.headersSent) {
                    entry.headResolve?.({ status: 502, error: true, message: String(frame.message || 'Upstream error') });
                } else {
                    // The head is already out: the phone's response is cut on
                    // the spot, with no trace at the relay.
                    console.log(`[relay] desktop failed response ${frame.id} after ${sizeOf(entry.enqueued)} of body (${String(frame.message || 'herr').slice(0, 120)}); the phone's response is cut`);
                    entry.fail?.(String(frame.message || 'Upstream error'));
                }
                break;
            }
            case 'wopened': {
                const wid = String(frame.id);
                const queue = this.preOpenQueues.get(wid);
                if (this.preOpenQueues.delete(wid)) this.syncQueueKeepalive();
                for (const queued of queue?.frames || []) this.sendWsToAgent(wid, queued);
                break;
            }
            case 'werr': {
                const wid = String(frame.id);
                if (this.preOpenQueues.delete(wid)) this.syncQueueKeepalive();
                this.markAgentClosed(wid);
                this.closeClientSocket(wid, 1011, 'Desktop could not open the socket');
                break;
            }
            case 'wmsg': {
                const client = this.clientSocket(String(frame.id));
                if (!client) return;
                try {
                    if (typeof frame.s === 'string') client.send(frame.s);
                    else if (typeof frame.b === 'string') client.send(b64decode(frame.b));
                } catch {
                    /* client gone */
                }
                break;
            }
            case 'wclose': {
                const wid = String(frame.id);
                if (this.preOpenQueues.delete(wid)) this.syncQueueKeepalive();
                this.markAgentClosed(wid);
                this.closeClientSocket(wid, sanitizeCloseCode(frame.code), String(frame.reason || ''));
                break;
            }
        }
    }

    clientSocket(id) {
        return this.ensureClients().get(id)?.ws || null;
    }

    closeClientSocket(id, code, reason) {
        const client = this.clientSocket(id);
        if (!client) return;
        try {
            // The reason has to fit in a close frame: a longer one makes
            // close() throw, and the phone's socket would stay open for good.
            client.close(code, closeReason(reason));
        } catch {
            /* ignore */
        }
    }

    /**
     * The desktop is done with this socket: when the phone's close event
     * arrives, the relay must not send a `wclose` back for a socket the
     * desktop itself just closed or failed to open (Node deletes its bridge
     * first, so its close handler stays silent for these).
     */
    markAgentClosed(id) {
        const rec = this.ensureClients().get(id);
        if (!rec) return;
        rec.agentClosed = true;
        try {
            rec.ws.serializeAttachment({ role: 'client', id, agentClosed: true });
        } catch {
            /* gone */
        }
    }

    async webSocketClose(ws, code, reason) {
        // Finish the close handshake: the runtime does not answer the peer's
        // close frame for us, and until we close our end the peer sits in
        // CLOSING until the edge drops the TCP connection (~10 s, code 1006).
        try {
            ws.close(sanitizeCloseCode(code), closeReason(reason));
        } catch {
            /* already closed */
        }
        if (this._agent?.ws === ws) this._agent = null;
        const cachedClient = this._clientByWs.get(ws);
        if (cachedClient) {
            this._clientByWs.delete(ws);
            if (this._clients?.get(cachedClient.id)?.ws === ws) this._clients.delete(cachedClient.id);
        }
        const attachment = ws.deserializeAttachment() || {};
        if (attachment.role === 'agent' && attachment.registered) {
            if (attachment.resume && this.ensureClients().size > 0) {
                // A desktop that resumes is usually back in seconds: fail
                // in-flight requests, but keep the phone sockets waiting.
                this.failRequests();
                await this.ctx.storage.setAlarm(Date.now() + resumeGraceMs(this.env));
            } else {
                // Desktop went away: fail in-flight requests, drop bridged sockets.
                this.dropTunnels('Desktop disconnected');
            }
        } else if (attachment.role === 'client') {
            const cid = String(attachment.id);
            this.preOpenQueues.delete(cid);
            this.parked.delete(cid);
            if (this._clients?.get(cid)?.ws === ws) this._clients.delete(cid);
            this.syncQueueKeepalive();
            if (!attachment.agentClosed && !cachedClient?.agentClosed) {
                this.sendToAgent({ t: 'wclose', id: cid, code: sanitizeCloseCode(code), reason: closeReason(reason) });
            }
        }
    }

    /** Fail in-flight requests and close every bridged phone socket. */
    dropTunnels(reason) {
        this.parked.clear();
        // failRequests empties the queues and stops the timer holding the DO
        // awake for them, before the sockets below are closed.
        this.failRequests();
        for (const rec of this.ensureClients().values()) {
            rec.agentClosed = true;
            try {
                rec.ws.serializeAttachment({ role: 'client', id: rec.id, agentClosed: true });
                rec.ws.close(1012, reason);
            } catch {
                /* ignore */
            }
        }
    }

    /** Fail in-flight requests: they belonged to the agent socket that is gone. */
    failRequests() {
        this.acks.clear();
        for (const [id, entry] of this.pending) {
            clearTimeout(entry.timer);
            entry.wake?.();
            if (!entry.headersSent) entry.headResolve?.({ status: 502, error: true, message: 'Desktop disconnected from relay' });
            else entry.fail?.('Desktop disconnected from relay');
            this.pending.delete(id);
        }
        this.preOpenQueues.clear();
        this.syncQueueKeepalive();
    }

    /** Hold a phone message for a desktop that may resume; a phone that sends too much meanwhile is let go. */
    park(ws, id, message) {
        let held = this.parked.get(id);
        if (!held) this.parked.set(id, (held = { bytes: 0, items: [] }));
        held.bytes += typeof message === 'string' ? message.length * 3 : message.byteLength;
        if (held.bytes > PARK_QUEUE_MAX) {
            this.parked.delete(id);
            this.syncQueueKeepalive();
            try {
                ws.close(1012, 'Desktop disconnected');
            } catch {
                /* ignore */
            }
            return;
        }
        held.items.push(message);
        this.syncQueueKeepalive();
    }

    /**
     * The desktop is back and still holds the phone sockets in `ids`: keep
     * those (with what they sent meanwhile), close the rest.
     */
    resumeTunnels(ids) {
        this.failRequests();
        const kept = [];
        for (const rec of this.ensureClients().values()) {
            if (ids.has(rec.id)) {
                kept.push({ id: rec.id, items: this.parked.get(rec.id)?.items || [] });
                continue;
            }
            // The desktop already dropped this one (it was not in `resume`):
            // its close must not come back to the desktop as a wclose.
            this.markAgentClosed(rec.id);
            try {
                rec.ws.close(1012, 'Desktop reconnected');
            } catch {
                /* ignore */
            }
        }
        this.parked.clear();
        this.syncQueueKeepalive();
        return kept;
    }

    /** The resume grace ran out: a desktop that did not come back loses its phones. */
    async alarm() {
        if (!this.agentSocket()) this.dropTunnels('Desktop disconnected');
    }

    async webSocketError(ws) {
        return this.webSocketClose(ws, 1011, 'WebSocket error');
    }
}
