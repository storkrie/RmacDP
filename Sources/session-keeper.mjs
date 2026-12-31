// Keeps a signed-in account's private display alive while no viewer is open.
//
// Adapted from LaganYT/macRDP's session-keeper (MIT license).
//
// macOS removes that display about 15 seconds after the last Screen Sharing
// connection closes and only creates it again at a fresh sign-in. This joins the
// session as one more viewer, observes only, and never asks for a picture.
//
// If Screen Sharing drops it, it joins again before macOS removes the display.
// The same request signs the account in when it is signed out, so every join
// first checks that the account is signed in and not on its way out.

import net from 'node:net';
import {chmodSync, unlinkSync} from 'node:fs';
import {execFile, spawn} from 'node:child_process';
import {constants, createCipheriv, createPublicKey, publicEncrypt, randomBytes} from 'node:crypto';
import {pathToFileURL} from 'node:url';

const HANDSHAKE_TIMEOUT_MS = 15_000;
// A connection that is dropped right after it was granted holds nothing.
const SETTLE_MS = 2_000;
// Tells RmacDP not to try the same password again, which could lock the account.
const EXIT_REFUSED = 2;
// Later than this, macOS may have removed the display. Joining then would hold
// a session that shares the built-in one, and RmacDP would call it healthy.
const REJOIN_DEADLINE_MS = 12_000;
const RETRY_MS = 1_000;
// RmacDP may start this up to 6 seconds after the last connection closed.
const START_DEADLINE_MS = 8_000;
// A connection that keeps dropping is not worth holding.
const MAX_QUICK_DROPS = 5;
const QUICK_DROP_MS = 60_000;

const sleep = ms => new Promise(resolve => setTimeout(resolve, Math.max(0, ms)));
const output = (tool, args, timeout = 3_000) => new Promise(resolve => {
    execFile(tool, args, {timeout: Math.max(200, timeout)}, (error, text) => resolve(error ? '' : text));
});

/** Signed in, and not signing out: macOS quits the Dock before it ends a session. */
async function isSignedIn(uid, timeout = 3_000) {
    if (!/^[1-9]\d*$/.test(uid ?? '')) return false;
    // Test-only hook so offline unit tests do not depend on the host's GUI session.
    if (process.env.RMACDP_KEEPER_TEST_SIGNED_IN === '1') return true;
    const [sessions, dock] = await Promise.all([
        output('/usr/sbin/ioreg', ['-n', 'Root', '-d1'], timeout),
        output('/usr/bin/pgrep', ['-u', uid, '-x', 'Dock'], timeout)]);
    return new RegExp(`"kCGSSessionUserIDKey"=${uid}\\b`).test(sessions) && dock.trim() !== '';
}

/** Two checks have to agree: a single stalled ioreg/pgrep is not a sign-out. */
async function staysSignedIn(uid, deadline = Date.now() + 10_000) {
    let negatives = 0;
    while (Date.now() < deadline) {
        if (await isSignedIn(uid, Math.min(3_000, deadline - Date.now()))) return true;
        if (++negatives >= 2) return false;
        if (deadline - Date.now() <= RETRY_MS) break;
        await sleep(RETRY_MS);
    }
    return false;
}

/** The account name and password, encrypted the way Screen Sharing expects. */
export function credentialMessage(keyPayload, username, password) {
    const keyLength = keyPayload.readUInt16BE(4);
    const der = keyPayload.subarray(6, 6 + keyLength);
    if (der.length !== keyLength) throw new Error('bad server key');
    let key;
    // macOS sends either form of the same RSA key.
    try { key = createPublicKey({key: der, format: 'der', type: 'spki'}); }
    catch { key = createPublicKey({key: der, format: 'der', type: 'pkcs1'}); }
    const aes = randomBytes(16);
    const plain = randomBytes(128);
    [username, password].forEach((text, n) => {
        const bytes = Buffer.from(text, 'utf8');
        if (bytes.length > 63) throw new Error('name or password too long');
        bytes.copy(plain, n * 64);
        plain[n * 64 + bytes.length] = 0;
    });
    const cipher = createCipheriv('aes-128-ecb', aes, null).setAutoPadding(false);
    const credentials = Buffer.concat([cipher.update(plain), cipher.final()]);
    const wrapped = publicEncrypt({key, padding: constants.RSA_PKCS1_PADDING}, aes);
    const head = Buffer.alloc(12);
    head.writeUInt32BE(8 + 128 + 2 + wrapped.length, 0);
    head.writeUInt16LE(1, 4);
    head.write('RSA1', 6, 'latin1');
    head.writeUInt16BE(1, 10);
    const length = Buffer.alloc(2);
    length.writeUInt16LE(wrapped.length);
    return Buffer.concat([head, credentials, length, wrapped]);
}

/** Asks to join the account's own session, never the Mac's display. */
export function sessionCommand(consoleUser) {
    const message = Buffer.alloc(74);
    message.writeUInt16BE(72, 0);
    message.writeUInt16BE(1, 2);
    message[8] = 2;
    const name = Buffer.from(consoleUser, 'latin1').subarray(0, 63);
    name.copy(message, 10);
    return message;
}

function viewerSetup() {
    const info = Buffer.alloc(66);
    info[0] = 0x21;
    info.writeUInt16BE(62, 2);
    info.writeUInt16BE(1, 4);
    info.writeUInt32BE(2, 6);
    info.writeUInt32BE(6, 10);
    info.writeUInt32BE(1, 14);
    info.writeUInt32BE(15, 22);
    Buffer.from([0xb0, 0, 0x0c, 0x03, 0x90, 0, 0, 0, 0, 0, 0x40]).copy(info, 34);
    // Mode 0 observes: no keyboard or mouse input ever goes through this.
    return Buffer.concat([info, Buffer.from([0x0a, 0, 0, 0])]);
}

/** Joins the session. Resolves with the open socket, which then only discards. */
export function join({port, host = '127.0.0.1', username, password, timeout = HANDSHAKE_TIMEOUT_MS}) {
    const startedAt = Date.now();
    const socket = net.connect({host, port});
    socket.setNoDelay(true);
    socket.setKeepAlive(true, 30_000);
    let buffered = Buffer.alloc(0), wanted = null, failure = null;

    const pump = () => {
        if (!wanted) return;
        if (failure) { wanted.reject(failure); wanted = null; return; }
        if (buffered.length < wanted.count) return;
        const {count, resolve} = wanted;
        wanted = null;
        const bytes = buffered.subarray(0, count);
        buffered = buffered.subarray(count);
        resolve(bytes);
    };
    const onData = bytes => { buffered = Buffer.concat([buffered, bytes]); pump(); };
    const fail = error => { failure ??= error; pump(); };
    socket.on('data', onData);
    socket.on('error', fail);
    socket.on('close', () => fail(new Error('Screen Sharing closed the connection')));
    const read = count => new Promise((resolve, reject) => {
        if (count > 1 << 20) { reject(new Error('unexpected message length')); return; }
        wanted = {count, resolve, reject};
        pump();
    });
    const timer = setTimeout(() => fail(new Error('Screen Sharing did not answer in time')), timeout);

    return (async () => {
        const version = await read(12);
        if (version.toString('latin1', 0, 11) !== 'RFB 003.889') throw new Error('not Apple Screen Sharing');
        socket.write(version);
        const types = await read((await read(1))[0]);
        if (!types.includes(33)) throw new Error('unsupported sign-in method');
        socket.write(Buffer.from([33, 0, 0, 0, 10, 1, 0, 0x52, 0x53, 0x41, 0x31, 0, 0, 0, 0]));
        const serverKey = await read((await read(4)).readUInt32BE(0));
        socket.write(credentialMessage(serverKey, username, password));
        await read((await read(4)).readUInt32BE(0));
        if ((await read(4)).readUInt32BE(0) !== 0) throw Object.assign(new Error('sign-in refused'), {exitCode: EXIT_REFUSED});

        socket.write(Buffer.from([0xc1]));
        const name = await read((await read(24)).readUInt32BE(20));
        // Without this question the server would share the Mac's own display.
        if (name.length < 22 || name[0] !== 0 || !(name[5] & 4)) throw new Error('no session to choose');
        const info = await read((await read(2)).readUInt16BE(0));
        const user = info.subarray(10);
        const end = user.indexOf(0);
        socket.write(sessionCommand(user.toString('latin1', 0, end < 0 ? user.length : end)));
        for (;;) {
            const status = (await read((await read(2)).readUInt16BE(0))).readUInt32BE(2);
            if (status === 0 || status === 4) break;
            if (status !== 2 && status !== 3) throw new Error(`session refused (${status})`);
        }
        socket.write(viewerSetup());
        // Keep the settle window inside the caller's handshake timeout.
        const settle = Math.min(SETTLE_MS, Math.max(0, timeout - (Date.now() - startedAt)));
        await new Promise(resolve => setTimeout(resolve, settle));
        if (failure) throw failure;
        socket.off('data', onData);
        buffered = Buffer.alloc(0);
        socket.resume();
        return socket;
    })().catch(error => { socket.destroy(); throw error; }).finally(() => clearTimeout(timer));
}

async function main() {
    const [port, statusPath, repairTool, uid] = process.argv.slice(2);
    let stopping = false, quickDrops = 0, everHeld = false;
    let socket = null, statusServer = null, finished = false;

    const finish = code => {
        if (finished) return;
        finished = true;
        stopping = true;
        try { unlinkSync(statusPath); } catch { /* already gone */ }
        // Losing a held display can leave the main account's windows stuck.
        if (everHeld && repairTool && repairTool !== '-') {
            spawn(repairTool, [], {detached: true, stdio: 'ignore'}).on('error', () => {}).unref();
        }
        setTimeout(() => process.exit(code), 50);
    };
    const stop = () => {
        if (stopping) return;
        socket?.destroy();
        finish(0);
    };
    // Handle SIGTERM from the very start (including staysSignedIn/join before
    // the status socket exists), so releaseSessionKeepers never leaves an orphan.
    process.on('SIGTERM', stop);

    // The password arrives on stdin, so it never shows in the process list.
    let input = '';
    for await (const chunk of process.stdin) input += chunk;
    let parsed = null;
    try { parsed = JSON.parse(input); } catch { /* never print raw JSON errors */ }
    input = '';
    if (!parsed || typeof parsed.username !== 'string' || typeof parsed.password !== 'string') {
        throw new Error('invalid keeper input');
    }
    const {username, password, displays} = parsed;

    const startBy = Date.now() + START_DEADLINE_MS;
    // Right after a sign-in the Dock can still be on its way.
    while (!await staysSignedIn(uid, startBy - 100)) {
        if (Date.now() + RETRY_MS > startBy) throw new Error('the account is not signed in');
        await sleep(Math.min(RETRY_MS, Math.max(50, startBy - Date.now())));
    }
    socket = await join({port: Number(port), username, password, timeout: Math.max(1, startBy - Date.now())});
    if (stopping) { socket.destroy(); return; }
    const status = statusServer = net.createServer(client => {
        client.on('error', () => {});
        // Any answer means it is alive. Only "held" means the display is safe.
        client.end(socket ? `held ${displays}\n` : 'joining\n');
    });
    const hold = () => {
        everHeld = true;
        const joined = Date.now();
        const dropped = async () => {
            if (stopping) return;
            socket = null;
            quickDrops = Date.now() - joined < QUICK_DROP_MS ? quickDrops + 1 : 0;
            const deadline = Date.now() + REJOIN_DEADLINE_MS;
            while (!stopping && quickDrops <= MAX_QUICK_DROPS && await staysSignedIn(uid, deadline)) {
                const timeout = deadline - Date.now();
                if (stopping || timeout <= SETTLE_MS + 200) break;
                try {
                    const next = await join({port: Number(port), username, password, timeout: timeout - 100});
                    // Never report "held" after macOS's 15s teardown window.
                    if (stopping || Date.now() >= deadline || next.destroyed) {
                        next.destroy();
                        break;
                    }
                    socket = next;
                    hold();
                    return;
                } catch (error) {
                    if (error.exitCode === EXIT_REFUSED) {
                        if (!stopping) { socket?.destroy(); finish(EXIT_REFUSED); }
                        return;
                    }
                }
                await sleep(Math.min(RETRY_MS, Math.max(50, deadline - Date.now())));
            }
            stop();
        };
        // It can close between the join and this line.
        if (socket.destroyed) dropped(); else socket.once('close', dropped);
    };
    hold();
    // If RmacDP crashes or is force-quit, don't stay behind as an orphan that
    // holds a virtual display (and the password in memory) forever.
    const ownerPid = process.ppid;
    const parentWatch = setInterval(() => {
        if (process.ppid !== ownerPid || process.ppid === 1) stop();
    }, 5_000);
    parentWatch.unref();
    try { unlinkSync(statusPath); } catch { /* none left over */ }
    status.on('error', stop);
    status.listen(statusPath, () => {
        chmodSync(statusPath, 0o600);
        process.stdout.on('error', () => {});
        process.stdout.write('held\n');
    });
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
    main().catch(error => {
        process.stderr.write(`${error.message}\n`);
        process.exit(error.exitCode ?? 1);
    });
}
