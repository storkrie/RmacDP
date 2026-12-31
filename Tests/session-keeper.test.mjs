// Offline tests for the session keeper helper and its RmacDP wiring.

import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import {constants, createDecipheriv, generateKeyPairSync, privateDecrypt} from 'node:crypto';
import {execFileSync, spawn} from 'node:child_process';
import {existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join as joinPath} from 'node:path';
import {fileURLToPath} from 'node:url';

const repository = fileURLToPath(new URL('..', import.meta.url));
const script = fileURLToPath(new URL('../Sources/session-keeper.mjs', import.meta.url));
const main = readFileSync(new URL('../Sources/main.swift', import.meta.url), 'utf8');
const {publicKey, privateKey} = generateKeyPairSync('rsa', {modulusLength: 2048});
const rsa3072 = generateKeyPairSync('rsa', {modulusLength: 3072});

/** A Screen Sharing server that records what the helper sends. */
async function fakeServer({type = 'spki', auth = 0, askSession = true, results = [0], keypair = {publicKey, privateKey}} = {}) {
    const publicKey = keypair.publicKey, privateKey = keypair.privateKey;
    const seen = {after: Buffer.alloc(0), joins: 0};
    const sockets = new Set();
    const server = net.createServer(async socket => {
        sockets.add(socket);
        socket.on('error', () => {});
        socket.on('close', () => sockets.delete(socket));
        const iterator = socket[Symbol.asyncIterator]();
        let data = Buffer.alloc(0);
        const read = async n => {
            while (data.length < n) {
                const {value, done} = await iterator.next();
                if (done) throw new Error('client left');
                data = Buffer.concat([data, value]);
            }
            const out = data.subarray(0, n);
            data = data.subarray(n);
            return out;
        };
        const u16 = n => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b; };
        const u32 = n => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
        try {
            socket.write('RFB 003.889\n');
            await read(12);
            socket.write(Buffer.from([2, 30, 33]));
            assert.equal((await read(15))[0], 33);
            const der = publicKey.export({type, format: 'der'});
            const payload = Buffer.concat([Buffer.from([1, 0, 0, 0]), u16(der.length), der, Buffer.from([0])]);
            socket.write(Buffer.concat([u32(payload.length), payload]));
            const blob = await read((await read(4)).readUInt32BE(0));
            const wrapped = blob.subarray(138, 138 + blob.readUInt16LE(136));
            const raw = privateDecrypt({key: privateKey, padding: constants.RSA_NO_PADDING}, wrapped);
            const decipher = createDecipheriv('aes-128-ecb', raw.subarray(-16), null).setAutoPadding(false);
            const plain = Buffer.concat([decipher.update(blob.subarray(8, 136)), decipher.final()]);
            const text = at => plain.toString('utf8', at, plain.indexOf(0, at));
            seen.credentials = [text(0), text(64)];
            socket.write(u32(0));
            socket.write(u32(auth));
            if (auth) return void socket.end();
            seen.init = (await read(1))[0];
            const name = Buffer.alloc(30);
            name[5] = askSession ? 4 : 0;
            socket.write(Buffer.concat([Buffer.alloc(20), u32(name.length), name]));
            if (askSession) {
                const info = Buffer.concat([u16(1), u32(5), u32(0), Buffer.from('owner\0')]);
                socket.write(Buffer.concat([u16(info.length), info]));
                seen.command = await read(74);
                for (const status of results) {
                    const body = Buffer.concat([u16(1), u32(status), Buffer.alloc(74)]);
                    socket.write(Buffer.concat([u16(body.length), body]));
                }
            }
            seen.after = data;
            seen.joins++;
            for (;;) {
                const {value, done} = await iterator.next();
                if (done) return;
                seen.after = Buffer.concat([seen.after, value]);
            }
        } catch (error) { seen.error = error.message; }
    });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    return {seen, sockets, port: server.address().port,
            close: () => { sockets.forEach(s => s.destroy()); server.close(); }};
}

// Offline tests must not depend on the host's console session (SSH/headless).
function runHelper(server, {uid = process.getuid(), testBypass = uid === process.getuid(), ...extra} = {}) {
    const dir = mkdtempSync(joinPath(tmpdir(), 'rmacdp-keep-'));
    const status = joinPath(dir, 'k.sock');
    const marker = joinPath(dir, 'repaired');
    const repair = joinPath(dir, 'repair.sh');
    writeFileSync(repair, `#!/bin/sh\ntouch '${marker}'\n`, {mode: 0o755});
    const child = spawn(process.execPath, [script, String(server.port), status, repair, String(uid)], {
        env: {...process.env, RMACDP_KEEPER_TEST_SIGNED_IN: testBypass ? '1' : '0'},
    });
    child.stdin.end(JSON.stringify({username: 'second', password: 'pässword', displays: '1920x1080@1', ...extra}));
    let errors = '';
    child.stderr.on('data', bytes => { errors += bytes; });
    const exited = new Promise(resolve => child.on('exit', code => resolve({code, errors})));
    const held = Promise.race([
        new Promise(resolve => child.stdout.once('data', bytes => resolve(String(bytes)))),
        exited.then(({code}) => `exit ${code}`)]);
    return {child, dir, status, marker, exited, held,
            cleanup: () => { child.kill('SIGKILL'); rmSync(dir, {recursive: true, force: true}); }};
}

const ask = path => new Promise((resolve, reject) => {
    let text = '';
    net.connect(path).on('data', bytes => { text += bytes; }).on('end', () => resolve(text)).on('error', reject);
});
const wait = ms => new Promise(r => setTimeout(r, ms));

function swiftFunctionBody(source, signature) {
    const start = source.indexOf(signature);
    assert.notEqual(start, -1, `missing ${signature}`);
    const openBrace = source.indexOf('{', start);
    let depth = 0;
    for (let i = openBrace; i < source.length; i++) {
        if (source[i] === '{') depth++;
        else if (source[i] === '}' && --depth === 0) return source.slice(start, i + 1);
    }
    throw new Error(`unbalanced braces in ${signature}`);
}

function compileSwift(sources, dir) {
    const out = joinPath(dir, 'harness');
    execFileSync('/usr/bin/swiftc', [...sources, '-o', out], {cwd: dir, encoding: 'utf8', timeout: 90_000});
    return out;
}

test('session-keeper.mjs behavior against a fake Screen Sharing server', {concurrency: true}, async t => {
    for (const type of ['spki', 'pkcs1']) {
        await t.test(`joins the account's session and only observes (${type} key)`, {timeout: 30000}, async tt => {
            const server = await fakeServer({type, results: [2, 4]});
            const helper = runHelper(server);
            tt.after(() => { helper.cleanup(); server.close(); });
            assert.equal(await helper.held, 'held\n');
            assert.deepEqual(server.seen.credentials, ['second', 'pässword']);
            assert.equal(server.seen.command[8], 2, "its own session, never the Mac's display");
            assert.equal(server.seen.after.length, 70);
            assert.equal(server.seen.after[0], 0x21);
            assert.deepEqual([...server.seen.after.subarray(66)], [0x0a, 0, 0, 0]);
            assert.equal(await ask(helper.status), 'held 1920x1080@1\n');

            for (const socket of [...server.sockets]) socket.destroy();
            await wait(200);
            assert.equal(await ask(helper.status), 'joining\n', 'it never claims a display it may have lost');
            assert.equal(existsSync(helper.marker), false);
            let answer = '';
            for (let i = 0; i < 200 && answer !== 'held 1920x1080@1\n'; i++) {
                try { answer = await ask(helper.status); } catch { answer = ''; }
                if (answer !== 'held 1920x1080@1\n') await wait(50);
            }
            assert.equal(answer, 'held 1920x1080@1\n', 'it joins again before the display is removed');
            assert.equal(server.seen.joins, 2);

            helper.child.kill('SIGTERM');
            assert.equal((await helper.exited).code, 0);
            assert.equal(existsSync(helper.status), false);
            for (let i = 0; i < 60 && !existsSync(helper.marker); i++) await wait(100);
            assert.ok(existsSync(helper.marker), 'the display went away, so placement is checked');
        });
    }

    await t.test('it never signs a signed-out account in', {timeout: 20000}, async tt => {
        const server = await fakeServer();
        // A real UID check with testBypass off: UID 4,000,000 is never signed in.
        const helper = runHelper(server, {uid: 4_000_000});
        tt.after(() => { helper.cleanup(); server.close(); });
        const {code, errors} = await helper.exited;
        assert.equal(code, 1);
        assert.match(errors, /not signed in/);
        assert.equal(server.sockets.size, 0);
    });

    await t.test('joins with a 3072-bit RSA server key', {timeout: 20000}, async tt => {
        const server = await fakeServer({keypair: rsa3072});
        const helper = runHelper(server);
        tt.after(() => { helper.cleanup(); server.close(); });
        assert.equal(await helper.held, 'held\n');
        assert.deepEqual(server.seen.credentials, ['second', 'pässword']);
        helper.child.kill('SIGTERM');
        assert.equal((await helper.exited).code, 0);
    });

    await t.test('malformed stdin never echoes input bytes in stderr', {timeout: 10000}, async tt => {
        const dir = mkdtempSync(joinPath(tmpdir(), 'rmacdp-badstdin-'));
        tt.after(() => rmSync(dir, {recursive: true, force: true}));
        const child = spawn(process.execPath, [script, '1', joinPath(dir, 'k.sock'), '-', '504']);
        child.stdin.end('{"username":"second","password":"TopSecretPassword123",broken');
        const {code, errors} = await new Promise(resolve => {
            let errors = '';
            child.stderr.on('data', b => { errors += b; });
            child.on('exit', code => resolve({code, errors}));
        });
        assert.equal(code, 1);
        assert.match(errors, /invalid keeper input/);
        assert.ok(!errors.includes('TopSecretPassword123'));
    });

    await t.test('it gives up before macOS would have removed the display', {timeout: 30000}, async tt => {
        const server = await fakeServer();
        const helper = runHelper(server);
        tt.after(() => { helper.cleanup(); server.close(); });
        assert.equal(await helper.held, 'held\n');
        const dropped = Date.now();
        server.close();
        assert.equal((await helper.exited).code, 0);
        assert.ok(Date.now() - dropped < 15_000);
        assert.equal(existsSync(helper.status), false);
    });

    await t.test('a refused password is reported apart from other failures', {timeout: 20000}, async tt => {
        const refused = await fakeServer({auth: 1});
        const denied = await fakeServer({results: [1]});
        const shared = await fakeServer({askSession: false});
        const helpers = [refused, denied, shared].map(server => runHelper(server));
        tt.after(() => { helpers.forEach(h => h.cleanup()); [refused, denied, shared].forEach(s => s.close()); });
        const results = await Promise.all(helpers.map(h => h.exited));
        assert.deepEqual(results.map(r => r.code), [2, 1, 1]);
        assert.match(results[2].errors, /no session to choose/, "it must never join the Mac's own display");
        assert.ok(results.every(r => !r.errors.includes('pässword')));
        assert.ok(helpers.every(h => !existsSync(h.status)));
    });
});

test('Swift SessionKeeper starts, finds and stops the helper (password via stdin only)', {timeout: 90000}, async () => {
    const server = await fakeServer();
    const dir = mkdtempSync(joinPath(tmpdir(), 'rmacdp-keep-swift-'));
    try {
        const start = main.indexOf('// BEGIN session-keeper');
        const end = main.indexOf('// END session-keeper');
        assert.ok(start !== -1 && end > start);
        const core = main.slice(start, end);
        const swiftFile = joinPath(dir, 'main.swift');
        writeFileSync(swiftFile, `import Foundation
${core.replace('"5900"', `"${server.port}"`)}
let dir = URL(fileURLWithPath: "${dir}")
precondition(SessionKeeper.displays(fromAnswer: "held 1x1@1\\n") == "1x1@1")
precondition(SessionKeeper.displays(fromAnswer: "") == nil && SessionKeeper.displays(fromAnswer: "no 1") == nil)
precondition(SessionKeeper.held(502, in: dir) == nil)
let process = try SessionKeeper.start(node: "${process.execPath}", script: URL(fileURLWithPath: "${script}"),
    repairTool: URL(fileURLWithPath: "-"), statusPath: SessionKeeper.statusPath(502, in: dir), userID: getuid(),
    username: "second", password: "super-secret-pw", displays: "1920x1080@1")
precondition(!(process.arguments ?? []).contains { $0.contains("super-secret-pw") })
var held: SessionKeeper.Held?
for _ in 0..<100 where held == nil { usleep(100_000); held = SessionKeeper.held(502, in: dir) }
print("PID=\(process.processIdentifier) HELD=\(String(describing: held)) RUNNING=\(process.isRunning) ST=\(process.isRunning ? -1 : process.terminationStatus)")
precondition(held == SessionKeeper.Held(pid: process.processIdentifier, displays: "1920x1080@1"))
kill(held!.pid, SIGTERM)
process.waitUntilExit()
precondition(SessionKeeper.held(502, in: dir) == nil)
print("SWIFT_KEEPER_OK")
`);
        const bin = compileSwift([swiftFile], dir);
        // Async spawn: the fake RFB server runs on this process's event loop.
        const {code, out, errors} = await new Promise(resolve => {
            const child = spawn(bin, [], {timeout: 30_000});
            let out = '', errors = '';
            child.stdout.on('data', b => { out += b; });
            child.stderr.on('data', b => { errors += b; });
            child.on('exit', code => resolve({code, out, errors}));
        });
        assert.equal(code, 0, `${errors}\n${out}`);
        assert.match(out, /SWIFT_KEEPER_OK/);
    } finally {
        server.close();
        rmSync(dir, {recursive: true, force: true});
    }
});

test('WindowRepair pure logic decides placement and bounds mode refreshes', () => {
    const dir = mkdtempSync(joinPath(tmpdir(), 'rmacdp-winrepair-'));
    try {
        const src = readFileSync(joinPath(repository, 'Sources/WindowRepair/main.swift'), 'utf8');
        const core = src.slice(src.indexOf('// BEGIN window-repair-core'), src.indexOf('// END window-repair-core'));
        const swiftFile = joinPath(dir, 'main.swift');
        writeFileSync(swiftFile, `import Foundation
${core}
import CoreGraphics
precondition(WindowRepairLogic.isMisplaced(CGPoint(x: 0, y: 0), requested: CGPoint(x: 100, y: 400), height: 8, screenHeight: 900))
precondition(!WindowRepairLogic.isMisplaced(CGPoint(x: 100, y: 492), requested: CGPoint(x: 100, y: 400), height: 8, screenHeight: 900))
let cur = WindowRepairLogic.Mode(width: 1920, height: 1080, pixelWidth: 1920, pixelHeight: 1080, refreshRate: 60)
let opts = [WindowRepairLogic.Mode(width: 1024, height: 768, pixelWidth: 1024, pixelHeight: 768, refreshRate: 60),
            WindowRepairLogic.Mode(width: 1920, height: 1080, pixelWidth: 1920, pixelHeight: 1080, refreshRate: 60),
            WindowRepairLogic.Mode(width: 1680, height: 1050, pixelWidth: 1680, pixelHeight: 1050, refreshRate: 60)]
precondition(WindowRepairLogic.closestMode(to: cur, in: opts) == 2)
var now: TimeInterval = 0, repairs = 0
WindowRepairLogic.watch(now: { now }, wait: { now += $0 }, isStuck: { true }) { repairs += 1; return true }
precondition(repairs == WindowRepairLogic.maximumRepairs)
now = 0; repairs = 0; var calls = 0
WindowRepairLogic.watch(now: { now }, wait: { now += $0 }, isStuck: { true }) {
    calls += 1
    if calls <= 2 { return false }
    repairs += 1; return true
}
precondition(repairs == WindowRepairLogic.maximumRepairs, "transient repair failures must not abort watch")
now = 0; calls = 0
WindowRepairLogic.watch(now: { now }, wait: { now += $0 }, isStuck: { true }) {
    calls += 1; return false
}
precondition(calls == WindowRepairLogic.maximumRepairFailures)
print("WINREPAIR_OK")
`);
        const bin = compileSwift([swiftFile], dir);
        assert.match(execFileSync(bin, {encoding: 'utf8'}), /WINREPAIR_OK/);
    } finally {
        rmSync(dir, {recursive: true, force: true});
    }
});

test('RmacDP wires the keeper opt-in, safety release and kept-session reattach safely', () => {
    assert.match(main, /"keepDisplayAlive"\) as\? Bool \?\? false/);
    assert.match(main, /if logsOutOnClose \|\| !keepDisplayAlive \{ releaseSessionKeepers\(\) \}/);
    assert.match(main, /if wantsLogout \{ keepDisplayBox\.state = \.off \}/);

    // Safety disconnect releases keepers; user Disconnect keeps them when enabled.
    assert.equal((main.match(/disconnectViewers\(loggingOut: false\)/g) || []).length, 3);
    const disconnect = main.slice(main.indexOf('private func disconnectViewers(loggingOut: Bool)'),
                                  main.indexOf('@objc func disconnectAllViewers()'));
    const optOutBranch = disconnect.slice(disconnect.indexOf('if !loggingOut || !logsOutOnClose'),
                                         disconnect.indexOf('} else {', disconnect.indexOf('if !loggingOut || !logsOutOnClose')));
    assert.match(optOutBranch, /if !loggingOut \{\s+releaseSessionKeepers\(\)\s+\}/);

    // stopViewer never tears down keepRequests on ordinary viewer close.
    assert.doesNotMatch(swiftFunctionBody(main, 'private func stopViewer('), /keepRequests\.removeValue/);

    // Keeper only joins an account macOS says is signed in, never a display it may have lost.
    const keep = main.slice(main.indexOf('private func keepSessions()'), main.indexOf('private func isKept('));
    assert.match(keep, /consoleSessionEntries\(\)\?\.contains\(where: \{ \$0\.userID == userID \}\) == true/);
    assert.match(keep, /displaySeen\.timeIntervalSinceNow < -SessionKeeper\.displayGrace/);
    assert.match(keep, /last\?\.terminationStatus != SessionKeeper\.refusedStatus/);

    // Quitting RmacDP cleans up its keeper processes (no orphans holding passwords).
    assert.match(swiftFunctionBody(main, 'func applicationWillTerminate('), /releaseSessionKeepers\(\)/);
    assert.match(keep, /terminationStatus == SessionKeeper\.refusedStatus/);

    // Seat 2 lifecycle guards: logout refusal must not strip the keeper, and
    // a kept-session reconnect must still verify the keeper before page load.
    const beginLogout = swiftFunctionBody(main, 'private func beginLogout(');
    const beforeDecision = beginLogout.slice(0, beginLogout.indexOf('LogoutCoordinator.startDecision'));
    assert.doesNotMatch(beforeDecision, /releaseSessionKeepers/);
    assert.match(beginLogout, /case \.request\(let fingerprint\):\s+releaseSessionKeepers\(for: \[userID\]\)/);
    assert.match(main, /viewer\.attachKeptSession = keptSession/);
    assert.match(main, /if keptSession, !isKept\(userID\)/);
    assert.match(readFileSync(new URL('../Sources/DesktopViewer.swift', import.meta.url), 'utf8'),
                 /if fixedMode \|\| attachKeptSession \{\s*guard let fixedResolutionProblem/);
    assert.match(swiftFunctionBody(main, 'private func keepSessions()'), /!held, request\.attempts >= 6/);
    assert.match(main, /Release Kept Displays/);
});
