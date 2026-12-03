package com.sucrune.probe.tests

import org.json.JSONObject

/** Default coverage accepts a broker fallback; known-capable devices can require
 * direct reads with -e expect_exec_direct_read true. Keep traces out of timing. */
internal fun nodeExecSnapshotCase(
    expectDirectRead: Boolean,
    runNode: (source: String, extraEnv: List<String>) -> JSONObject
): Pair<String, () -> String> = "linux_guest_fork_node_exec_snapshots" to {
    val source = """
        const assert = require('node:assert/strict');
        const fs = require('node:fs');
        const {spawn} = require('node:child_process');
        const node = '/usr/bin/node';
        // Read only ELF metadata, not the large Node image. Identify the actual
        // PT_INTERP so both snapshot sizes are checked independently.
        const fd = fs.openSync(node, 'r');
        let interpreter, nodeBytes;
        try {
          nodeBytes = fs.fstatSync(fd).size;
          const header = Buffer.alloc(64);
          assert.equal(fs.readSync(fd, header, 0, 64, 0), 64);
          assert.equal(header.readUInt32LE(0), 0x464c457f);
          assert.equal(header[4], 2); assert.equal(header[5], 1);
          const offset = Number(header.readBigUInt64LE(32));
          const width = header.readUInt16LE(54), count = header.readUInt16LE(56);
          assert.equal(width, 56); assert.ok(count > 0 && count < 128);
          const entry = Buffer.alloc(width);
          for (let i = 0; i < count; i++) {
            assert.equal(fs.readSync(fd, entry, 0, width, offset + i * width), width);
            if (entry.readUInt32LE(0) !== 3) continue;
            assert.equal(interpreter, undefined);
            const length = Number(entry.readBigUInt64LE(32));
            assert.ok(length > 1 && length <= 4096);
            const name = Buffer.alloc(length);
            assert.equal(fs.readSync(fd, name, 0, length, Number(entry.readBigUInt64LE(8))), length);
            assert.equal(name[length - 1], 0);
            interpreter = name.subarray(0, -1).toString();
          }
        } finally { fs.closeSync(fd); }
        assert.ok(interpreter && interpreter.startsWith('/'));
        const interpreterBytes = fs.statSync(interpreter).size;
        const child = spawn(node, ['-e', 'process.stdout.write("exec-snapshot-child-ok")'], {
          stdio: ['pipe', 'pipe', 'pipe'], cwd: '/', env: process.env
        });
        child.stdin.end();
        let stdout = '', stderr = '', exited = false;
        child.stdout.setEncoding('utf8').on('data', data => { stdout += data; });
        child.stderr.setEncoding('utf8').on('data', data => { stderr += data; });
        child.once('error', error => { console.error(error); process.exitCode = 71; });
        child.once('exit', (code, signal) => { exited = code === 0 && signal === null; });
        child.once('close', (code, signal) => {
          assert.equal(exited, true);
          assert.equal(code, 0); assert.equal(signal, null);
          assert.ok(child.pid > 0 && child.pid !== process.pid);
          assert.equal(stdout, 'exec-snapshot-child-ok');
          assert.equal(stderr, '');
          console.log(JSON.stringify({nodeBytes, interpreterBytes}));
        });
    """.trimIndent()
    val record = runNode(source, listOf("SUCRUNE_TRACE_FAULTS=1"))
    val native = record.getJSONObject("result").getJSONObject("native")
    // runNode uses completed(), which checks all four cleanup barriers and
    // runner identity, including the process_exit_group reporting variant.
    check(!record.getBoolean("truncated") && native.getBoolean("runner_waited")) { record.toString() }
    val result = JSONObject(record.getString("stdout").trim())
    // Raw supervisor diagnostics use execution stderr before guest stdio remapping.
    val lines = record.getString("stderr").lineSequence().filter(String::isNotBlank).toList()
    check(lines.size == 2) { "Expected program and PT_INTERP snapshot diagnostics: $lines" }
    val pattern = Regex("""\[sucrune-fork\] exec-snapshot read_fd=(\d+) direct_calls=(\d+) direct_bytes=(\d+) broker_calls=(\d+) broker_bytes=(\d+) error=(\d+)""")
    val sizes = listOf(result.getLong("nodeBytes"), result.getLong("interpreterBytes"))
    var directBytes = 0L
    var brokerBytes = 0L
    lines.forEachIndexed { index, line ->
        val fields = checkNotNull(pattern.matchEntire(line)) { "Unexpected snapshot diagnostic: $line" }
            .groupValues.drop(1).map(String::toLong)
        val received = fields[0]
        val directCalls = fields[1]
        val direct = fields[2]
        val brokerCalls = fields[3]
        val broker = fields[4]
        val error = fields[5]
        check(received in 0L..1L && error == 0L && sizes[index] > 0L && direct + broker >= sizes[index]) { line }
        check((direct == 0L || (received == 1L && directCalls > 0L)) && (broker == 0L || brokerCalls > 0L)) { line }
        if (expectDirectRead) check(received == 1L && directCalls > 0L && direct >= sizes[index] && brokerCalls == 0L && broker == 0L) {
            "Expected direct reads for ${if (index == 0) "Node" else "PT_INTERP"}: $line"
        }
        directBytes += direct
        brokerBytes += broker
    }
    // The fresh runner accepts both image FDs only after checking all four seals.
    // Existing process/shebang cases retain preflight-error and cancellation coverage.
    "Node and its PT_INTERP completed fork-exec through the sealed-image receiver; " +
        "direct bytes=$directBytes, broker bytes=$brokerBytes (direct required=$expectDirectRead)."
}
