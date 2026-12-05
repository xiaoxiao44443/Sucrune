package com.sucrune.probe.tests

import android.content.res.AssetManager
import android.os.SystemClock
import com.sucrune.probe.RuntimeClient
import org.json.JSONObject
import java.security.MessageDigest

/** Native Node child_process.fork only. The caller owns every execution/project. */
internal fun nodeIpcCases(
    assets: AssetManager, client: RuntimeClient, project: String,
    startNode: (List<String>, Long) -> String, completed: (String) -> JSONObject,
    runProgram: (String, List<String>) -> JSONObject, barriers: (JSONObject) -> Unit
): List<Pair<String, () -> String>> {
    val directory = "/workspace/node-ipc"
    val script = "$directory/fork-fixture.cjs"
    fun receipt(mode: String): JSONObject {
        val record = completed(startNode(listOf(script, mode), 30_000))
        check(record.getString("stderr").isEmpty() && !record.optBoolean("truncated")) { record.toString() }
        val value = JSONObject(record.getString("stdout").trim())
        check(value.getBoolean("ok") && value.getString("kind") == "node-fork-ipc" &&
            value.getString("mode") == mode && value.getString("version") == "v24.22.2" &&
            !value.getBoolean("connected")) { value.toString() }
        check(value.getInt("children") == if (mode == "nested") 2 else 1)
        return value
    }
    fun stopCase(timeout: Boolean): String {
        val started = SystemClock.elapsedRealtime()
        val id = startNode(listOf(script, "hold"), if (timeout) 12_000 else 30_000)
        val deadline = SystemClock.elapsedRealtime() + 9_000
        var identities: List<Int>? = null
        while (SystemClock.elapsedRealtime() < deadline) {
            val live = client.getExecution(id)
            check(live.getString("state") == "running" && live.getString("stderr").isEmpty() && !live.optBoolean("truncated")) { live.toString() }
            val match = Regex("IPC_TREE_READY parent=(\\d+) child=(\\d+) grandchild=(\\d+)")
                .matchEntire(live.getString("stdout").trim())
            if (match != null) { identities = match.groupValues.drop(1).map(String::toInt); break }
            SystemClock.sleep(25)
        }
        val pids = checkNotNull(identities) { "IPC parent/child/grandchild did not become ready before the stop deadline" }
        check(pids.all { it > 0 } && pids.distinct().size == 3)
        SystemClock.sleep(150)
        if (!timeout) check(client.cancel(id))
        val record = client.waitFor(id, 20_000)
        check(record.getString("state") == if (timeout) "timed_out" else "cancelled") { record.toString() }
        check(record.getString("stderr").isEmpty() && !record.optBoolean("truncated")) { record.toString() }
        barriers(record)
        val native = record.getJSONObject("result").getJSONObject("native")
        check(native.getBoolean("runner_waited") && native.getBoolean("descendant_wait_complete") &&
            native.getInt("descendants_reaped") >= 2 && native.getBoolean("stop_requested")) { native.toString() }
        val before = listOf("parent", "child", "grandchild").map { client.readFile(project, "$directory/$it.heartbeat") }
        check(before.all { it.size > 8 }) { "All three processes must write live heartbeats before stopping" }
        SystemClock.sleep(300)
        listOf("parent", "child", "grandchild").forEachIndexed { index, name ->
            check(before[index].contentEquals(client.readFile(project, "$directory/$name.heartbeat"))) { "$name continued writing after cleanup barriers" }
        }
        check(SystemClock.elapsedRealtime() - started < 40_000) { "Stop verification must precede the fixture's 45-second safety TTL" }
        receipt("json")
        return "${record.getString("state")}: three distinct guest PIDs, descendants reaped, four cleanup barriers, stopped heartbeats and fresh fork reuse verified before the 45-second safety TTL"
    }
    return listOf(
        "linux_ipc_native_messages" to {
            val name = "linux-ipc-smoke"
            val metadata = assets.open("linux-fixtures/$name.json").bufferedReader().use { JSONObject(it.readText()) }
            assets.open("linux-fixtures/$name.elf").use {
                client.importFile(project, "/ipc-smoke", it, metadata.getLong("bytes"), metadata.getString("sha256"), executable = true)
            }
            val record = runProgram("/ipc-smoke", emptyList())
            check(record.getString("stdout") == "LINUX_IPC_OK multi_iov cmsg_cloexec nonblock eof dup_alias fork_exec rights_rejected\n" && record.getString("stderr").isEmpty()) { record.toString() }
            "Native ordinary socketpair messages, aliases, nonblocking/EOF and fork/exec passed; SCM_RIGHTS remains explicitly rejected"
        },
        "linux_ipc_node_fixture" to {
            client.makeDirectory(project, directory)
            val bytes = assets.open("node-ipc/fork-fixture.cjs").use { it.readBytes() }
            val sha = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it.toInt() and 255) }
            client.importFile(project, script, bytes.inputStream(), bytes.size.toLong(), sha, executable = false)
            val record = completed(startNode(listOf("--version"), 15_000))
            check(record.getString("stdout") == "v24.22.2\n" && record.getString("stderr").isEmpty()) { record.toString() }
            "Imported the versioned test source by length/SHA256; official guest Node 24.22.2 confirmed"
        }
    ) + listOf("json", "advanced", "bulk", "nested", "disconnect").map { mode ->
        "linux_node_fork_ipc_$mode" to {
            val value = receipt(mode)
            if (mode == "bulk") check(value.getInt("callbacks") == 4 && value.getInt("backpressure") > 0)
            "Original fork IPC $mode: ${value.getInt("children")} child processes; exact roundtrip and clean disconnect/close"
        }
    } + listOf(
        "linux_node_fork_ipc_cancel_reuse" to { stopCase(false) },
        "linux_node_fork_ipc_timeout_reuse" to { stopCase(true) }
    )
}

/** Optional, named test-APK bundle. No runtime dependency on an upper-layer app. */
internal fun nodeIpcExtraCase(
    assets: AssetManager, client: RuntimeClient, project: String, name: String,
    runNode: (List<String>, String, List<String>) -> JSONObject
): Pair<String, () -> String> {
    require(name.matches(Regex("[A-Za-z0-9][A-Za-z0-9_-]{0,39}"))) { "Invalid IPC extra bundle name" }
    return "linux_node_ipc_extra_$name" to {
        val assetRoot = "ipc-extra/$name"
        val manifest = assets.open("$assetRoot/manifest.json").bufferedReader().use { JSONObject(it.readText()) }
        check(manifest.getInt("schema_version") == 1 && manifest.getString("entry") == "entry.cjs")
        val files = manifest.getJSONArray("files")
        require(files.length() in 1..256)
        val root = "/workspace/ipc-extra/$name"
        val home = "$root/home"
        val names = hashSetOf<String>()
        var total = 0L
        val prepared = (0 until files.length()).map { index ->
            val file = files.getJSONObject(index)
            val relative = file.getString("path")
            require(relative.length in 1..512 && !relative.startsWith('/') && !relative.contains('\\') && !relative.contains('\u0000') &&
                relative.split('/').all { it.isNotEmpty() && it != "." && it != ".." && it.matches(Regex("[A-Za-z0-9_.@+-]+")) })
            require(names.add(relative)) { "Duplicate IPC extra bundle path" }
            val bytes = file.getLong("bytes")
            require(bytes in 0L..(32L * 1024 * 1024))
            total += bytes
            require(total <= 32L * 1024 * 1024)
            require(file.getString("sha256").matches(Regex("[A-Fa-f0-9]{64}")))
            file
        }
        require("entry.cjs" in names)
        for (file in prepared) {
            val relative = file.getString("path")
            val destination = "$root/$relative"
            client.makeDirectory(project, destination.substringBeforeLast('/'))
            assets.open("$assetRoot/$relative").use {
                client.importFile(project, destination, it, file.getLong("bytes"), file.getString("sha256"), executable = false)
            }
        }
        client.makeDirectory(project, "$home/.dsh")
        client.makeDirectory(project, "$home/tmp")
        val record = runNode(listOf("$root/entry.cjs"), root,
            listOf("HOME=$home", "TMPDIR=$home/tmp", "SUCRUNE_NETWORK_POLICY=loopback", "SUCRUNE_PROCESS_SCOPE=project"))
        check(record.getString("stderr").isEmpty() && !record.optBoolean("truncated")) { "IPC extra bundle emitted stderr or truncated output" }
        val line = record.getString("stdout").lineSequence().filter { it.isNotBlank() }.lastOrNull()
        val receipt = JSONObject(checkNotNull(line) { "IPC extra bundle omitted its result receipt" })
        check(receipt.getBoolean("ok") && receipt.getString("kind").matches(Regex("[A-Za-z0-9_-]{1,64}")) && receipt.getInt("checks") > 0)
        "Named asset $name: ${files.length()} checked files/$total bytes; ${receipt.getString("kind")} ${receipt.getInt("checks")} checks, exit and cleanup barriers verified"
    }
}
