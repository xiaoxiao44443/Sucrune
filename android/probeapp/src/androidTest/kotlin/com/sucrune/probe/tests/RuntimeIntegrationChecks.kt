package com.sucrune.probe.tests

import android.content.res.AssetManager
import org.json.JSONObject

// RuntimeClient caps each argv entry at 4096 UTF-8 bytes. These ASCII fixtures
// are split without shell quoting or changing the production limit.
private fun integrationSourceArguments(source: String): List<String> {
    check(source.all { it.code < 128 })
    return listOf("-e", "eval(process.argv.slice(1).join(''))") + source.chunked(2_000)
}

/** Opt-in App-UID integration checks; the caller owns the unique project and its cleanup. */
internal fun runtimeIntegrationCases(
    assets: AssetManager,
    runNode: (List<String>) -> JSONObject
): List<Pair<String, () -> String>> = listOf(
    "linux_runtime_integration_fs_edges" to {
        val source = assets.open("runtime-integration/fs-edges.cjs").bufferedReader().use { it.readText() }
        val result = runNode(integrationSourceArguments(source))
        check(result.getString("stderr").isEmpty() && !result.optBoolean("truncated")) { result.toString() }
        val receipt = JSONObject(result.getString("stdout").trim())
        check(receipt.getString("fixture") == "runtime-integration-fs-edges" && receipt.getBoolean("ok")) { receipt.toString() }
        check(receipt.getInt("sizes") == 10 && receipt.getInt("fdRounds") == 128 &&
            receipt.getInt("fdReuses") > 0 && receipt.getInt("asyncFiles") == 32 && receipt.getBoolean("removed")) { receipt.toString() }
        "Ten boundary file sizes, stat/lstat/fstat, positioned reads, truncate, rename/unlink with open handles, FD reuse/EBADF, and 32 asynchronous closes verified; private fixture removed."
    },
    "linux_runtime_integration_sessions" to {
        val source = assets.open("runtime-integration/sessions.cjs").bufferedReader().use { it.readText() }
        val result = runNode(integrationSourceArguments(source))
        check(result.getString("stderr").isEmpty() && !result.optBoolean("truncated")) { result.toString() }
        val receipt = JSONObject(result.getString("stdout").trim())
        check(receipt.getString("fixture") == "runtime-integration-sessions" && receipt.getBoolean("ok")) { receipt.toString() }
        check(receipt.getInt("workers") == 4 && receipt.getInt("children") == 2 && receipt.getInt("echoes") == 16 &&
            receipt.getInt("workerRounds") == 48 && receipt.getInt("postSpawnRounds") == 64 && receipt.getBoolean("removed")) { receipt.toString() }
        "Four concurrent Node workers, two fork/exec children and TCP loopback echo overlapped filesystem metadata/open/read/close; parent continued 64 FD rounds after child teardown; private fixture removed."
    }
)

/** Reuse the exact sessions fixture and its correctness checks for a narrow timing run. */
internal fun runtimePerformanceSession(assets: AssetManager, runNode: (List<String>) -> JSONObject): JSONObject {
    var record: JSONObject? = null
    runtimeIntegrationCases(assets) { argv -> runNode(argv).also { record = it } }
        .single { it.first == "linux_runtime_integration_sessions" }.second()
    return checkNotNull(record)
}

/** Diagnostic only: all proc reads run on the App main thread, never in timed runs. */
internal fun runtimeManagerTaskSnapshot(instrumentation: android.app.Instrumentation): JSONObject {
    var snapshot: JSONObject? = null
    instrumentation.runOnMainSync {
        val rows = org.json.JSONArray()
        var vanished = 0
        java.io.File("/proc/self/task").listFiles().orEmpty().sortedBy { it.name.toIntOrNull() ?: Int.MAX_VALUE }.forEach { task ->
            val tid = task.name.toIntOrNull() ?: return@forEach
            val status = try { java.io.File(task, "status").readText() } catch (_: java.io.FileNotFoundException) { vanished++; return@forEach }
            fun field(key: String) = status.lineSequence().firstOrNull { it.startsWith("$key:") }?.substringAfter(':')?.trim()
            rows.put(JSONObject().put("tid", tid).put("name", checkNotNull(field("Name")))
                .put("cpus", checkNotNull(field("Cpus_allowed_list"))))
        }
        val main = (0 until rows.length()).map { rows.getJSONObject(it) }.single { it.getInt("tid") == android.os.Process.myTid() }
        snapshot = JSONObject().put("pid", android.os.Process.myPid()).put("uid", android.os.Process.myUid())
            .put("main_tid", android.os.Process.myTid()).put("main_cpus", main.getString("cpus"))
            .put("elapsed_ms", android.os.SystemClock.elapsedRealtime()).put("vanished", vanished).put("tasks", rows)
    }
    return checkNotNull(snapshot)
}

private fun runtimeCpuSet(value: String): Set<Int> = buildSet {
    value.split(',').forEach { span ->
        val ends = span.split('-'); require(ends.size in 1..2)
        val first = ends[0].toInt(); val last = if (ends.size == 2) ends[1].toInt() else first
        require(first in 0..4095 && last in first..4095)
        addAll(first..last)
    }
}

internal fun runtimePerformanceMaskEvidence(before: JSONObject, during: List<JSONObject>, after: JSONObject, affinity: String): JSONObject {
    require(affinity in setOf("off", "on") && during.size == 3)
    val mainMask = runtimeCpuSet(before.getString("main_cpus"))
    check(during.all { runtimeCpuSet(it.getString("main_cpus")) == mainMask } && runtimeCpuSet(after.getString("main_cpus")) == mainMask) {
        "App main-thread allowed CPUs changed during diagnostic"
    }
    fun rows(snapshot: JSONObject): Map<Int, JSONObject> {
        val array = snapshot.getJSONArray("tasks")
        return (0 until array.length()).associate { array.getJSONObject(it).let { row -> row.getInt("tid") to row } }
    }
    val old = rows(before); val finished = rows(after); val live = during.map(::rows)
    val ordered = mainMask.sorted()
    val groups = listOf(ordered.filterIndexed { index, _ -> index % 2 == 0 }.toSet(), ordered.filterIndexed { index, _ -> index % 2 == 1 }.toSet())
    val candidates = live.first().keys.filter { tid ->
        tid !in old && tid !in finished && live.all { current ->
            current[tid]?.let { row -> runtimeCpuSet(row.getString("cpus")) in groups } == true
        }
    }
    if (affinity == "on" && mainMask.size >= 4) check(candidates.isNotEmpty()) {
        "No new App task retained the expected CPU subgroup across all samples and exited with the owned execution"
    }
    return JSONObject().put("expected_affinity", affinity).put("main_unchanged", true)
        .put("eligible_cpu_count", mainMask.size).put("observed_group_task_ids", org.json.JSONArray(candidates))
        .put("group_observed", candidates.isNotEmpty()).put("before", before)
        .put("during", org.json.JSONArray(during)).put("after", after)
        .put("scope", "App-owned task observation; new stable subgroup tasks disappearing after owned execution, not a guest-affinity or hardware-capacity measurement")
}
