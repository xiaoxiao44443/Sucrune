package com.sucrune.probe.tests

import android.app.Activity
import android.app.Application
import android.app.Instrumentation
import android.content.Context
import android.content.pm.ApplicationInfo
import android.os.Bundle
import android.os.Process
import android.system.Os
import android.system.OsConstants
import android.util.Base64
import com.sucrune.probe.NativeProbe
import org.json.JSONObject
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.FileVisitResult
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.SimpleFileVisitor
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.FileTime
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/** Exercises the packaged Go core as the APK UID, without using the application's real runtime root. */
internal class FileEnsureChecks(private val instrumentation: Instrumentation,
                                private val context: Context, private val arguments: Bundle) {
    private var root: Path? = null
    private var cacheRoot: Path? = null
    private lateinit var workspace: Path
    private lateinit var environment: String
    private val body = "bundled asset \uD83C\uDF6C\n".toByteArray(Charsets.UTF_8)
    private val summary = StringBuilder()
    private var current = 0
    private var passed = 0
    private var failed = 0
    private var workersStopped = true
    @Volatile private var lastCoreEvidence = "none"
    private var caseEvidence = ""

    fun run() {
        var cleaned = false
        try {
            case("ensure_manager_identity") {
                val debuggable = context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0
                arguments.getString("expect_debuggable")?.let {
                    require(it == "true" || it == "false")
                    check(it == debuggable.toString())
                }
                check(Process.myUid() == context.applicationInfo.uid && Process.myUid() != 0 && Process.myUid() != 2000)
                check(Application.getProcessName() == context.packageName)
            }
            check(failed == 0) { "manager identity was not established" }
            record("identity uid=${Process.myUid()} app_uid=${context.applicationInfo.uid} " +
                "euid=${Os.geteuid()} gid=${Os.getgid()} egid=${Os.getegid()} pid=${Process.myPid()}")
            record("cache ${stat(context.cacheDir.toPath())}")
            record("files ${stat(context.filesDir.toPath())}")
            root = Files.createTempDirectory(context.filesDir.toPath(), PREFIX)
            environment = ok(JSONObject().put("op", "env.create").put("name", "isolated file.ensure fixture")).getString("id")
            workspace = java.nio.file.Paths.get(ok(request("env.paths")).getString("workspace"))
            check(workspace.toRealPath().startsWith(root!!.toRealPath()))
            record("core_root=${root!!.toRealPath()} ${stat(root!!)}")
            record("workspace=${workspace.toRealPath()} ${stat(workspace)}")
            case("ensure_create_and_same_identity") { createAndSame() }
            case("ensure_rechecks_changed_bytes") { changedBytes() }
            case("ensure_repairs_permissions") { permissions() }
            case("ensure_detaches_physical_hardlink") { physicalLink() }
            case("ensure_detaches_managed_hardlink") { managedLink() }
            case("ensure_detaches_shared_tool") { sharedTool() }
            case("ensure_rejects_symlinks_and_escape") { rejectedLinks() }
            case("ensure_size_bounds_and_repair") { sizes() }
            case("ensure_input_and_target_errors") { invalidTargets() }
            case("ensure_preserves_write_contract") { ordinaryWrite() }
            case("ensure_write_failure_preserves_file") { failedWrite() }
            case("ensure_concurrent_publication") { concurrentCalls() }
            case("ensure_cache_sgid_fallback") { cacheSgidFallback() }
        } catch (failure: Throwable) {
            failed++
            summary.append("Runner failed: ").append(failure.javaClass.simpleName).append('\n')
        } finally {
            try {
                check(workersStopped) { "worker completion required before fixture removal" }
                val fixtures = listOfNotNull(root?.let { it to context.filesDir.toPath() },
                    cacheRoot?.let { it to context.cacheDir.toPath() })
                for ((directory, parent) in fixtures) {
                    try { removeFixture(directory, parent) }
                    catch (failure: Throwable) {
                        failed++
                        summary.append("Fixture cleanup failed: ").append(failure.javaClass.simpleName).append('\n')
                    }
                }
                cleaned = fixtures.all { Files.notExists(it.first, NOFOLLOW_LINKS) }
            } catch (failure: Throwable) {
                failed++
                summary.append("Fixture cleanup failed: ").append(failure.javaClass.simpleName).append('\n')
            }
            instrumentation.finish(if (passed == TOTAL && failed == 0 && cleaned) Activity.RESULT_OK else Activity.RESULT_CANCELED,
                Bundle().apply {
                    putInt("passed", passed); putInt("failed", failed); putInt("expected_tests", TOTAL)
                    putInt("manager_uid", Process.myUid()); putInt("application_uid", context.applicationInfo.uid)
                    putInt("manager_pid", Process.myPid()); putBoolean("fixture_removed", cleaned)
                    putString("data_scope", "independent_private_files_core_and_cache_sgid_fixture")
                    putString("probe", "file_ensure")
                    putString("stream", "\n$summary\nPassed: $passed; failed: $failed; fixture removed: $cleaned\n")
                })
        }
    }

    private fun case(name: String, block: () -> Unit) {
        current++
        caseEvidence = ""
        lastCoreEvidence = "none"
        var detail = "PASS"
        try { block(); passed++ }
        catch (failure: Throwable) {
            failed++
            val frames = failure.stackTrace.filter { it.fileName == "FileEnsureChecks.kt" }.take(5)
                .joinToString(" <- ") { "${it.methodName}:${it.lineNumber}" }
            detail = "FAIL ${failure.javaClass.simpleName}: ${failure.message.orEmpty().take(500)}" +
                "\n  stack=$frames\n  last_core=$lastCoreEvidence" +
                if (caseEvidence.isEmpty()) "" else "\n  case=$caseEvidence"
        }
        summary.append(name).append(": ").append(detail).append('\n')
        instrumentation.sendStatus(if (detail == "PASS") 0 else -2, Bundle().apply {
            putString("id", "SucruneFileEnsure"); putString("class", FileEnsureChecks::class.java.name)
            putString("test", name); putInt("current", current); putInt("numtests", TOTAL)
            putString("stream", "\n$name: $detail\n")
        })
    }

    private fun request(op: String, path: String? = null) = JSONObject().put("op", op).put("env_id", environment).apply {
        path?.let { put("path", it) }
    }
    private fun content(op: String, path: String, bytes: ByteArray) = request(op, path)
        .put("content_base64", Base64.encodeToString(bytes, Base64.NO_WRAP))
    private fun raw(request: JSONObject): JSONObject {
        val path = request.optString("path")
        val target = if (::workspace.isInitialized && path.isNotEmpty()) workspace.resolve(path.trimStart('/')) else null
        val before = target?.let { stat(it) } ?: "n/a"
        val reply = JSONObject(NativeProbe.coreCall(checkNotNull(root).toString(), request.toString()))
        val result = reply.optJSONObject("result")
        lastCoreEvidence = "op=${request.optString("op")} path=$path ok=${reply.optBoolean("ok")} " +
            "code=${reply.optJSONObject("error")?.optString("code")} " +
            "result_path=${result?.optString("path")} changed=${result?.opt("changed")} size=${result?.opt("size")} " +
            "before=[$before] after=[${target?.let { stat(it) } ?: "n/a"}]"
        return reply
    }
    private fun record(text: String) {
        summary.append(text).append('\n')
        instrumentation.sendStatus(2, Bundle().apply { putString("stream", "\n$text\n") })
    }
    private fun stat(path: Path): String = try {
        val value = Os.lstat(path.toString())
        "path=$path mode=${Integer.toOctalString(value.st_mode)} uid=${value.st_uid} gid=${value.st_gid} " +
            "nlink=${value.st_nlink} dev=${value.st_dev} ino=${value.st_ino} size=${value.st_size} " +
            "mtime=${value.st_mtime} ctime=${value.st_ctime}"
    } catch (failure: Throwable) { "path=$path ${failure.javaClass.simpleName}: ${failure.message}" }
    private fun ok(request: JSONObject): JSONObject {
        val response = raw(request)
        check(response.getBoolean("ok")) { "core_error_${response.optJSONObject("error")?.optString("code")}" }
        return response.getJSONObject("result")
    }
    private fun ensure(path: String, bytes: ByteArray = body, changed: Boolean) {
        val result = ok(content("file.ensure", path, bytes))
        check(result.getString("path") == "/$path" && result.getInt("size") == bytes.size)
        check(result.getBoolean("changed") == changed) {
            "unexpected_changed expected=$changed actual=${result.getBoolean("changed")}"
        }
    }
    private fun read(path: String) = Base64.decode(ok(request("file.read", path)).getString("content_base64"), Base64.DEFAULT)
    private fun expectCode(code: String, request: JSONObject) {
        val response = raw(request)
        check(!response.getBoolean("ok") && response.getJSONObject("error").getString("code") == code) {
            "expected_$code"
        }
    }
    private fun file(path: String) = workspace.resolve(path)
    private fun checkPrivate(path: Path) {
        val attributes = Os.lstat(path.toString())
        check(OsConstants.S_ISREG(attributes.st_mode) && (attributes.st_mode and 0xfff) == 0x180) { "private_mode ${stat(path)}" }
        check(attributes.st_uid == Process.myUid() && attributes.st_gid == Os.getegid() && attributes.st_nlink == 1L) {
            "private_identity expected_uid=${Process.myUid()} expected_gid=${Os.getegid()} ${stat(path)} " +
                "parent=[${stat(path.parent)}]"
        }
    }
    private fun oldTime(path: Path): FileTime {
        Files.setLastModifiedTime(path, FileTime.fromMillis(946684800123L))
        return Files.getLastModifiedTime(path, NOFOLLOW_LINKS)
    }

    private fun createAndSame() {
        ensure("same.txt", changed = true)
        val target = file("same.txt")
        checkPrivate(target)
        check(read("same.txt").contentEquals(body))
        val before = Os.lstat(target.toString())
        val modified = oldTime(target)
        ensure("same.txt", changed = false)
        val after = Os.lstat(target.toString())
        check(before.st_dev == after.st_dev && before.st_ino == after.st_ino)
        check(Files.getLastModifiedTime(target, NOFOLLOW_LINKS) == modified)
        ensure("empty.txt", byteArrayOf(), changed = true)
        ensure("empty.txt", byteArrayOf(), changed = false)
    }

    private fun changedBytes() {
        ensure("changed.txt", changed = true)
        val target = file("changed.txt")
        val modified = oldTime(target)
        val altered = body.copyOf().apply { this[0] = (this[0].toInt() xor 1).toByte() }
        Files.write(target, altered)
        Files.setLastModifiedTime(target, modified)
        val inode = Os.lstat(target.toString()).st_ino
        ensure("changed.txt", changed = true)
        check(Os.lstat(target.toString()).st_ino != inode)
        check(read("changed.txt").contentEquals(body))
        checkPrivate(target)
    }

    private fun permissions() {
        ensure("mode.txt", changed = true)
        for (mode in listOf(0x1a4, 0)) {
            val target = file("mode.txt")
            Os.chmod(target.toString(), mode)
            ensure("mode.txt", changed = true)
            checkPrivate(target)
            check(read("mode.txt").contentEquals(body))
        }
    }

    private fun physicalLink() {
        ensure("physical-a.txt", changed = true)
        caseEvidence = "before_link source=[${stat(file("physical-a.txt"))}] parent=[${stat(workspace)}]"
        Os.link(file("physical-a.txt").toString(), file("physical-b.txt").toString())
        check(Os.lstat(file("physical-a.txt").toString()).st_nlink == 2L)
        ensure("physical-a.txt", changed = true)
        checkPrivate(file("physical-a.txt"))
        check(Os.lstat(file("physical-a.txt").toString()).st_ino != Os.lstat(file("physical-b.txt").toString()).st_ino)
        check(read("physical-b.txt").contentEquals(body))
        Files.write(file("physical-b.txt"), byteArrayOf(9))
        check(read("physical-a.txt").contentEquals(body))
    }

    private fun managedLink() {
        val store = java.nio.file.Paths.get(workspace.toString() + ".sucrune-inodes-v1")
        Files.createDirectory(store); Os.chmod(store.toString(), 0x1c0)
        val staged = store.resolve("fixture")
        Files.write(staged, body); Os.chmod(staged.toString(), 0x180)
        val stat = Os.lstat(staged.toString())
        val id = String.format(Locale.ROOT, "%016x%016x", stat.st_dev, stat.st_ino)
        val backing = store.resolve(id)
        Files.move(staged, backing)
        val refs = store.resolve("$id.refs")
        Files.write(refs, ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(2).array())
        Os.chmod(refs.toString(), 0x180)
        for (name in listOf("managed-a.txt", "managed-b.txt")) Os.symlink("sucrune:inode:v1:$id", file(name).toString())
        check(read("managed-a.txt").contentEquals(body))
        ensure("managed-a.txt", changed = true)
        checkPrivate(file("managed-a.txt"))
        check(ByteBuffer.wrap(Files.readAllBytes(refs)).order(ByteOrder.LITTLE_ENDIAN).int == 1)
        check(read("managed-b.txt").contentEquals(body))
        Files.write(backing, byteArrayOf(7))
        check(read("managed-a.txt").contentEquals(body) && read("managed-b.txt").contentEquals(byteArrayOf(7)))
    }

    private fun sharedTool() {
        val store = checkNotNull(root).resolve("shared-tools-v1")
        Files.createDirectory(store); Os.chmod(store.toString(), 0x1c0)
        val digest = MessageDigest.getInstance("SHA-256").digest(body).joinToString("") { "%02x".format(it.toInt() and 255) }
        val key = "0600-$digest"
        val backing = store.resolve(key)
        Files.write(backing, body); Os.chmod(backing.toString(), 0x180)
        Os.symlink("sucrune:base:v1:$key", file("shared.txt").toString())
        check(read("shared.txt").contentEquals(body))
        ensure("shared.txt", changed = true)
        checkPrivate(file("shared.txt"))
        check(Files.readAllBytes(backing).contentEquals(body))
        ensure("shared.txt", changed = false)
    }

    private fun rejectedLinks() {
        val outside = checkNotNull(root).resolve("outside.txt")
        Files.write(outside, body)
        Os.symlink(outside.toString(), file("plain-link.txt").toString())
        expectCode("unsafe_path", content("file.ensure", "plain-link.txt", body))
        val outsideDirectory = Files.createDirectory(checkNotNull(root).resolve("outside-directory"))
        Files.write(outsideDirectory.resolve("child.txt"), body)
        Os.symlink(outsideDirectory.toString(), file("parent-link").toString())
        expectCode("unsafe_path", content("file.ensure", "parent-link/child.txt", body))
        expectCode("unsafe_path", content("file.ensure", "../outside.txt", body))
        check(Files.readAllBytes(outside).contentEquals(body))
        check(Files.readAllBytes(outsideDirectory.resolve("child.txt")).contentEquals(body))
    }

    private fun sizes() {
        val maximum = ByteArray(1 shl 20) { (it % 251).toByte() }
        ensure("limit.bin", maximum, changed = true)
        ensure("limit.bin", maximum, changed = false)
        expectCode("too_large", content("file.ensure", "limit.bin", ByteArray((1 shl 20) + 1)))
        check(read("limit.bin").contentEquals(maximum))
        Files.write(file("oversized.bin"), ByteArray(2 shl 20))
        ensure("oversized.bin", changed = true)
        check(read("oversized.bin").contentEquals(body))
        checkPrivate(file("oversized.bin"))
    }

    private fun invalidTargets() {
        expectCode("invalid_arguments", request("file.ensure", "invalid.txt").put("content_base64", "!bad!"))
        expectCode("invalid_arguments", content("file.ensure", "/", body))
        expectCode("not_found", content("file.ensure", "missing-parent/file.txt", body))
        Files.createDirectory(file("directory"))
        expectCode("unsafe_path", content("file.ensure", "directory", body))
        Os.symlink("sucrune:inode:v1:" + "0".repeat(32), file("broken-marker").toString())
        expectCode("corrupt_metadata", content("file.ensure", "broken-marker", body))
    }

    private fun ordinaryWrite() {
        ensure("write.txt", changed = true)
        val target = file("write.txt")
        val inode = Os.lstat(target.toString()).st_ino
        val modified = oldTime(target)
        val result = ok(content("file.write", "write.txt", body))
        check(!result.has("changed"))
        check(Os.lstat(target.toString()).st_ino != inode)
        check(Files.getLastModifiedTime(target, NOFOLLOW_LINKS) != modified)
        check(read("write.txt").contentEquals(body))
    }

    private fun failedWrite() {
        val parent = Files.createDirectory(file("read-only-parent"))
        val target = parent.resolve("asset.txt")
        Files.write(target, body); Os.chmod(target.toString(), 0x1a4)
        val inode = Os.lstat(target.toString()).st_ino
        Os.chmod(parent.toString(), 0x140)
        try {
            expectCode("storage_error", content("file.ensure", "read-only-parent/asset.txt", body))
            check(Os.lstat(target.toString()).st_ino == inode)
            check(Files.readAllBytes(target).contentEquals(body))
        } finally { Os.chmod(parent.toString(), 0x1c0) }
    }

    private fun concurrentCalls() {
        val pool = Executors.newFixedThreadPool(2)
        val start = CountDownLatch(1)
        workersStopped = false
        try {
            val futures = (0 until 2).map {
                pool.submit<Boolean> {
                    check(start.await(5, TimeUnit.SECONDS))
                    ok(content("file.ensure", "concurrent.txt", body)).getBoolean("changed")
                }
            }
            start.countDown()
            val changed = futures.map { it.get(10, TimeUnit.SECONDS) }
            check(changed.count { it } == 1) { "concurrent_changed=$changed ${stat(file("concurrent.txt"))}" }
            check(read("concurrent.txt").contentEquals(body))
            checkPrivate(file("concurrent.txt"))
        } finally {
            start.countDown(); pool.shutdown()
            workersStopped = pool.awaitTermination(15, TimeUnit.SECONDS)
            if (!workersStopped) {
                pool.shutdownNow()
                workersStopped = pool.awaitTermination(5, TimeUnit.SECONDS)
            }
            check(workersStopped) { "concurrent core calls did not stop" }
        }
    }

    private fun cacheSgidFallback() {
        val mainRoot = checkNotNull(root)
        val mainWorkspace = workspace
        val mainEnvironment = environment
        try {
            val directory = Files.createTempDirectory(context.cacheDir.toPath(), PREFIX)
            cacheRoot = directory
            root = directory
            environment = ok(JSONObject().put("op", "env.create").put("name", "isolated cache SGID fixture")).getString("id")
            workspace = java.nio.file.Paths.get(ok(request("env.paths")).getString("workspace"))
            check(workspace.toRealPath().startsWith(directory.toRealPath()))
            val parent = Os.lstat(workspace.toString())
            check((parent.st_mode and OsConstants.S_ISGID) != 0 && parent.st_gid != Os.getegid()) {
                "cache SGID fixture unavailable ${stat(workspace)} egid=${Os.getegid()}"
            }
            record("cache_sgid_workspace ${stat(workspace)}")
            ensure("fallback.txt", changed = true)
            val target = file("fallback.txt")
            val initial = Os.lstat(target.toString())
            val modified = oldTime(target)
            // The strict fast path intentionally rejects a different inherited GID.
            // Ordinary atomic publication must remain correct on every call.
            ensure("fallback.txt", changed = true)
            val replacement = Os.lstat(target.toString())
            check(replacement.st_ino != initial.st_ino)
            check(Files.getLastModifiedTime(target, NOFOLLOW_LINKS) != modified)
            check(OsConstants.S_ISREG(replacement.st_mode) && (replacement.st_mode and 0xfff) == 0x180)
            check(replacement.st_uid == Process.myUid() && replacement.st_gid == parent.st_gid && replacement.st_nlink == 1L) {
                "unexpected cache publication attributes ${stat(target)}"
            }
            check(read("fallback.txt").contentEquals(body))
            record("cache_sgid_fallback changed=true gid=${replacement.st_gid} expected_parent_gid=${parent.st_gid}")
        } finally {
            root = mainRoot
            workspace = mainWorkspace
            environment = mainEnvironment
        }
    }

    private fun removeFixture(directory: Path, allowedParent: Path) {
        val parent = allowedParent.toRealPath()
        val resolved = directory.toAbsolutePath().normalize()
        check(resolved.parent.toRealPath() == parent && resolved.fileName.toString().startsWith(PREFIX))
        check(Files.isDirectory(resolved, NOFOLLOW_LINKS))
        check(resolved.toRealPath().parent == parent)
        // No FOLLOW_LINKS: link fixtures are removed as entries, never traversed.
        Files.walkFileTree(resolved, object : SimpleFileVisitor<Path>() {
            override fun visitFile(file: Path, attrs: BasicFileAttributes): FileVisitResult {
                Files.delete(file); return FileVisitResult.CONTINUE
            }
            override fun postVisitDirectory(dir: Path, failure: java.io.IOException?): FileVisitResult {
                failure?.let { throw it }
                Files.delete(dir); return FileVisitResult.CONTINUE
            }
        })
    }

    companion object {
        private const val TOTAL = 14
        private const val PREFIX = "file-ensure-check-"
    }
}
