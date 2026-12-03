# Broker native checks

These checks compile the real broker modules. The build script only compiles;
it never installs an APK, calls ADB, or starts a test on a device.

From the repository root, using Python 3 and an Android NDK:

```sh
python scripts/build-broker-checks.py --ndk /path/to/android-ndk --output /path/to/check-build
```

The target is ARM64 Android API 29. The output directory contains five native
PIE executables and `build.json` with binary/source SHA-256 values and compiler
arguments. All executables print JSON receipts. `leaf-stat-test-arm64` takes one absolute
path to an existing temporary parent owned by the test operator; the other
executables take no arguments.

| Executable | Scope |
| --- | --- |
| `leaf-stat-test-arm64` | Real broker requests, one final ordinary-leaf `fstatat`, fresh metadata after writes/replacement, links, path errors, closed descriptors, managed hard links, `.dsh` bind and provider mounts, descriptor restoration and exact fixture cleanup. |
| `channel-blocking-test-arm64` | Shared channel ON, scheduler AUTO OFF, affinity OFF: the production defaults. Runs the same channel fixture as the AUTO build. |
| `channel-test-arm64` | Shared channel ON, scheduler AUTO ON, affinity OFF. Retains the historical executable name. Same fixture and real modules as the blocking build. |
| `scheduler-test-arm64` | Actual scheduler implementation with deterministic affinity inputs, budget accounting, backoff, error and restoration checks. |
| `scheduler-real-arm64` | Real pthread affinity, allowed-mask subsets, suspend/resume, child inheritance and restoration. Reports the masks actually observed. |

Run **both** channel binaries when validating the transport. Their identical
fixture covers two concurrent sessions, shared metadata/close responses, real
FD transfer, detach/reconnect with an old reference, stale WAKE handling, peer
closure and reuse, zero-timeout reads, and real ICMP loopback forwarding while
shared requests are active. All server/traffic threads are joined, endpoint
registrations cleared, and each case checks descriptor counts are restored.
Peer closure is a native protocol test, not full App cancellation acceptance.

`CHANNEL_CONFIG` identifies the compiled policy. The fixture additionally
checks the actual scheduler policy and disabled affinity at both endpoints,
including after reconnect. `CHANNEL_SCHEDULER` records observed wait/burst and
budget totals at endpoint teardown. OFF must have zero bursts, reserved budget
and spent budget; AUTO may legitimately skip bursts because of allowed CPUs,
idle gaps or scheduling. A passing AUTO run alone does not prove spinning took
place. The build receipt records explicit feature flags for both binaries;
their source lists and hashes must match, with only the AUTO define differing.
Compilation also checks input hashes before and after building; changed input
invalidates the build instead of publishing a new success receipt.

Execute each binary in an owned device temporary directory with an external
timeout (for example, `timeout 45s ./channel-blocking-test-arm64`, then
`timeout 45s ./channel-test-arm64`). Retain both sets of full receipts and
binary hashes. A timeout, nonzero exit, stderr error or missing case/footer is
not a successful run. Do not count a compilation receipt as device execution.

The [2026-12-04 dual-policy receipt](../../../docs/validation/android15-broker-dual-policy-20261204.json)
records three successful runs per policy on Android 15 / ARM64, including the
configuration checks, raw output, source/binary hashes and owned-directory
cleanup. It is protocol regression evidence, not a startup timing comparison.

Successful runs exit 0 with their complete case/footer receipts. Assertion
failures exit 93. The channel check exits 77 if the required real ICMP loopback
socket is unavailable; that is an unavailable test, **not a pass**. Inspect
the full receipts and cleanup assertions, not only an exit code.

These are focused native mechanism/filesystem checks, not full Linux guest
acceptance tests. In particular, running them through ADB uses Shell UID 2000 and does not
validate Android App seccomp/SELinux rules or shared-memory admission between
an ordinary App and an isolated worker. Ordinary App-UID RuntimeClient tests,
isolated-worker execution, workspace tests and all four cleanup barriers must
also pass before integration is accepted. The real scheduler check may report
affinity unavailable on a restricted device; a successful fallback does not
prove that CPU grouping was enabled. Neither affinity nor a 200 µs spin budget
is a hard wall-clock or whole-device CPU guarantee.

`scheduler_test.c` includes `../../broker_scheduler.c` so it can replace only
the OS affinity calls with deterministic hooks. The other executables link the
unchanged modules normally. Keep these tests aligned with the public protocol
and lifecycle rather than copying implementation logic into the assertions.

The leaf-stat check wraps the real libc `fstatat` only to count calls; it uses
the real broker and mount providers. It creates a unique `leaf-stat-XXXXXX`
directory below its supplied parent and removes only that directory on success.
After an assertion failure, inspect the printed line and clean only that run's
unique fixture. Metadata reuse is confined to one stat request: no result is
cached across calls, and provider/managed-inode translation remains in place.
Concurrent external changes can be observed at the already completed lookup
within that request; this is not an atomic filesystem snapshot guarantee.
The focused checks establish correctness and the removed duplicate call, not
an independently measured end-to-end startup improvement.
