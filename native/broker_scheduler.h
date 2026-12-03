#ifndef SUCRUNE_BROKER_SCHEDULER_H
#define SUCRUNE_BROKER_SCHEDULER_H
#include <sched.h>
#include <stdint.h>
#include <sys/types.h>

/* Trusted host configuration only. Never read these settings from guest env. */
enum sucrune_broker_schedule_policy { SUCRUNE_BROKER_SCHEDULE_OFF, SUCRUNE_BROKER_SCHEDULE_AUTO };
struct sucrune_broker_scheduler_stats {
    uint64_t waits, bursts, reserved_us, spent_us, idle_skips, cooldown_skips;
    uint64_t budget_skips, unavailable_skips, clock_faults, affinity_attempts;
    uint64_t affinity_failures, affinity_restores;
    unsigned int target_us, allowed_cpus, current_group_cpus;
    int affinity_enabled, affinity_error;
};
/* One serialized endpoint receiver owns this object. Not a TLS object. It must
 * not be copied while a wait or affinity attachment is active. A forked child
 * endpoint starts with a newly initialized scheduler. */
struct sucrune_broker_scheduler {
    enum sucrune_broker_schedule_policy policy;
    int manager, allow_affinity, attached, pinned, affinity_disabled;
    pid_t owner_tid;
    unsigned int suspend_depth, group, cpu_count, allowed_cpu_count, target_us, hits, misses;
    unsigned int local_remaining_us, reserved_us;
    uint64_t local_epoch, reserved_epoch;
    int64_t last_success_ns, begin_ns, refresh_ns, cooldown_until_ns;
    cpu_set_t original_mask, current_mask, selected_mask;
    struct sucrune_broker_scheduler_stats stats;
};
void sucrune_broker_scheduler_init(struct sucrune_broker_scheduler *, int manager,
                                 enum sucrune_broker_schedule_policy, int allow_affinity);
/* Attach/detach on the actual receiver thread. Guests never change affinity.
 * Broker suspend/resume must surround ALL creation of child threads/processes,
 * including the whole fork_session/setup_network path, to avoid inheritance. */
void sucrune_broker_scheduler_attach(struct sucrune_broker_scheduler *);
void sucrune_broker_scheduler_suspend(struct sucrune_broker_scheduler *);
void sucrune_broker_scheduler_resume(struct sucrune_broker_scheduler *);
void sucrune_broker_scheduler_detach(struct sucrune_broker_scheduler *);
/* Caller supplies host CLOCK_MONOTONIC nanoseconds. A negative value disables
 * this wait's burst. This is a checked spin budget, not a wall-clock guarantee
 * under preemption. Original absolute deadline, EOF/control probes and finite
 * iteration cap MUST still be enforced by the transport. */
unsigned int sucrune_broker_scheduler_begin(struct sucrune_broker_scheduler *, int64_t now_ns,
                                          int hint_available);
/* elapsed is only the spin portion, ending BEFORE poll/arm wait; -1 charges the
 * full reservation. success means a validated packet, blocked means the burst
 * exhausted/entered the blocking path. Call once for every begin, even errors. */
void sucrune_broker_scheduler_end(struct sucrune_broker_scheduler *, int64_t now_ns,
                                int64_t spin_elapsed_ns, int success, int blocked);
/* Read under the endpoint's existing serialization, or after its thread stops. */
void sucrune_broker_scheduler_snapshot(const struct sucrune_broker_scheduler *,
                                     struct sucrune_broker_scheduler_stats *, cpu_set_t *actual_mask);
#endif
