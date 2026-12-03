#include "broker_scheduler.h"
#include <errno.h>
#include <stdatomic.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#define WINDOW_NS UINT64_C(10000000)
#define LOCAL_US 1000U
#define PROCESS_US 4000U
#define IDLE_NS INT64_C(2000000)
#define REFRESH_NS INT64_C(100000000)
#define COOLDOWN_NS INT64_C(5000000)
#define MAX_BURST_US 200U
/* One process-wide pool. Manager sessions share it. Separate guest processes
 * each have their own pool: this is NOT a cross-process CPU quota or a claim of
 * scheduler fairness. Fixed windows permit a burst across a window boundary. */
static atomic_uint_fast64_t process_budget;
static atomic_uint next_group;

static uint64_t packed(uint64_t epoch, unsigned int remaining) {
    return (epoch << 16U) | (uint64_t)remaining;
}
static unsigned int reserve_process(uint64_t epoch, unsigned int requested) {
    uint_fast64_t old = atomic_load_explicit(&process_budget, memory_order_relaxed);
    for (unsigned int i = 0; i < 4U; i++) {
        uint64_t old_epoch = (uint64_t)old >> 16U;
        if (old_epoch > epoch) return 0U;
        unsigned int available = old_epoch == epoch ? (unsigned int)((uint64_t)old & UINT64_C(65535)) : PROCESS_US;
        unsigned int amount = requested < available ? requested : available;
        if (amount == 0U) return 0U;
        uint_fast64_t value = packed(epoch, available - amount);
        if (atomic_compare_exchange_weak_explicit(&process_budget, &old, value,
                                                 memory_order_relaxed, memory_order_relaxed)) return amount;
    }
    return 0U; /* Contention never creates another busy-wait loop. */
}
static void refund_process(uint64_t epoch, unsigned int amount) {
    uint_fast64_t old = atomic_load_explicit(&process_budget, memory_order_relaxed);
    for (unsigned int i = 0; amount != 0U && i < 4U; i++) {
        if (((uint64_t)old >> 16U) != epoch) return;
        unsigned int available = (unsigned int)((uint64_t)old & UINT64_C(65535));
        unsigned int room = PROCESS_US - available;
        uint_fast64_t value = packed(epoch, available + (amount < room ? amount : room));
        if (atomic_compare_exchange_weak_explicit(&process_budget, &old, value,
                                                 memory_order_relaxed, memory_order_relaxed)) return;
    }
}
static unsigned int mask_count(const cpu_set_t *mask) {
    unsigned int result = 0U;
    for (unsigned int i = 0U; i < CPU_SETSIZE; i++) if (CPU_ISSET(i, mask)) result++;
    return result;
}
static int on_owner(const struct sucrune_broker_scheduler *s) {
    return s->owner_tid == (pid_t)syscall(SYS_gettid);
}
static void failed_affinity(struct sucrune_broker_scheduler *s, int error) {
    s->stats.affinity_failures++;
    s->stats.affinity_error = error > 0 ? error : EIO;
    s->affinity_disabled = 1;
}
static void read_current(struct sucrune_broker_scheduler *s) {
    CPU_ZERO(&s->current_mask);
    if (sched_getaffinity(0, sizeof(s->current_mask), &s->current_mask) != 0) {
        s->cpu_count = 0U;
        failed_affinity(s, errno);
    } else s->cpu_count = mask_count(&s->current_mask);
}
static void restore(struct sucrune_broker_scheduler *s) {
    if (!s->pinned) return;
    if (sched_setaffinity(0, sizeof(s->original_mask), &s->original_mask) != 0) {
        failed_affinity(s, errno);
        /* Keep pinned set: detach gets one last restoration attempt. */
    } else {
        s->pinned = 0;
        s->stats.affinity_restores++;
    }
    read_current(s);
    if (!s->pinned) s->allowed_cpu_count = s->cpu_count;
}
static void apply_group(struct sucrune_broker_scheduler *s) {
    if (!s->manager || !s->allow_affinity || s->affinity_disabled || s->suspend_depth != 0U ||
        s->policy != SUCRUNE_BROKER_SCHEDULE_AUTO || s->cpu_count < 4U) return;
    CPU_ZERO(&s->selected_mask);
    unsigned int rank = 0U;
    for (unsigned int i = 0U; i < CPU_SETSIZE; i++) if (CPU_ISSET(i, &s->current_mask)) {
        if ((rank & 1U) == s->group) CPU_SET(i, &s->selected_mask);
        rank++;
    }
    s->stats.affinity_attempts++;
    if (sched_setaffinity(0, sizeof(s->selected_mask), &s->selected_mask) != 0) {
        failed_affinity(s, errno);
        return;
    }
    s->pinned = 1;
    read_current(s);
    /* Kernel cpusets may clip the requested mask; clipping is valid. Nothing
     * outside the selected CURRENT allowed set may be reported as ours. */
    for (unsigned int i = 0U; i < CPU_SETSIZE; i++)
        if (CPU_ISSET(i, &s->current_mask) && !CPU_ISSET(i, &s->selected_mask)) {
            failed_affinity(s, EPROTO);
            break;
        }
    if (s->cpu_count == 0U || s->affinity_disabled) restore(s);
}
void sucrune_broker_scheduler_init(struct sucrune_broker_scheduler *s, int manager,
                                 enum sucrune_broker_schedule_policy policy, int allow_affinity) {
    memset(s, 0, sizeof(*s));
    s->policy = policy == SUCRUNE_BROKER_SCHEDULE_AUTO ? policy : SUCRUNE_BROKER_SCHEDULE_OFF;
    s->manager = manager != 0;
    s->allow_affinity = allow_affinity != 0 && s->manager;
    s->target_us = 50U;
    s->local_epoch = UINT64_MAX;
}
void sucrune_broker_scheduler_attach(struct sucrune_broker_scheduler *s) {
    int saved = errno;
    if (!s->attached) {
        s->owner_tid = (pid_t)syscall(SYS_gettid);
        s->attached = 1;
        read_current(s);
        s->original_mask = s->current_mask;
        s->allowed_cpu_count = s->cpu_count;
        if (s->manager && s->allow_affinity)
            s->group = atomic_fetch_add_explicit(&next_group, 1U, memory_order_relaxed) & 1U;
        apply_group(s);
    }
    errno = saved;
}
void sucrune_broker_scheduler_suspend(struct sucrune_broker_scheduler *s) {
    int saved = errno;
    if (s->attached && s->manager && on_owner(s)) {
        if (s->suspend_depth == 0U) restore(s);
        if (s->suspend_depth < UINT32_MAX) s->suspend_depth++;
    }
    errno = saved;
}
void sucrune_broker_scheduler_resume(struct sucrune_broker_scheduler *s) {
    int saved = errno;
    if (s->attached && s->manager && on_owner(s) && s->suspend_depth != 0U) {
        s->suspend_depth--;
        if (s->suspend_depth == 0U) { read_current(s); s->allowed_cpu_count = s->cpu_count; apply_group(s); }
    }
    errno = saved;
}
void sucrune_broker_scheduler_detach(struct sucrune_broker_scheduler *s) {
    int saved = errno;
    if (s->attached && (!s->manager || on_owner(s))) {
        if (s->manager) restore(s);
        s->attached = 0;
    }
    errno = saved;
}
unsigned int sucrune_broker_scheduler_begin(struct sucrune_broker_scheduler *s, int64_t now_ns,
                                          int hint_available) {
    int saved = errno;
    unsigned int result = 0U;
    s->stats.waits++;
    if (s->reserved_us != 0U) goto done; /* Caller violated serialized wait ownership. */
    s->begin_ns = now_ns;
    if (s->policy != SUCRUNE_BROKER_SCHEDULE_AUTO) goto done;
    if (now_ns < 0 || (s->last_success_ns > 0 && now_ns < s->last_success_ns)) {
        s->stats.clock_faults++; goto done;
    }
    if (!s->attached) sucrune_broker_scheduler_attach(s);
    if (now_ns >= s->refresh_ns) {
        if (s->manager && s->pinned && on_owner(s)) restore(s);
        read_current(s);
        if (!s->pinned) s->allowed_cpu_count = s->cpu_count;
        if (s->manager) apply_group(s);
        s->refresh_ns = now_ns <= INT64_MAX - REFRESH_NS ? now_ns + REFRESH_NS : INT64_MAX;
    }
    if (!hint_available || s->cpu_count < 2U) { s->stats.unavailable_skips++; goto done; }
    if (s->last_success_ns <= 0 || now_ns - s->last_success_ns > IDLE_NS) {
        s->target_us = 50U; s->hits = 0U; s->misses = 0U;
        s->stats.idle_skips++; goto done;
    }
    if (now_ns < s->cooldown_until_ns) { s->stats.cooldown_skips++; goto done; }
    uint64_t epoch = (uint64_t)now_ns / WINDOW_NS;
    if (s->local_epoch != epoch) { s->local_epoch = epoch; s->local_remaining_us = LOCAL_US; }
    unsigned int wanted = s->target_us;
    if (wanted > s->local_remaining_us) wanted = s->local_remaining_us;
    if (wanted > MAX_BURST_US) wanted = MAX_BURST_US;
    result = reserve_process(epoch, wanted);
    if (result == 0U) { s->stats.budget_skips++; goto done; }
    s->local_remaining_us -= result;
    s->reserved_us = result;
    s->reserved_epoch = epoch;
    s->stats.bursts++;
    s->stats.reserved_us += result;
done:
    errno = saved;
    return result;
}
void sucrune_broker_scheduler_end(struct sucrune_broker_scheduler *s, int64_t now_ns,
                                int64_t spin_elapsed_ns, int success, int blocked) {
    int saved = errno;
    unsigned int reserved = s->reserved_us;
    s->reserved_us = 0U;
    if (reserved != 0U) {
        unsigned int spent = reserved;
        if (spin_elapsed_ns >= 0 && now_ns >= s->begin_ns && s->begin_ns >= 0) {
            uint64_t elapsed = (uint64_t)spin_elapsed_ns;
            uint64_t rounded = elapsed / 1000U + (elapsed % 1000U != 0U);
            if (rounded < reserved) spent = (unsigned int)rounded;
        } else s->stats.clock_faults++;
        s->stats.spent_us += spent;
        unsigned int refund = reserved - spent;
        if (s->local_epoch == s->reserved_epoch) s->local_remaining_us += refund;
        refund_process(s->reserved_epoch, refund);
        if (success && !blocked && spin_elapsed_ns >= 0) {
            s->misses = 0U;
            if (++s->hits >= 8U) {
                s->hits = 0U;
                if (s->target_us < MAX_BURST_US) s->target_us *= 2U;
            }
        } else {
            s->hits = 0U;
            s->target_us = 50U;
            if (++s->misses >= 3U) {
                s->misses = 0U;
                s->cooldown_until_ns = now_ns >= 0 && now_ns <= INT64_MAX - COOLDOWN_NS ? now_ns + COOLDOWN_NS : INT64_MAX;
            }
        }
    }
    if (success && now_ns >= 0 && now_ns >= s->begin_ns) s->last_success_ns = now_ns;
    errno = saved;
}
void sucrune_broker_scheduler_snapshot(const struct sucrune_broker_scheduler *s,
                                     struct sucrune_broker_scheduler_stats *out, cpu_set_t *actual_mask) {
    if (out) {
        *out = s->stats;
        out->target_us = s->target_us;
        out->allowed_cpus = s->allowed_cpu_count;
        out->current_group_cpus = mask_count(&s->current_mask);
        out->affinity_enabled = s->pinned;
    }
    if (actual_mask) *actual_mask = s->current_mask;
}
