#ifndef SUCRUNE_GUEST_FORK_NETWORK_H
#define SUCRUNE_GUEST_FORK_NETWORK_H
#include "guest_fork_child.h"
#include <errno.h>

/* A socket qualifies only when every guest alias is close-on-exec. The
 * manager confirms the live token generation before duplicating its OFD. */
static inline __attribute__((always_inline)) void fork_network_request(
        const struct sucrune_fork_launch *launch, struct sucrune_request *request) {
    uint64_t exclude = 0;
    for (unsigned int i = 0; i < launch->fd_limit; i++) {
        uint64_t token = launch->metadata[i].network_token;
        if (token && !(launch->fd_flags[i] & SUCRUNE_FD_CLOEXEC))
            exclude |= UINT64_C(1) << (token & 63U);
    }
    request->size = 0;
    for (unsigned int i = 0; i < launch->fd_limit; i++) {
        uint64_t token = launch->metadata[i].network_token;
        uint64_t bit = UINT64_C(1) << (token & 63U);
        if (!token || (exclude & bit)) continue;
        for (unsigned int j = 0; j < 8; j++)
            request->data[request->size++] = (unsigned char)(token >> (8U*j));
        exclude |= bit;
    }
}
static inline __attribute__((always_inline)) int fork_network_reply(
        struct sucrune_fork_launch *launch, const struct sucrune_response *response) {
    if (!response->size) return 0;
    if (response->size != 8U) return -EPROTO;
    uint64_t restricted = 0, matched = 0;
    for (unsigned int i = 0; i < 8; i++)
        restricted |= (uint64_t)response->data[i] << (8U*i);
    for (unsigned int i = 0; i < launch->fd_limit; i++) {
        const struct sucrune_exec_fd *meta = &launch->metadata[i];
        if (!meta->network_token) continue;
        uint64_t bit = UINT64_C(1) << (meta->network_token & 63U);
        if (!(restricted & bit)) continue;
        if (!(launch->fd_flags[i] & SUCRUNE_FD_CLOEXEC) || meta->resource < 0 ||
                (unsigned int)meta->resource >= launch->fd_limit) return -EPROTO;
        launch->preexec_network[meta->resource] = 1;
        matched |= bit;
    }
    return matched == restricted ? 0 : -EPROTO;
}
#endif
