#ifndef SUCRUNE_EXEC_RECEIVE_H
#define SUCRUNE_EXEC_RECEIVE_H
#include "guest_exec.h"
#include "guest_network.h"
#include "pty_runtime.h"
/* Conservative scope from device measurements, not a universal crossover.
 * Small snapshots retain the original bounded copy path. */
#define SUCRUNE_EXEC_SNAPSHOT_MMAP_MIN (4U * 1024U * 1024U)

enum sucrune_image_storage {
    SUCRUNE_IMAGE_EMPTY, SUCRUNE_IMAGE_HEAP, SUCRUNE_IMAGE_HOST_MAPPING
};
/* Temporary loader input, never a guest VMA. Pending in-place exec images own
 * heap bytes even when the runner originally received a fork-child handoff. */
struct sucrune_image_bytes {
    void *data;
    size_t size;
    enum sucrune_image_storage storage;
};
/* Requires an empty owner. Borrows fd without changing its offset or lifetime;
 * failures leave the owner empty. Only fully sealed images may be mapped. */
int sucrune_exec_read_snapshot(int fd,struct sucrune_image_bytes *image);
/* Release before guest entry. Returns a positive errno on failure and retains
 * the owner so cleanup cannot be mistaken for a successful release. */
int sucrune_exec_release_image(struct sucrune_image_bytes *image);
int sucrune_exec_check_packet(const struct sucrune_guest_exec *p,size_t bytes,int startup,
    const char **path,const char **argv,const char **envp);
int sucrune_exec_restore_fds(const struct sucrune_guest_exec *packet,struct sucrune_fd_table *table,
    struct sucrune_pty_table *ptys,struct sucrune_guest_network *network);
/* Present only in a fresh child runner. This process accepts one handoff. */
const struct sucrune_guest_exec *sucrune_linux_exec_state(void);
_Noreturn void sucrune_exec_child_exit(int code,int signal_number);
#endif
