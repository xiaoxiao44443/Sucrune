#ifndef SUCRUNE_GUEST_LIMITS_H
#define SUCRUNE_GUEST_LIMITS_H

/* Usable main-stack capacity for each guest image. The two guard pages are
 * separate. Fork inherits this fixed process limit; exec creates a fresh stack.
 * Guest pthread stacks remain owned and sized by the guest libc. */
#define SUCRUNE_GUEST_STACK_SIZE (8U * 1024U * 1024U)

#endif
