#include "broker_transport.h"
#include "broker_channel.h"
#include "network_broker.h"
#include "pty_broker.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>

#define RIGHTS_LIMIT 253U
_Static_assert(offsetof(struct sucrune_request, data) == 48U, "request wire header");
_Static_assert(offsetof(struct sucrune_response, data) == 16U, "response wire header");
static int64_t milliseconds(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return -1;
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}
static int deadline(int timeout_ms, int64_t *out) {
    if (timeout_ms < -1) return -EINVAL;
    if (timeout_ms == -1) { *out = -1; return 0; }
    int64_t now = milliseconds();
    if (now < 0) {
        int error = errno;
        return error > 0 ? -error : -EIO;
    }
    *out = now + timeout_ms;
    return 0;
}
static int ready(int fd, short events, int64_t end) {
    for (;;) {
        int timeout = -1;
        if (end >= 0) {
            int64_t now = milliseconds(); if (now < 0) return -errno;
            if (now >= end) return -ETIMEDOUT;
            int64_t remaining = end - now; timeout = remaining > INT_MAX ? INT_MAX : (int)remaining;
        }
        struct pollfd pollfd = {.fd = fd, .events = events};
        int result = poll(&pollfd, 1U, timeout);
        if (result < 0 && errno == EINTR) continue;
        if (result < 0) return -errno;
        if (result == 0) return -ETIMEDOUT;
        if ((pollfd.revents & POLLNVAL) != 0) return -EBADF;
        return 0; /* Let send/recv report HUP/ERR precisely. */
    }
}
static int poison(struct sucrune_broker_channel *c,int fd,int error) { if(c)c->poisoned=error; (void)shutdown(fd,SHUT_RDWR);return error; }
static int send_packet(struct sucrune_broker_channel *c,int fd, const void *packet, size_t size, int pass_fd, int64_t end) {
    struct iovec iov = {.iov_base = (void *)packet, .iov_len = size};
    union { struct cmsghdr alignment; unsigned char bytes[CMSG_SPACE(sizeof(int))]; } control;
    memset(&control, 0, sizeof(control));
    struct msghdr message = {.msg_iov = &iov, .msg_iovlen = 1U};
    if (pass_fd >= 0) {
        message.msg_control = control.bytes; message.msg_controllen = sizeof(control.bytes);
        struct cmsghdr *header = CMSG_FIRSTHDR(&message);
        header->cmsg_level = SOL_SOCKET; header->cmsg_type = SCM_RIGHTS; header->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(header), &pass_fd, sizeof(pass_fd));
    }
    for (;;) {
        ssize_t result = sendmsg(fd, &message, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (result >= 0) { if((size_t)result!=size)return -EPROTO;sucrune_channel_sent(c);return 0; }
        if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) return -errno;
        int error = ready(fd, POLLOUT, end); if (error != 0) return error;
    }
}
static int receive_socket_packet(struct sucrune_broker_channel *c,int fd, void *packet, size_t capacity, size_t *size, int *received_fd,
                          int *optional_right_dropped, int64_t end,int single_probe) {
    struct iovec iov = {.iov_base = packet, .iov_len = capacity};
    union { struct cmsghdr alignment; unsigned char bytes[CMSG_SPACE(sizeof(int) * RIGHTS_LIMIT)]; } control;
    for (;;) {
        struct msghdr message = {.msg_iov = &iov, .msg_iovlen = 1U,
            .msg_control = control.bytes, .msg_controllen = sizeof(control.bytes)};
        /* The manager's blocking socket can wait for the next request in
         * recvmsg itself. Finite deadlines still require nonblocking I/O. */
        int flags = MSG_CMSG_CLOEXEC | (end < 0 && !single_probe ? 0 : MSG_DONTWAIT);
        ssize_t result = recvmsg(fd, &message, flags);
        if (result < 0) {
            if(single_probe)return -errno;
            if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) return -errno;
            int error = ready(fd, POLLIN, end); if (error != 0) return error;
            continue;
        }
        if(result>0)sucrune_channel_received(c);
        int descriptors[RIGHTS_LIMIT]; size_t count = 0U, groups = 0U, offset = 0U;
        int allowed_flags = MSG_CMSG_CLOEXEC | MSG_EOR;
        /* A receiver-side FD limit or security policy can discard SCM_RIGHTS
         * while delivering the complete slot reply. Accept only an entirely
         * missing optional right; partial or malformed ancillary data is fatal. */
        if (optional_right_dropped != NULL && message.msg_controllen == 0)
            allowed_flags |= MSG_CTRUNC;
        int invalid = (message.msg_flags & ~allowed_flags) != 0 || (size_t)result > capacity;
        /* Kernel-created control headers are still parsed by explicit bounds.
         * Unknown ancillary bytes are never treated as FD numbers. */
        while (offset < message.msg_controllen) {
            size_t remaining = message.msg_controllen - offset;
            if (remaining < sizeof(struct cmsghdr)) { invalid = 1; break; }
            struct cmsghdr header; memcpy(&header, control.bytes + offset, sizeof(header));
            if (header.cmsg_len < CMSG_LEN(0U) || header.cmsg_len > remaining) { invalid = 1; break; }
            size_t bytes = header.cmsg_len - CMSG_LEN(0U);
            if (header.cmsg_level == SOL_SOCKET && header.cmsg_type == SCM_RIGHTS) {
                groups++;
                if (bytes == 0U || bytes % sizeof(int) != 0U) invalid = 1;
                size_t rights = bytes / sizeof(int);
                for (size_t i = 0U; i < rights; i++) {
                    int descriptor;
                    memcpy(&descriptor, control.bytes + offset + CMSG_LEN(0U) + i * sizeof(int), sizeof(descriptor));
                    if (count < RIGHTS_LIMIT) descriptors[count++] = descriptor;
                    else { if (descriptor >= 0) (void)close(descriptor); invalid = 1; }
                }
            } else invalid = 1;
            size_t step = CMSG_ALIGN(header.cmsg_len);
            if (step > remaining) {
                if (header.cmsg_len != remaining) invalid = 1;
                offset = message.msg_controllen;
            } else offset += step;
        }
        if (groups > 1U || count > 1U || result == 0) invalid = 1;
        if (count == 1U && descriptors[0] < 0) invalid = 1;
        if (invalid) {
            for (size_t i = 0U; i < count; i++) if (descriptors[i] >= 0) (void)close(descriptors[i]);
            return result == 0 ? -ECONNRESET : -EPROTO;
        }
        if (optional_right_dropped != NULL) *optional_right_dropped = (message.msg_flags & MSG_CTRUNC) != 0;
        *size = (size_t)result; *received_fd = count == 0U ? -1 : descriptors[0]; return 0;
    }
}
static int64_t channel_now_ns(void) {
    struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t))return -1;
    return (int64_t)t.tv_sec*INT64_C(1000000000)+t.tv_nsec;
}
static int receive_packet(struct sucrune_broker_channel *c,int fd,void *packet,size_t capacity,
        size_t *size,int *received_fd,int *optional_right_dropped,int64_t end) {
    if(!c || !c->active)return receive_socket_packet(c,fd,packet,capacity,size,received_fd,optional_right_dropped,end,0);
    int64_t start=channel_now_ns(),now=start,spin_elapsed=-1;
    if(start<0)return errno>0?-errno:-EIO;
    unsigned int budget=sucrune_broker_scheduler_begin(&c->scheduler,start,1);
    unsigned int probes=0,controls=0;int force_socket=1,armed=0,spinning=budget>0,force_clock=1,error=0,blocked=0,expired=0;
    for(;;) {
        if(force_clock || !spinning || probes%SUCRUNE_CHANNEL_CLOCK_BATCH==0U) {
            now=channel_now_ns();force_clock=0;
            if(now<0){error=errno>0?-errno:-EIO;break;}
            /* Preserve the public nonblocking contract: an already queued
             * packet/shared reply is admissible even at timeout zero. Once
             * an immediate probe finds no result, never wait past deadline. */
            expired=end>=0 && now/INT64_C(1000000)>=end;
            if(spinning && (probes>=SUCRUNE_CHANNEL_PROBES || now-start>=(int64_t)budget*1000)){
                spinning=0;spin_elapsed=now-start;blocked=1;
            }
        }
        int available=sucrune_channel_ready(c);if(available<0){error=available;break;}
        int probe=available || !spinning || armed || force_socket || expired;
        if(!probe && probes%SUCRUNE_CHANNEL_CLOCK_BATCH==0U)probe=sucrune_channel_hint(c)!=0;
        if(probe) {
            force_socket=0;int right=-1,dropped=0;size_t bytes=0;
            int result=receive_socket_packet(c,fd,packet,capacity,&bytes,&right,optional_right_dropped?&dropped:NULL,end,1);
            if(!result) {
                uint32_t magic=0;if(bytes>=sizeof(magic))memcpy(&magic,packet,sizeof(magic));
                if(magic==SUCRUNE_CHANNEL_WAKE) {
                    if(right>=0){close(right);error=-EPROTO;break;}
                    if(dropped || ++controls>SUCRUNE_CHANNEL_CONTROLS){error=-EPROTO;break;}
                    error=sucrune_channel_wake_valid(c,packet,bytes);if(error)break;
                    force_clock=1;force_socket=1;continue;
                }
                if(c->inflight || sucrune_channel_ready(c)!=0){if(right>=0)close(right);error=-EPROTO;break;}
                *size=bytes;*received_fd=right;if(optional_right_dropped)*optional_right_dropped=dropped;break;
            }
            if(result==-EINTR){if(expired){error=-ETIMEDOUT;break;}force_clock=1;force_socket=1;continue;}
            if(result!=-EAGAIN && result!=-EWOULDBLOCK){error=result;break;}
            if(available){error=sucrune_channel_take(c,packet,capacity,size);if(error==1){*received_fd=-1;if(optional_right_dropped)*optional_right_dropped=0;error=0;break;}if(error<0)break;}
        }
        if(expired){error=-ETIMEDOUT;break;}
        if(armed) {
            blocked=1;error=ready(fd,POLLIN,end);sucrune_channel_disarm(c);armed=0;
            if(error)break;force_clock=1;continue;
        }
        if(spinning){probes++;continue;}
        if(spin_elapsed<0)spin_elapsed=budget?now-start:0;
        blocked=1;error=sucrune_channel_arm(c);armed=1;if(error)break;force_clock=1;
    }
    sucrune_channel_disarm(c);
    int64_t finished=channel_now_ns();
    if(spin_elapsed<0)spin_elapsed=finished>=start?finished-start:-1;
    sucrune_broker_scheduler_end(&c->scheduler,finished,spin_elapsed,error==0,blocked);
    return error;
}
static int send_selected(struct sucrune_broker_channel *c,int fd,uint32_t op,const void *packet,size_t size,int right,int64_t end) {
    struct sucrune_channel_wake wake;int selected=sucrune_channel_publish(c,op,packet,size,right,&wake);
    if(selected<0)return poison(c,fd,selected);
    if(selected){if(wake.magic==SUCRUNE_CHANNEL_WAKE){int error=send_packet(c,fd,&wake,sizeof(wake),-1,end);if(error)return poison(c,fd,error);c->wake_sent++;}return 0;}
    return send_packet(c,fd,packet,size,right,end);
}

static int request_valid(const struct sucrune_request *request, size_t bytes) {
    return bytes >= offsetof(struct sucrune_request, data) && request->magic == SUCRUNE_BROKER_MAGIC &&
        request->size <= SUCRUNE_IO_LIMIT && bytes == offsetof(struct sucrune_request, data) + request->size;
}
static int optional_read_operation(uint32_t operation) {
    return operation == SUCRUNE_BROKER_OPEN_READ || operation == SUCRUNE_BROKER_OPEN_EXEC;
}
static int response_valid(uint32_t operation, const struct sucrune_response *response, size_t bytes, int fd) {
    if (bytes < offsetof(struct sucrune_response, data) || response->magic != SUCRUNE_BROKER_MAGIC ||
        response->size > SUCRUNE_IO_LIMIT || bytes != offsetof(struct sucrune_response, data) + response->size) return 0;
    if(operation==SUCRUNE_CHANNEL_SETUP)return (response->result==0 && response->size==sizeof(struct sucrune_channel_offer)) || (response->result<0 && response->result>=-4095 && !response->size && fd<0);
    if(operation==SUCRUNE_CHANNEL_ACK || operation==SUCRUNE_CHANNEL_ABORT)return !response->size && fd<0 && response->result<=0 && response->result>=-4095;
    if (operation==SUCRUNE_BROKER_FORK_SESSION && response->size==8U)
        return response->result==0 && fd>=0 && (sucrune_net_u32(response->data) || sucrune_net_u32(response->data+4));
    if (operation==SUCRUNE_BROKER_FORK_SESSION && response->size==SUCRUNE_FORK_TRACE_BYTES) {
        uint64_t token=sucrune_net_u32(response->data)|((uint64_t)sucrune_net_u32(response->data+4)<<32U);
        return response->result==-EOPNOTSUPP && fd<0 && sucrune_net_token_valid((int64_t)token);
    }
    if (operation==SUCRUNE_BROKER_FORK_SESSION || operation==SUCRUNE_BROKER_MAP_FILE)
        return response->size==0U && ((response->result==0 && fd>=0) || (response->result<0 && fd<0));
    if (optional_read_operation(operation))
        return response->size == 0U && ((response->result < 0 && fd < 0) ||
            (response->result >= SUCRUNE_BROKER_HANDLE_BASE &&
             response->result < SUCRUNE_BROKER_HANDLE_BASE + SUCRUNE_FILE_RESOURCES));
    if (operation==SUCRUNE_PTY_MASTER_OPEN || operation==SUCRUNE_PTY_CONTROL_MASTER)
        return response->size==0U && ((response->result>=0 && response->result<=INT_MAX && fd>=0) || (response->result<0 && fd<0));
    if (!sucrune_net_operation(operation)) return fd < 0;
    if (response->size < SUCRUNE_NET_REPLY_HEADER || sucrune_net_u32(response->data) != SUCRUNE_NET_VERSION) return 0;
    uint32_t count = sucrune_net_u32(response->data + 4U);
    if (count > 1U || count != (fd >= 0 ? 1U : 0U)) return 0;
    if (response->result < 0) return count == 0U && response->size == SUCRUNE_NET_REPLY_HEADER;
    if (operation == SUCRUNE_NET_SOCKET || operation == SUCRUNE_NET_ECHO_SOCKET || operation == SUCRUNE_NET_ACCEPT) {
        if (!sucrune_net_token_valid(response->result) || count != 1U) return 0;
        if (operation != SUCRUNE_NET_ACCEPT) return response->size == SUCRUNE_NET_REPLY_HEADER;
    } else if (response->result != 0 || count != 0U) return 0;
    if (operation == SUCRUNE_NET_NAME || operation == SUCRUNE_NET_ACCEPT || operation == SUCRUNE_NET_ROUTE) {
        size_t length = response->size - SUCRUNE_NET_REPLY_HEADER;
        const unsigned char *address = response->data + SUCRUNE_NET_REPLY_HEADER;
        return (length == 16U && address[0] == AF_INET && address[1] == 0U) ||
            (length == 28U && address[0] == AF_INET6 && address[1] == 0U);
    }
    return response->size == SUCRUNE_NET_REPLY_HEADER + ((operation == SUCRUNE_NET_GETOPT || operation == SUCRUNE_NET_ECHO_SEND) ? 4U : 0U);
}
static int admitted_socket(int fd, uint32_t operation) {
    if (operation == SUCRUNE_BROKER_FORK_SESSION || operation == SUCRUNE_NET_ECHO_SOCKET) {
        int type=0; socklen_t length=sizeof(type);
        if (getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&length)!=0) return errno==ENOTSOCK ? -EPROTO : -errno;
        if (length!=sizeof(type) || type!=SOCK_SEQPACKET) return -EPROTO;
        struct sockaddr_storage peer; length=sizeof(peer);
        if (getpeername(fd,(struct sockaddr *)&peer,&length)!=0) return -errno;
        if (length<sizeof(sa_family_t) || peer.ss_family!=AF_UNIX) return -EPROTO;
        if (operation == SUCRUNE_NET_ECHO_SOCKET) {
            if (length != sizeof(sa_family_t)) return -EPROTO;
            int status = fcntl(fd, F_GETFL);
            if (status < 0) return -errno;
            if ((status & O_NONBLOCK) == 0) return -EPROTO;
        }
        int flags=fcntl(fd,F_GETFD);
        return flags<0 ? -errno : (flags&FD_CLOEXEC)!=0 ? 0 : -EPROTO;
    }
    const int options[] = {SO_TYPE, SO_DOMAIN, SO_PROTOCOL}; int values[3];
    for (size_t i = 0U; i < 3U; i++) {
        socklen_t length = sizeof(values[i]);
        if (getsockopt(fd, SOL_SOCKET, options[i], &values[i], &length) != 0) {
            /* A rights payload containing a non-socket violates the protocol.
             * Preserve permission errors: an isolated domain may reject the
             * query on a real socket, which is a capability result, not a codec
             * failure. The caller closes the right and poisons either way. */
            return errno == ENOTSOCK ? -EPROTO : -errno;
        }
        if (length != sizeof(values[i])) return -EPROTO;
    }
    if ((values[1]!=AF_INET && values[1]!=AF_INET6) ||
        !((values[0]==SOCK_STREAM && values[2]==IPPROTO_TCP) ||
          (operation==SUCRUNE_NET_SOCKET && values[0]==SOCK_DGRAM &&
           values[2]==IPPROTO_UDP))) return -EPROTO;
    int descriptor_flags = fcntl(fd, F_GETFD), status = fcntl(fd, F_GETFL);
    if (descriptor_flags < 0 || status < 0) return -errno;
    return (descriptor_flags & FD_CLOEXEC) != 0 && (status & O_NONBLOCK) != 0 ? 0 : -EPROTO;
}
static int receive_response(struct sucrune_broker_channel *c,int fd, uint32_t operation, struct sucrune_response *response,
        int *received_fd, int64_t end) {
    if (received_fd != NULL) *received_fd = -1;
    struct sucrune_response packet; memset(&packet, 0, sizeof(packet));
    size_t bytes = 0U; int right = -1;
    int dropped = 0;
    int error;unsigned int old_wakes=0;
    for(;;) {
        error=receive_packet(c,fd,&packet,sizeof(packet),&bytes,&right,
            (optional_read_operation(operation)||operation==SUCRUNE_CHANNEL_SETUP)?&dropped:NULL,end);
        if(error || operation!=SUCRUNE_CHANNEL_SETUP || (c && c->active) || packet.magic!=SUCRUNE_CHANNEL_WAKE)break;
        /* A fresh exec can inherit a socket with one late response WAKE. Only
         * SETUP drains this prior epoch; normal traffic always checks cookie. */
        struct sucrune_channel_wake wake;memcpy(&wake,&packet,sizeof(wake));
        if(bytes!=sizeof(wake)||right>=0||dropped||wake.version!=SUCRUNE_CHANNEL_VERSION||wake.direction!=2U||wake.reserved||!wake.cookie||!wake.sequence||++old_wakes>SUCRUNE_CHANNEL_CONTROLS){error=-EPROTO;break;}
        if(end>=0 && milliseconds()>=end){error=-ETIMEDOUT;break;}
        memset(&packet,0,sizeof(packet));
    }
    if (error == 0 && dropped && packet.result < 0) error = -EPROTO;
    if (error == 0 && (!response_valid(operation, &packet, bytes, right) || (right >= 0 && received_fd == NULL))) error = -EPROTO;
    if (error == 0 && right >= 0 && (operation == SUCRUNE_PTY_MASTER_OPEN || operation == SUCRUNE_PTY_CONTROL_MASTER)) {
        int number = -1, flags = fcntl(right, F_GETFD);
        struct stat st;
        if (flags < 0 || fstat(right, &st) < 0) error = -errno;
        else if ((flags & FD_CLOEXEC) == 0 || !S_ISCHR(st.st_mode)) error = -EPROTO;
        else if (ioctl(right, TIOCGPTN, &number) < 0) error = errno == ENOTTY ? -EPROTO : -errno;
        else if (number != packet.result) error = -EPROTO;
    } else if (error == 0 && right >= 0 &&
               (operation == SUCRUNE_BROKER_MAP_FILE || optional_read_operation(operation))) {
        struct stat st;
        int flags = fcntl(right, F_GETFL), descriptor_flags = fcntl(right, F_GETFD);
        if (flags < 0 || descriptor_flags < 0 || fstat(right, &st) < 0) {
            error = -errno;
            if (optional_read_operation(operation) && (error == -EACCES || error == -EPERM)) {
                (void)close(right); right = -1; error = 0;
            }
        }
        else if (!S_ISREG(st.st_mode) || !(descriptor_flags & FD_CLOEXEC) ||
                 (flags & O_PATH) || ((flags & O_ACCMODE) != O_RDONLY &&
                 !(operation == SUCRUNE_BROKER_MAP_FILE && (flags & O_ACCMODE) == O_RDWR))) error = -EPROTO;
    } else if (error == 0 && right >= 0 && operation!=SUCRUNE_CHANNEL_SETUP) error = admitted_socket(right,operation);
    if (error != 0) { if (right >= 0) (void)close(right); return poison(c,fd, error); }
    *response = packet; if (received_fd != NULL) *received_fd = right; return 0;
}
static int send_request_impl(struct sucrune_broker_channel *c,int fd, const struct sucrune_request *request, int timeout_ms) {
    if (request == NULL || !request_valid(request, offsetof(struct sucrune_request, data) + request->size)) return -EINVAL;
    int64_t end; int error = deadline(timeout_ms, &end); if (error != 0) return error;
    return send_selected(c,fd,request->operation,request, offsetof(struct sucrune_request, data) + request->size, -1, end);
}
static int receive_request_impl(struct sucrune_broker_channel *c,int fd, struct sucrune_request *request, int timeout_ms) {
    if (request == NULL) return -EINVAL;
    int64_t end; int error = deadline(timeout_ms, &end); if (error != 0) return error;
    struct sucrune_request packet; memset(&packet, 0, sizeof(packet));
    size_t bytes = 0U; int right = -1;
    error = receive_packet(c,fd, &packet, sizeof(packet), &bytes, &right, NULL, end);
    if (error == 0 && (right >= 0 || !request_valid(&packet, bytes))) error = -EPROTO;
    if (right >= 0) (void)close(right);
    if (error != 0) return poison(c,fd, error);
    *request = packet; return 0;
}
static int send_response_impl(struct sucrune_broker_channel *c,int fd, uint32_t operation, const struct sucrune_response *response, int send_fd, int timeout_ms) {
    if (response == NULL || !response_valid(operation, response, offsetof(struct sucrune_response, data) + response->size, send_fd)) return -EINVAL;
    int64_t end; int error = deadline(timeout_ms, &end); if (error != 0) return error;
    size_t bytes = offsetof(struct sucrune_response, data) + response->size;
    error = send_selected(c,fd,operation,response, bytes, send_fd, end);
    if(operation==SUCRUNE_CHANNEL_SETUP && send_fd>=0 &&
       (error==-EACCES||error==-EPERM||error==-ETOOMANYREFS||error==-ENOMEM||error==-ENOBUFS||error==-EMFILE||error==-ENFILE)) {
        struct sucrune_response fallback={.magic=SUCRUNE_BROKER_MAGIC,.result=error};
        if(c)sucrune_channel_reset(c);
        return send_packet(c,fd,&fallback,offsetof(struct sucrune_response,data),-1,end);
    }
    if(!error && operation==SUCRUNE_CHANNEL_ACK && !response->result && c && c->pending){c->active=1;c->pending=0;}
    if (optional_read_operation(operation) && send_fd >= 0 &&
        (error == -EACCES || error == -EPERM || error == -ETOOMANYREFS || error == -ENOMEM ||
         error == -ENOBUFS || error == -EMFILE || error == -ENFILE)) {
        /* No seqpacket was queued on these errors. Preserve the already-open
         * slot and send the same response without its optional capability. */
        return send_selected(c,fd,operation,response, bytes, -1, end);
    }
    return error;
}
static int receive_response_impl(struct sucrune_broker_channel *c,int fd, uint32_t operation, struct sucrune_response *response, int *received_fd, int timeout_ms) {
    if (response == NULL) return -EINVAL;
    int64_t end; int error = deadline(timeout_ms, &end); if (error != 0) return error;
    return receive_response(c,fd, operation, response, received_fd, end);
}
static int exchange_impl(struct sucrune_broker_channel *c,int fd, const struct sucrune_request *request,
        struct sucrune_response *response, int *received_fd, int timeout_ms) {
    if (received_fd != NULL) *received_fd = -1;
    if (request == NULL || response == NULL || !request_valid(request, offsetof(struct sucrune_request, data) + request->size)) return -EINVAL;
    int64_t end; int error = deadline(timeout_ms, &end); if (error != 0) return error;
    error = send_selected(c,fd,request->operation,request, offsetof(struct sucrune_request, data) + request->size, -1, end);
    if (error != 0) return poison(c,fd, error);
    /* receive_response already validates ancillary data and publishes the
     * result only on success. Only NET_SOCKET needs another cross-check. */
    if (request->operation != SUCRUNE_NET_SOCKET)
        return receive_response(c,fd, request->operation, response, received_fd, end);
    struct sucrune_response checked;
    int checked_fd=-1;
    error=receive_response(c,fd,request->operation,&checked,received_fd!=NULL ? &checked_fd : NULL,end);
    if (error==0 && checked_fd>=0 && request->operation==SUCRUNE_NET_SOCKET) {
        const int options[] = {SO_DOMAIN, SO_TYPE, SO_PROTOCOL};
        int64_t type = request->args[1] & ~(int64_t)(SOCK_NONBLOCK | SOCK_CLOEXEC);
        int64_t protocol = request->args[2];
        if (protocol == 0) protocol = type == SOCK_STREAM ? IPPROTO_TCP : IPPROTO_UDP;
        const int64_t expected[] = {request->args[0], type, protocol};
        for (size_t i=0U;i<sizeof(options)/sizeof(options[0]);i++) {
            int value=0;socklen_t length=sizeof(value);
            int check=getsockopt(checked_fd,SOL_SOCKET,options[i],&value,&length)==0 ?
                ((length==sizeof(value) && value==expected[i]) ? 0 : -EPROTO) : -errno;
            if (check!=0) {(void)close(checked_fd);return poison(c,fd,check);}
        }
    }
    if (error==0) {*response=checked;if (received_fd!=NULL) *received_fd=checked_fd;}
    return error;
}

static struct sucrune_broker_channel *lock_channel(int fd,int *error) {
    struct sucrune_broker_channel *c=sucrune_channel_acquire(fd);*error=0;
    if(c){int e=pthread_mutex_lock(&c->transaction);if(e){sucrune_channel_release(c);*error=-e;return NULL;}}
    return c;
}
static void unlock_channel(struct sucrune_broker_channel *c) {if(c){pthread_mutex_unlock(&c->transaction);sucrune_channel_release(c);}}
int sucrune_broker_send_request(int fd,const struct sucrune_request *r,int timeout) {
    int e;struct sucrune_broker_channel *c=lock_channel(fd,&e);if(e)return e;
    e=send_request_impl(c,fd,r,timeout);unlock_channel(c);return e;
}
int sucrune_broker_receive_request(int fd,struct sucrune_request *r,int timeout) {
    int e;struct sucrune_broker_channel *c=lock_channel(fd,&e);if(e)return e;
    e=receive_request_impl(c,fd,r,timeout);unlock_channel(c);return e;
}
int sucrune_broker_send_response(int fd,uint32_t op,const struct sucrune_response *r,int right,int timeout) {
    int e;struct sucrune_broker_channel *c=lock_channel(fd,&e);if(e)return e;
    e=send_response_impl(c,fd,op,r,right,timeout);unlock_channel(c);return e;
}
int sucrune_broker_receive_response(int fd,uint32_t op,struct sucrune_response *r,int *right,int timeout) {
    int e;struct sucrune_broker_channel *c=lock_channel(fd,&e);if(e)return e;
    e=receive_response_impl(c,fd,op,r,right,timeout);unlock_channel(c);return e;
}
int sucrune_broker_exchange(int fd,const struct sucrune_request *r,struct sucrune_response *out,int *right,int timeout) {
    int e;struct sucrune_broker_channel *c=lock_channel(fd,&e);if(e)return e;
    e=exchange_impl(c,fd,r,out,right,timeout);unlock_channel(c);return e;
}
int sucrune_broker_client_start(int fd,int trace_fd) {
    int added=sucrune_channel_attach(fd,0);if(added<=0)return added==-EALREADY?-EALREADY:0;
    struct sucrune_broker_channel *tr=sucrune_channel_acquire(fd);if(tr){tr->trace_fd=trace_fd;sucrune_channel_release(tr);}
    struct sucrune_request request={.magic=SUCRUNE_BROKER_MAGIC,.operation=SUCRUNE_CHANNEL_SETUP,.args={SUCRUNE_CHANNEL_VERSION,0,0,0}};
    struct sucrune_response response;int right=-1;
    int error=sucrune_broker_exchange(fd,&request,&response,&right,5000);
    if(error){sucrune_channel_detach(fd);return error;}
    if(response.result<0){tr=sucrune_channel_acquire(fd);if(tr){sucrune_channel_trace(tr,"fallback",(int)response.result);sucrune_channel_release(tr);}sucrune_channel_detach(fd);return 0;}
    struct sucrune_channel_offer offer;memcpy(&offer,response.data,sizeof(offer));
    struct sucrune_broker_channel *c=sucrune_channel_acquire(fd);
    if(!c){if(right>=0)close(right);return -EPROTO;}
    error=right<0?-EACCES:sucrune_channel_map(c,right,&offer);
    if(error==-EPROTO){sucrune_channel_release(c);sucrune_channel_detach(fd);return poison(NULL,fd,error);}
    request=(struct sucrune_request){.magic=SUCRUNE_BROKER_MAGIC,.operation=error?SUCRUNE_CHANNEL_ABORT:SUCRUNE_CHANNEL_ACK,.args={(int64_t)offer.cookie,SUCRUNE_CHANNEL_VERSION,0,0}};
    int exchange=sucrune_broker_exchange(fd,&request,&response,NULL,5000);
    if(exchange || response.result){sucrune_channel_release(c);sucrune_channel_detach(fd);return exchange?exchange:poison(NULL,fd,-EPROTO);}
    if(!error){c->pending=0;c->active=1;sucrune_broker_scheduler_attach(&c->scheduler);}
    sucrune_channel_trace(c,error?"fallback":"active",error);sucrune_channel_release(c);if(error)sucrune_channel_detach(fd);return 0;
}
void sucrune_broker_client_stop(int fd) {sucrune_channel_detach(fd);}
void sucrune_broker_server_start(int fd) {
    if(sucrune_channel_attach(fd,1)>0){struct sucrune_broker_channel *c=sucrune_channel_acquire(fd);if(c){sucrune_broker_scheduler_attach(&c->scheduler);sucrune_channel_release(c);}}
}
void sucrune_broker_server_stop(int fd) {
    struct sucrune_broker_channel *c=sucrune_channel_acquire(fd);if(c){sucrune_broker_scheduler_detach(&c->scheduler);sucrune_channel_release(c);}sucrune_channel_detach(fd);
}
int sucrune_broker_server_control(int fd,const struct sucrune_request *r,struct sucrune_response *out,int *right) {
    if(!sucrune_channel_control(r->operation))return 0;
    *out=(struct sucrune_response){.magic=SUCRUNE_BROKER_MAGIC,.result=-ENOTSUP};*right=-1;
    int e;struct sucrune_broker_channel *c=lock_channel(fd,&e);if(e){out->result=e;return 1;}
    if(!c || !c->manager){unlock_channel(c);return 1;}
    if(r->size || r->reserved || r->args[2] || r->args[3])out->result=-EINVAL;
    else if(r->operation==SUCRUNE_CHANNEL_SETUP){
        if(r->args[0]!=SUCRUNE_CHANNEL_VERSION || r->args[1])out->result=-EINVAL;
        else {int offered=sucrune_channel_offer(c);out->result=offered<0?offered:0;
            if(offered>=0){struct sucrune_channel_offer offer={SUCRUNE_CHANNEL_VERSION,SUCRUNE_CHANNEL_BYTES,c->cookie,1};out->size=sizeof(offer);memcpy(out->data,&offer,sizeof(offer));*right=offered;}}
    }else if(!c->pending || (uint64_t)r->args[0]!=c->cookie || r->args[1]!=SUCRUNE_CHANNEL_VERSION)out->result=-EPROTO;
    else if(r->operation==SUCRUNE_CHANNEL_ABORT){sucrune_channel_reset(c);out->result=0;}
    else out->result=0; /* ACK activates only AFTER its ordinary response send. */
    unlock_channel(c);return 1;
}
int sucrune_broker_external_wait_begin(int fd) {
    int e;struct sucrune_broker_channel *c=lock_channel(fd,&e);if(e)return e;
    e=sucrune_channel_arm(c);if(!e)e=sucrune_channel_ready(c);unlock_channel(c);return e;
}
void sucrune_broker_external_wait_end(int fd) {int e;struct sucrune_broker_channel *c=lock_channel(fd,&e);if(c){sucrune_channel_disarm(c);unlock_channel(c);}}
void sucrune_broker_scheduler_fork(int fd,int resume) {
    int e;struct sucrune_broker_channel *c=lock_channel(fd,&e);if(c){if(resume)sucrune_broker_scheduler_resume(&c->scheduler);else sucrune_broker_scheduler_suspend(&c->scheduler);unlock_channel(c);}
}
