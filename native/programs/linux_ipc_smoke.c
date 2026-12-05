#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* Public Linux syscalls only: run this ELF through executePath to test the
 * translated guest ABI. --native-baseline checks the positive kernel contract;
 * it deliberately does not claim the runtime's SCM_RIGHTS rejection policy. */
extern char **environ;
static _Noreturn void fail(const char *stage, int error) {
    fprintf(stderr, "LINUX_IPC_FAIL stage=%s error=%d\n", stage, error);
    fflush(stderr);
    (void)syscall(SYS_exit_group, 94);
    _Exit(95);
}
static void require(int condition, const char *stage) { if (!condition) fail(stage, errno); }
static void close_fd(int fd) { require(close(fd) == 0, "close"); }
static void make_pair(int pair[2]) {
    require(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, pair) == 0, "socketpair");
}
static int64_t now_ms(void) {
    struct timespec now;
    require(clock_gettime(CLOCK_MONOTONIC, &now) == 0, "clock");
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}
static void ready(int fd, short events, const char *stage) {
    int64_t deadline = now_ms() + 5000;
    for (;;) {
        int64_t remaining = deadline - now_ms();
        if (remaining <= 0) fail(stage, ETIMEDOUT);
        struct pollfd item = {.fd=fd, .events=events};
        int result = poll(&item, 1, (int)remaining);
        if (result < 0 && errno == EINTR) continue;
        require(result == 1 && (item.revents & (events | POLLHUP)) != 0, stage);
        return;
    }
}
static ssize_t receive(int fd, void *bytes, size_t size, int flags) {
    struct iovec vector = {.iov_base=bytes, .iov_len=size};
    struct msghdr message = {.msg_iov=&vector, .msg_iovlen=1};
    return recvmsg(fd, &message, flags);
}
static void expect_empty(int fd, const char *stage) {
    char byte;
    require(receive(fd, &byte, 1, MSG_DONTWAIT | MSG_CMSG_CLOEXEC) == -1 && errno == EAGAIN, stage);
}
static void send_bytes(int fd, const char *text, size_t length, const char *stage) {
    struct iovec vectors[2] = {{(void *)text, 1}, {(void *)(text + 1), length - 1}};
    struct msghdr message = {.msg_iov=vectors, .msg_iovlen=2};
    require(sendmsg(fd, &message, MSG_DONTWAIT | MSG_NOSIGNAL) == (ssize_t)length, stage);
}
static void exact_bytes(int fd, const char *expected, size_t length, const char *stage) {
    char bytes[64];
    require(length <= sizeof(bytes), "fixture-size");
    size_t used = 0;
    while (used < length) {
        ready(fd, POLLIN, stage);
        ssize_t count = receive(fd, bytes + used, length - used, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
        if (count < 0 && (errno == EAGAIN || errno == EINTR)) continue;
        require(count > 0, stage);
        used += (size_t)count;
    }
    require(memcmp(bytes, expected, length) == 0, stage);
}
static void pause_ms(long milliseconds) {
    struct timespec delay={.tv_sec=milliseconds/1000L,.tv_nsec=(milliseconds%1000L)*1000000L};
    while (nanosleep(&delay,&delay)!=0) if (errno!=EINTR) fail("pause",errno);
}
struct blocking_reader {
    int fd, error;
    ssize_t count;
    char bytes[8];
    _Atomic int entered, done;
};
static void *blocking_read(void *argument) {
    struct blocking_reader *reader=argument;
    atomic_store_explicit(&reader->entered,1,memory_order_release);
    reader->count=receive(reader->fd,reader->bytes,sizeof(reader->bytes),MSG_CMSG_CLOEXEC);
    reader->error=reader->count<0 ? errno : 0;
    atomic_store_explicit(&reader->done,1,memory_order_release);
    return NULL;
}
static void start_blocking_read(struct blocking_reader *reader, pthread_t *thread, int fd) {
    *reader=(struct blocking_reader){.fd=fd,.count=-99};
    atomic_init(&reader->entered,0); atomic_init(&reader->done,0);
    int flags=fcntl(fd,F_GETFL);
    require(flags>=0 && fcntl(fd,F_SETFL,flags&~O_NONBLOCK)==0,"blocking-reader-flags");
    int result=pthread_create(thread,NULL,blocking_read,reader);
    if (result!=0) fail("blocking-reader-create",result);
    int64_t deadline=now_ms()+5000;
    while (!atomic_load_explicit(&reader->entered,memory_order_acquire)) {
        if (now_ms()>=deadline) fail("blocking-reader-start",ETIMEDOUT);
        pause_ms(1);
    }
    /* Give the receiver an empty socket before another guest thread sends.
     * A missing state-lock release prevents this sender from progressing and
     * is bounded by the separate parent process's watchdog below. */
    pause_ms(100);
    require(!atomic_load_explicit(&reader->done,memory_order_acquire),"blocking-reader-ended-early");
}
static void blocking_receive(void) {
    int pair[2]; make_pair(pair);
    struct blocking_reader reader; pthread_t thread;
    start_blocking_read(&reader,&thread,pair[0]);
    send_bytes(pair[1],"wake",4,"blocking-delayed-send");
    int result=pthread_join(thread,NULL); if(result!=0)fail("blocking-reader-join",result);
    require(reader.count==4 && reader.error==0 && memcmp(reader.bytes,"wake",4)==0,"blocking-recv-poll-retry");
    close_fd(pair[0]); close_fd(pair[1]);
}
static void blocking_close_and_reuse(void) {
    for (unsigned int attempt=0;attempt<4;attempt++) {
        int pair[2]; make_pair(pair);
        struct blocking_reader reader; pthread_t thread;
        start_blocking_read(&reader,&thread,pair[0]);
        int old=pair[0]; close_fd(old);
        int replacement[2]; make_pair(replacement);
        require(replacement[0]==old,"blocking-reuse-original-number");
        send_bytes(replacement[1],"new",3,"replacement-sentinel");
        struct iovec wake_vector={(void *)"old",3};
        struct msghdr wake_message={.msg_iov=&wake_vector,.msg_iovlen=1};
        ssize_t woke=sendmsg(pair[1],&wake_message,MSG_DONTWAIT|MSG_NOSIGNAL);
        /* The receiver may already have noticed close during its timed poll
         * and released the pinned description; EPIPE is then legitimate. */
        require(woke==3 || (woke<0&&errno==EPIPE),"wake-retained-old-description");
        int result=pthread_join(thread,NULL); if(result!=0)fail("reuse-reader-join",result);
        int raced=reader.count==3 && memcmp(reader.bytes,"new",3)==0;
        if (!raced) {
            require(reader.count==-1 && reader.error==EBADF,"waiting-close-reuse-ebadf");
            exact_bytes(replacement[0],"new",3,"replacement-not-consumed");
        }
        close_fd(pair[1]); close_fd(replacement[0]); close_fd(replacement[1]);
        if (!raced) return;
        /* A pure guest cannot observe syscall entry. A thread descheduled just
         * after its ready flag can start only after close/reuse; retry that
         * observed race, never count it as retained-description coverage. */
    }
    fail("blocking-reuse-no-wait-observed",EAGAIN);
}
static void bounded_blocking_cases(const char *self, int native) {
    pid_t child=fork(); require(child>=0,"blocking-watchdog-fork");
    if(child==0) {
        char *arguments[]={(char *)self,(char *)(native ? "--blocking-native" : "--blocking-guest"),NULL};
        (void)execve(self,arguments,environ); fail("blocking-watchdog-exec",errno);
    }
    int64_t deadline=now_ms()+8000;
    for (;;) {
        int status=0; pid_t result=waitpid(child,&status,WNOHANG);
        if(result==child) {
            require(WIFEXITED(status)&&WEXITSTATUS(status)==0,"blocking-cases-child-result");
            return;
        }
        require(result==0 || (result<0&&errno==EINTR),"blocking-watchdog-wait");
        if(now_ms()>=deadline) {
            require(kill(child,SIGKILL)==0 || errno==ESRCH,"blocking-watchdog-kill");
            do {result=waitpid(child,&status,0);}while(result<0&&errno==EINTR);
            require(result==child,"blocking-watchdog-reap");
            fail("blocking-cases-timeout",ETIMEDOUT);
        }
        pause_ms(10);
    }
}
static int remaining_vectors(const struct iovec *original,size_t count,size_t consumed,struct iovec *remaining) {
    int output=0;
    for(size_t i=0;i<count;i++) {
        if(consumed>=original[i].iov_len) {consumed-=original[i].iov_len;continue;}
        remaining[output++]=(struct iovec){(unsigned char *)original[i].iov_base+consumed,original[i].iov_len-consumed};
        consumed=0;
    }
    return output;
}
static void partial_message_io(void) {
    int pair[2]; make_pair(pair);
    int send_capacity=0; socklen_t capacity_size=sizeof(send_capacity);
    require(getsockopt(pair[0],SOL_SOCKET,SO_SNDBUF,&send_capacity,&capacity_size)==0 &&
        capacity_size==sizeof(send_capacity) && send_capacity>0 && send_capacity<=4*1024*1024,"partial-send-capacity");
    size_t total=(size_t)send_capacity*2U+4096U;
    unsigned char *payload=malloc(total); require(payload!=NULL,"partial-allocation");
    for(size_t i=0;i<total;i++)payload[i]=(unsigned char)((i*37U+i/17U)%251U);
    size_t first=total/3U+13U, second=total/3U+7U;
    struct iovec original[3]={{payload,first},{payload+first,second},{payload+first+second,total-first-second}};
    struct msghdr message={.msg_iov=original,.msg_iovlen=3};
    ssize_t count=sendmsg(pair[0],&message,MSG_DONTWAIT|MSG_NOSIGNAL);
    require(count>0 && (size_t)count<total,"multi-iov-first-short-write");
    size_t sent=(size_t)count,received=0;
    int blocked=0;
    while(sent<total) {
        struct iovec vectors[3];
        message=(struct msghdr){.msg_iov=vectors,.msg_iovlen=remaining_vectors(original,3,sent,vectors)};
        count=sendmsg(pair[0],&message,MSG_DONTWAIT|MSG_NOSIGNAL);
        if(count<0&&errno==EAGAIN){blocked=1;break;}
        require(count>0 && (size_t)count<=total-sent,"fill-send-buffer"); sent+=(size_t)count;
    }
    require(blocked,"full-buffer-eagain");
    int64_t deadline=now_ms()+5000;
    unsigned int reads=0;
    while(received<total) {
        if(now_ms()>=deadline)fail("partial-io-timeout",ETIMEDOUT);
        unsigned char bytes[8192];
        struct iovec vectors[3]={{bytes,11},{bytes+11,4096},{bytes+4107,sizeof(bytes)-4107U}};
        message=(struct msghdr){.msg_iov=vectors,.msg_iovlen=3};
        count=recvmsg(pair[1],&message,MSG_DONTWAIT|MSG_CMSG_CLOEXEC);
        if(count>0) {
            require((size_t)count<=total-received && memcmp(bytes,payload+received,(size_t)count)==0,"partial-read-byte-order");
            require((message.msg_flags&(MSG_TRUNC|MSG_CTRUNC))==0,"partial-read-not-truncated");
            received+=(size_t)count;reads++;
        } else require(count<0&&errno==EAGAIN,"partial-read-result");
        if(sent<total) {
            message=(struct msghdr){.msg_iov=vectors,.msg_iovlen=remaining_vectors(original,3,sent,vectors)};
            count=sendmsg(pair[0],&message,MSG_DONTWAIT|MSG_NOSIGNAL);
            if(count>0){require((size_t)count<=total-sent,"partial-write-count");sent+=(size_t)count;}
            else require(count<0&&errno==EAGAIN,"partial-write-result");
        }
    }
    require(sent==total && reads>1,"partial-io-complete");
    expect_empty(pair[1],"partial-io-no-duplicate-bytes");
    free(payload); close_fd(pair[0]); close_fd(pair[1]);
}
static void message_and_aliases(void) {
    int pair[2]; make_pair(pair);
    require(fcntl(pair[0], F_GETFD) == FD_CLOEXEC && fcntl(pair[1], F_GETFD) == FD_CLOEXEC, "socket-cloexec");
    require((fcntl(pair[0], F_GETFL) & O_NONBLOCK) != 0, "socket-nonblock");
    int alias = dup(pair[0]); require(alias >= 0, "dup");
    require(fcntl(alias, F_GETFD) == 0 && fcntl(pair[0], F_GETFD) == FD_CLOEXEC, "alias-cloexec-independent");
    int flags = fcntl(alias, F_GETFL);
    require(flags >= 0 && fcntl(alias, F_SETFL, flags & ~O_NONBLOCK) == 0, "alias-flags-clear");
    require((fcntl(pair[0], F_GETFL) & O_NONBLOCK) == 0, "alias-flags-shared");
    /* Per-call nonblocking must work even on a blocking open description. */
    expect_empty(pair[0], "dontwait-empty");
    require(fcntl(pair[0], F_SETFL, flags) == 0 && (fcntl(alias, F_GETFL) & O_NONBLOCK) != 0, "alias-flags-restore");
    char empty_byte;
    require(receive(alias, &empty_byte, 1, 0) == -1 && errno == EAGAIN, "changed-status-nonblock");

    struct iovec sent[4] = {{(void *)"hello", 5}, {NULL, 0}, {(void *)"-", 1}, {(void *)"ipc", 3}};
    struct msghdr outgoing = {.msg_iov=sent, .msg_iovlen=4, .msg_control=(void *)(uintptr_t)1, .msg_controllen=0};
    require(sendmsg(alias, &outgoing, MSG_NOSIGNAL) == 9, "sendmsg-multi-iov");
    char peek[9];
    require(receive(pair[1], peek, sizeof(peek), MSG_PEEK | MSG_DONTWAIT | MSG_CMSG_CLOEXEC) == 9 &&
            memcmp(peek, "hello-ipc", 9) == 0, "recvmsg-peek");
    char first[3], last[6];
    union { struct cmsghdr align; unsigned char bytes[CMSG_SPACE(sizeof(int) * 4)]; } control;
    memset(&control, 0xa5, sizeof(control));
    struct iovec received[3] = {{first, sizeof(first)}, {NULL, 0}, {last, sizeof(last)}};
    struct msghdr incoming = {.msg_iov=received, .msg_iovlen=3, .msg_control=control.bytes,
        .msg_controllen=sizeof(control.bytes)};
    require(recvmsg(pair[1], &incoming, MSG_DONTWAIT | MSG_CMSG_CLOEXEC) == 9, "recvmsg-multi-iov-control-capacity");
    require(memcmp(first, "hel", 3) == 0 && memcmp(last, "lo-ipc", 6) == 0, "multi-iov-data");
    require(incoming.msg_controllen == 0 && incoming.msg_namelen == 0 &&
            (incoming.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) == 0, "no-ancillary-result");
    for (size_t i=0; i<sizeof(control.bytes); i++) require(control.bytes[i] == 0xa5, "control-buffer-untouched");
    expect_empty(pair[1], "message-consumed-once");

    close_fd(pair[0]); /* The duplicate still owns the same socket. */
    send_bytes(alias, "alias", 5, "send-after-original-close");
    exact_bytes(pair[1], "alias", 5, "receive-after-original-close");
    send_bytes(alias, "tail", 4, "send-before-eof");
    require(shutdown(alias, SHUT_WR) == 0, "shutdown-write");
    exact_bytes(pair[1], "tail", 4, "queued-before-eof");
    ready(pair[1], POLLIN, "eof-ready");
    char byte;
    require(receive(pair[1], &byte, 1, MSG_DONTWAIT | MSG_CMSG_CLOEXEC) == 0, "recvmsg-eof");
    send_bytes(pair[1], "back", 4, "halfclose-reverse-send");
    exact_bytes(alias, "back", 4, "halfclose-reverse-receive");
    close_fd(alias);
    struct iovec closed_vector={(void *)"closed",6};
    struct msghdr closed_message={.msg_iov=&closed_vector,.msg_iovlen=1};
    require(sendmsg(pair[1], &closed_message, MSG_DONTWAIT | MSG_NOSIGNAL) == -1 && errno == EPIPE,
        "closed-peer-epipe-without-signal");
    close_fd(pair[1]);
}
static void invalid_receive_has_no_effect(void) {
    int pair[2]; make_pair(pair);
    send_bytes(pair[0], "safe", 4, "invalid-receive-seed");
    char bytes[4];
    struct iovec vector={(void *)(uintptr_t)1,sizeof(bytes)};
    struct msghdr message={.msg_iov=&vector,.msg_iovlen=1};
    require(recvmsg(pair[1], &message, MSG_DONTWAIT | MSG_CMSG_CLOEXEC) == -1 && errno == EFAULT,
        "invalid-receive-data");
    vector.iov_base=bytes;
    message.msg_control=(void *)(uintptr_t)1; message.msg_controllen=CMSG_SPACE(sizeof(int));
    require(recvmsg(pair[1], &message, MSG_DONTWAIT | MSG_CMSG_CLOEXEC) == -1 && errno == EFAULT,
        "invalid-receive-control");
    exact_bytes(pair[1], "safe", 4, "invalid-receive-did-not-consume");
    close_fd(pair[0]); close_fd(pair[1]);
}
static void datagram_messages_remain_unsupported(void) {
    int pair[2];
    require(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, pair)==0, "datagram-pair");
    char byte='d';
    struct iovec vector={&byte,1};
    struct msghdr message={.msg_iov=&vector,.msg_iovlen=1};
    require(sendmsg(pair[0], &message, MSG_DONTWAIT | MSG_NOSIGNAL)==-1 && errno==EOPNOTSUPP,
        "datagram-sendmsg-stays-unsupported");
    require(recvmsg(pair[1], &message, MSG_DONTWAIT)==-1 && errno==EOPNOTSUPP,
        "datagram-recvmsg-stays-unsupported");
    require(read(pair[1], &byte, 1)==-1 && errno==EAGAIN, "unsupported-datagram-no-payload");
    close_fd(pair[0]); close_fd(pair[1]);
}
static void rejected_control(void) {
    int pair[2]; make_pair(pair);
    union { struct cmsghdr align; unsigned char bytes[CMSG_SPACE(sizeof(int))]; } control;
    memset(&control, 0, sizeof(control));
    struct iovec vector = {(void *)"forbidden", 9};
    struct msghdr message = {.msg_iov=&vector, .msg_iovlen=1,
        .msg_control=control.bytes, .msg_controllen=sizeof(control.bytes)};
    struct cmsghdr *header = CMSG_FIRSTHDR(&message);
    require(header != NULL, "fixture-control-header");
    header->cmsg_len = CMSG_LEN(sizeof(int)); header->cmsg_level = SOL_SOCKET; header->cmsg_type = SCM_RIGHTS;
    memcpy(CMSG_DATA(header), &pair[0], sizeof(int));
    for (unsigned int i=0; i<16; i++) {
        require(sendmsg(pair[0], &message, MSG_DONTWAIT | MSG_NOSIGNAL) == -1 && errno == EOPNOTSUPP,
            "scm-rights-rejected");
        expect_empty(pair[1], "rejected-control-has-no-payload");
        require(fcntl(pair[0], F_GETFD) == FD_CLOEXEC, "rejected-control-preserves-source");
    }
    header->cmsg_type = INT_MAX;
    require(sendmsg(pair[0], &message, MSG_DONTWAIT | MSG_NOSIGNAL) == -1 && errno == EOPNOTSUPP,
        "unknown-control-rejected");
    expect_empty(pair[1], "unknown-control-has-no-payload");
    send_bytes(pair[0], "valid", 5, "send-after-control-rejection");
    exact_bytes(pair[1], "valid", 5, "receive-after-control-rejection");
    close_fd(pair[0]); close_fd(pair[1]);
}
static int descriptor_arg(const char *value) {
    char *end; errno = 0; long number = strtol(value, &end, 10);
    require(errno == 0 && *value != 0 && *end == 0 && number >= 3 && number <= INT_MAX, "child-fd-argument");
    return (int)number;
}
static int exec_child(char **argv) {
    int kept=descriptor_arg(argv[2]), original=descriptor_arg(argv[3]), clo=descriptor_arg(argv[4]);
    require(fcntl(original, F_GETFD) == -1 && errno == EBADF, "exec-original-cloexec");
    require(fcntl(clo, F_GETFD) == -1 && errno == EBADF, "exec-alias-cloexec");
    require(fcntl(kept, F_GETFD) == 0 && (fcntl(kept, F_GETFL) & O_NONBLOCK) != 0, "exec-inherited-alias");
    exact_bytes(kept, "ping", 4, "exec-child-receive");
    send_bytes(kept, "pong", 4, "exec-child-send");
    close_fd(kept);
    return 0;
}
static void fork_exec(const char *self) {
    int pair[2]; make_pair(pair);
    int kept=dup(pair[1]), clo=fcntl(pair[1], F_DUPFD_CLOEXEC, 50);
    require(kept >= 3 && clo >= 50, "fork-aliases");
    char kept_text[24], original_text[24], clo_text[24];
    require(snprintf(kept_text,sizeof(kept_text),"%d",kept)>0 &&
        snprintf(original_text,sizeof(original_text),"%d",pair[1])>0 &&
        snprintf(clo_text,sizeof(clo_text),"%d",clo)>0, "fixture-fd-text");
    pid_t child=fork(); require(child >= 0, "fork");
    if (child == 0) {
        close_fd(pair[0]);
        exact_bytes(kept, "pre", 3, "fork-before-exec-receive");
        send_bytes(kept, "fork", 4, "fork-before-exec-send");
        char *arguments[]={(char *)self, (char *)"--exec-child", kept_text, original_text, clo_text, NULL};
        (void)execve(self, arguments, environ);
        fail("execve-self", errno);
    }
    close_fd(pair[1]); close_fd(kept); close_fd(clo);
    send_bytes(pair[0], "pre", 3, "parent-before-exec-send");
    exact_bytes(pair[0], "fork", 4, "parent-before-exec-receive");
    send_bytes(pair[0], "ping", 4, "fork-parent-send");
    exact_bytes(pair[0], "pong", 4, "fork-parent-receive");
    ready(pair[0], POLLIN, "fork-eof-ready");
    char byte; require(receive(pair[0], &byte, 1, MSG_DONTWAIT | MSG_CMSG_CLOEXEC) == 0, "fork-peer-eof");
    close_fd(pair[0]);
    int status; pid_t waited;
    do { waited=waitpid(child,&status,0); } while (waited<0 && errno==EINTR);
    require(waited==child && WIFEXITED(status) && WEXITSTATUS(status)==0, "fork-reaped-successfully");
    require(waitpid(child,&status,WNOHANG)==-1 && errno==ECHILD, "fork-no-unreaped-child");
}
int main(int argc, char **argv) {
    if (argc==5 && strcmp(argv[1],"--exec-child")==0) return exec_child(argv);
    if(argc==2 && (strcmp(argv[1],"--blocking-native")==0 || strcmp(argv[1],"--blocking-guest")==0)) {
        blocking_receive();
        if(strcmp(argv[1],"--blocking-guest")==0)blocking_close_and_reuse();
        return 0;
    }
    int native=argc==2 && strcmp(argv[1],"--native-baseline")==0;
    require(argc==1 || native, "arguments");
    message_and_aliases();
    bounded_blocking_cases(argv[0],native); partial_message_io();
    if (!native) { rejected_control(); invalid_receive_has_no_effect(); datagram_messages_remain_unsupported(); }
    fork_exec(argv[0]);
    puts(native ? "LINUX_IPC_NATIVE_BASELINE_OK multi_iov cmsg_cloexec nonblock eof dup_alias fork_exec" :
        "LINUX_IPC_OK multi_iov cmsg_cloexec nonblock eof dup_alias fork_exec rights_rejected");
    return 0;
}
