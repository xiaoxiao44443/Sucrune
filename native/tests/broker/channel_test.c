#include "broker_channel.h"
#include "broker_transport.h"
#include "network_broker.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/memfd.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>
static atomic_uint checks;
#define CHECK(x) do{atomic_fetch_add(&checks,1U);if(!(x)){fprintf(stderr,"channel check failed line %d: %s errno=%d\n",__LINE__,#x,errno);exit(93);}}while(0)
#define CANCEL_OP UINT32_C(0x7f000001)
#ifndef SUCRUNE_BROKER_ACCELERATION
#error "Channel checks require shared-channel acceleration"
#endif
#ifdef SUCRUNE_BROKER_AFFINITY
#error "Both channel configurations require affinity OFF"
#endif
#ifdef SUCRUNE_BROKER_SCHEDULER_AUTO
#define EXPECTED_POLICY SUCRUNE_BROKER_SCHEDULE_AUTO
#define POLICY_NAME "auto"
#else
#define EXPECTED_POLICY SUCRUNE_BROKER_SCHEDULE_OFF
#define POLICY_NAME "off"
#endif
static atomic_uint scheduler_endpoints;
static atomic_uint_fast64_t scheduler_waits, scheduler_bursts;
static atomic_uint_fast64_t scheduler_reserved, scheduler_spent;
/* Read only this endpoint under the transport's transaction lock. Server
 * snapshots run on its receiver thread; client snapshots run after traffic
 * joins, including the old endpoint before detach/re-negotiation. */
static void check_scheduler(int fd, int manager, int final) {
    struct sucrune_broker_channel *c = sucrune_channel_acquire(fd);
    CHECK(c != NULL);
    CHECK(pthread_mutex_lock(&c->transaction) == 0);
    CHECK(c->scheduler.policy == EXPECTED_POLICY);
    CHECK(c->scheduler.manager == manager);
    CHECK(c->scheduler.allow_affinity == 0 && c->scheduler.pinned == 0);
    struct sucrune_broker_scheduler_stats stats;
    sucrune_broker_scheduler_snapshot(&c->scheduler, &stats, NULL);
    CHECK(stats.affinity_attempts == 0U);
    CHECK(c->scheduler.reserved_us == 0U);
    if (EXPECTED_POLICY == SUCRUNE_BROKER_SCHEDULE_OFF) {
        CHECK(stats.bursts == 0U && stats.reserved_us == 0U && stats.spent_us == 0U);
    }
    if (final) {
        CHECK(stats.waits > 0U);
        atomic_fetch_add(&scheduler_endpoints, 1U);
        atomic_fetch_add(&scheduler_waits, stats.waits);
        atomic_fetch_add(&scheduler_bursts, stats.bursts);
        atomic_fetch_add(&scheduler_reserved, stats.reserved_us);
        atomic_fetch_add(&scheduler_spent, stats.spent_us);
    }
    CHECK(pthread_mutex_unlock(&c->transaction) == 0);
    sucrune_channel_release(c);
}
struct session {int pair[2];pthread_t thread;uint64_t tag;unsigned int business,echo_waits;uint64_t shared;int terminal;};
static int fd_count(void){DIR*d=opendir("/proc/self/fd");CHECK(d!=NULL);int n=0;struct dirent*e;while((e=readdir(d)))if(strcmp(e->d_name,".")&&strcmp(e->d_name,".."))n++;CHECK(closedir(d)==0);return n;}
static struct sucrune_request request(uint32_t op){return(struct sucrune_request){.magic=SUCRUNE_BROKER_MAGIC,.operation=op};}
static void *serve(void *arg){
    struct session*s=arg;struct sucrune_network_broker network;CHECK(sucrune_network_init(&network,SUCRUNE_NETWORK_LOOPBACK)==0);
    sucrune_broker_server_start(s->pair[0]);
    check_scheduler(s->pair[0], 1, 0);
    for(;;){
        if(network.echo_count){s->echo_waits++;int available=sucrune_broker_external_wait_begin(s->pair[0]);int e=available<0?available:sucrune_network_wait_control_ready(&network,s->pair[0],available);sucrune_broker_external_wait_end(s->pair[0]);if(e){s->terminal=e;break;}}
        struct sucrune_request r;struct sucrune_response out={.magic=SUCRUNE_BROKER_MAGIC};int right=-1,owned=0;
        int e=sucrune_broker_receive_request(s->pair[0],&r,-1);if(e){s->terminal=e;break;}
        if(sucrune_broker_server_control(s->pair[0],&r,&out,&right)){}
        else if(sucrune_net_operation(r.operation)){s->business++;sucrune_network_dispatch(&network,0,&r,&out,&right);owned=r.operation==SUCRUNE_NET_ECHO_SOCKET;}
        else if(r.operation==CANCEL_OP){s->terminal=-ECANCELED;break;}
        else if(r.operation==80U){
            s->business++;struct sucrune_arm64_stat st={.device=s->tag,.inode=(uint64_t)r.args[0]};out.size=sizeof(st);memcpy(out.data,&st,sizeof(st));
        }else if(r.operation==SUCRUNE_BROKER_PRIVATE_CLOSE){s->business++;out.result=r.args[0]<0?-EBADF:0;}
        else if(r.operation==SUCRUNE_BROKER_MAP_FILE){
            s->business++;right=(int)syscall(SYS_memfd_create,"channel-test-right",MFD_CLOEXEC);CHECK(right>=0);CHECK(write(right,&s->tag,sizeof(s->tag))==(ssize_t)sizeof(s->tag));owned=1;
        }else {s->business++;out.result=-ENOSYS;}
        e=sucrune_broker_send_response(s->pair[0],r.operation,&out,right,5000);if(owned&&right>=0)CHECK(close(right)==0);if(e){s->terminal=e;break;}
    }
    struct sucrune_broker_channel*c=sucrune_channel_acquire(s->pair[0]);if(c){s->shared=c->shared_taken;sucrune_channel_release(c);}
    check_scheduler(s->pair[0], 1, 1);
    sucrune_broker_server_stop(s->pair[0]);sucrune_network_destroy(&network);CHECK(close(s->pair[0])==0);return NULL;
}
static void start(struct session*s,uint64_t tag){memset(s,0,sizeof(*s));s->tag=tag;CHECK(socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,s->pair)==0);CHECK(pthread_create(&s->thread,NULL,serve,s)==0);CHECK(sucrune_broker_client_start(s->pair[1],-1)==0);struct sucrune_broker_channel*c=sucrune_channel_acquire(s->pair[1]);CHECK(c&&c->active);sucrune_channel_release(c);check_scheduler(s->pair[1],0,0);}
static void finish(struct session*s){check_scheduler(s->pair[1],0,1);sucrune_broker_client_stop(s->pair[1]);CHECK(close(s->pair[1])==0);CHECK(pthread_join(s->thread,NULL)==0);CHECK(sucrune_channel_acquire(s->pair[0])==NULL);CHECK(sucrune_channel_acquire(s->pair[1])==NULL);}
static struct sucrune_response call(struct session*s,struct sucrune_request*r,int*right){struct sucrune_response out;CHECK(sucrune_broker_exchange(s->pair[1],r,&out,right,3000)==0);return out;}
static void stat_call(struct session*s,int value){struct sucrune_request r=request(80U);r.args[0]=value;struct sucrune_response out=call(s,&r,NULL);CHECK(!out.result&&out.size==sizeof(struct sucrune_arm64_stat));struct sucrune_arm64_stat st;memcpy(&st,out.data,sizeof(st));CHECK(st.device==s->tag&&st.inode==(uint64_t)value);}
static void send_wake(int fd,uint64_t cookie,uint64_t seq){struct sucrune_channel_wake w={SUCRUNE_CHANNEL_WAKE,SUCRUNE_CHANNEL_VERSION,2U,0,cookie,seq};CHECK(send(fd,&w,sizeof(w),MSG_NOSIGNAL)==(ssize_t)sizeof(w));}
static void *traffic(void*arg){struct session*s=arg;for(int i=0;i<256;i++){
    stat_call(s,i);if(i%8==0){struct sucrune_request r=request(SUCRUNE_BROKER_MAP_FILE);int fd=-1;struct sucrune_response out=call(s,&r,&fd);CHECK(!out.result&&fd>=0);uint64_t tag=0;CHECK(pread(fd,&tag,sizeof(tag),0)==(ssize_t)sizeof(tag)&&tag==s->tag);CHECK(close(fd)==0);}
    if(i%3==0){struct sucrune_request r=request(SUCRUNE_BROKER_PRIVATE_CLOSE);r.args[0]=i%2?-1:5;struct sucrune_response out=call(s,&r,NULL);CHECK(out.result==(r.args[0]<0?-EBADF:0));}
}return NULL;}
static void two_sessions(void){
    int before=fd_count();struct session a,b;start(&a,101);start(&b,202);
    struct sucrune_broker_channel*ca=sucrune_channel_acquire(a.pair[1]);struct sucrune_broker_channel*cb=sucrune_channel_acquire(b.pair[1]);CHECK(ca->cookie!=cb->cookie&&ca->page!=cb->page);sucrune_channel_release(cb);sucrune_channel_release(ca);
    pthread_t ta,tb;CHECK(pthread_create(&ta,NULL,traffic,&a)==0);CHECK(pthread_create(&tb,NULL,traffic,&b)==0);CHECK(pthread_join(ta,NULL)==0);CHECK(pthread_join(tb,NULL)==0);
    ca=sucrune_channel_acquire(a.pair[1]);CHECK(ca&&ca->shared_sent>=342U&&ca->shared_taken>=342U);uint64_t old_cookie=ca->cookie,old_seq=ca->next-1U;
    /* Keep a real old reference across detach/re-register; its eventual
     * unmap must not touch the new endpoint object on the same descriptor. */
    check_scheduler(a.pair[1],0,1);sucrune_broker_client_stop(a.pair[1]);CHECK(sucrune_channel_acquire(a.pair[1])==NULL);
    send_wake(a.pair[0],old_cookie,old_seq);CHECK(sucrune_broker_client_start(a.pair[1],-1)==0);
    cb=sucrune_channel_acquire(a.pair[1]);CHECK(cb&&cb!=ca&&cb->active&&cb->cookie!=old_cookie);sucrune_channel_release(cb);sucrune_channel_release(ca);
    check_scheduler(a.pair[1],0,0);
    for(int i=0;i<32;i++)stat_call(&a,500+i);stat_call(&b,999);
    /* Old cookies are tolerated only during SETUP; after ACK they poison
     * exactly this connection and leave the other session usable. */
    send_wake(a.pair[0],old_cookie,old_seq);struct sucrune_request r=request(80U);r.args[0]=700;struct sucrune_response out;
    CHECK(sucrune_broker_exchange(a.pair[1],&r,&out,NULL,3000)==-EPROTO);stat_call(&b,1000);
    finish(&a);finish(&b);CHECK(fd_count()==before);CHECK(b.shared>=344U);
    printf("CHANNEL_CASE {\"name\":\"two_sessions_reexec_rights\",\"fd_restored\":true,\"other_session_survived\":true,\"shared_b\":%"PRIu64"}\n",b.shared);
}
static void cancellation(void){int before=fd_count();struct session s;start(&s,303);struct sucrune_request r=request(CANCEL_OP);struct sucrune_response out;CHECK(sucrune_broker_exchange(s.pair[1],&r,&out,NULL,3000)==-ECONNRESET);finish(&s);CHECK(s.terminal==-ECANCELED);start(&s,304);stat_call(&s,1);finish(&s);CHECK(fd_count()==before);puts("CHANNEL_CASE {\"name\":\"peer_close_reuse\",\"fd_restored\":true}");}
static void zero_timeout(void){
    int before=fd_count();struct session s;start(&s,350);
    struct sucrune_request r=request(80U);r.args[0]=71;
    CHECK(sucrune_broker_send_request(s.pair[1],&r,3000)==0);
    struct sucrune_broker_channel*c=sucrune_channel_acquire(s.pair[1]);CHECK(c!=NULL);
    int available=0;for(unsigned int i=0;i<2000U;i++){available=sucrune_channel_ready(c);if(available)break;usleep(1000);}
    CHECK(available==1);sucrune_channel_release(c);
    struct sucrune_response out;CHECK(sucrune_broker_receive_response(s.pair[1],80U,&out,NULL,0)==0);CHECK(out.size==128U);
    struct sucrune_arm64_stat st;memcpy(&st,out.data,sizeof(st));CHECK(st.device==350U&&st.inode==71U);
    finish(&s);start(&s,352);
    r=request(SUCRUNE_BROKER_MAP_FILE);CHECK(sucrune_broker_send_request(s.pair[1],&r,3000)==0);
    /* This fresh session has no prior shared response/late WAKE, so readable
     * means the ordinary response is actually queued, not merely imminent. */
    struct pollfd p={.fd=s.pair[1],.events=POLLIN};CHECK(poll(&p,1,3000)==1);int right=-1;
    CHECK(sucrune_broker_receive_response(s.pair[1],r.operation,&out,&right,0)==0&&right>=0);CHECK(close(right)==0);
    finish(&s);
    /* A live, empty channel times out immediately without modifying output. */
    start(&s,351);memset(&out,0xa5,sizeof(out));struct sucrune_response original=out;
    CHECK(sucrune_broker_receive_response(s.pair[1],80U,&out,NULL,0)==-ETIMEDOUT);CHECK(!memcmp(&out,&original,sizeof(out)));finish(&s);
    CHECK(fd_count()==before);puts("CHANNEL_CASE {\"name\":\"zero_timeout_ready_and_empty\",\"shared_ready\":true,\"ordinary_right_ready\":true,\"empty_timeout\":true,\"fd_restored\":true}");
}
static void echo(void){
    int before=fd_count();struct session s;start(&s,404);struct sucrune_request r=request(SUCRUNE_NET_ECHO_SOCKET);r.args[0]=AF_INET;r.args[1]=SOCK_DGRAM;r.args[2]=IPPROTO_ICMP;r.args[3]=SUCRUNE_NET_VERSION;int fd=-1;struct sucrune_response out=call(&s,&r,&fd);
    if(out.result<0){CHECK(fd<0);fprintf(stderr,"ECHO_REAL_UNAVAILABLE result=%"PRId64"\n",out.result);finish(&s);CHECK(fd_count()==before);exit(77);}
    CHECK(fd>=0&&sucrune_net_token_valid(out.result));int64_t token=out.result;
    for(int i=0;i<128;i++)stat_call(&s,800+i);
    unsigned char body[]={8,0,0x62,0x56,0,0,0,1,0x51,0x41,0x44,0x67};CHECK(send(fd,body,sizeof(body),MSG_NOSIGNAL)==(ssize_t)sizeof(body));
    r=request(SUCRUNE_NET_ECHO_SEND);r.args[0]=token;r.args[3]=SUCRUNE_NET_VERSION;r.size=16;r.data[0]=AF_INET;r.data[4]=127;r.data[7]=1;out=call(&s,&r,NULL);CHECK(out.result==0&&out.size==12U);
    struct pollfd p={.fd=fd,.events=POLLIN};CHECK(poll(&p,1,3000)==1&&(p.revents&POLLIN));unsigned char bytes[64];CHECK(recv(fd,bytes,sizeof(bytes),0)==40);CHECK(bytes[0]==AF_INET&&bytes[28]==0&&memcmp(bytes+34,body+6,6)==0);
    r=request(SUCRUNE_NET_RELEASE);r.args[0]=token;r.args[3]=SUCRUNE_NET_VERSION;out=call(&s,&r,NULL);CHECK(out.result==0);CHECK(close(fd)==0);finish(&s);CHECK(s.echo_waits>=128U&&s.shared>=128U);CHECK(fd_count()==before);
    printf("CHANNEL_CASE {\"name\":\"real_icmp_echo_with_shared\",\"echo_waits\":%u,\"shared\":%"PRIu64",\"loopback_reply\":true,\"fd_restored\":true}\n",s.echo_waits,s.shared);
}
int main(void) {
    printf("CHANNEL_CONFIG {\"shared_channel\":true,\"scheduler\":\"%s\",\"affinity\":false}\n", POLICY_NAME);
    two_sessions();cancellation();zero_timeout();echo();
    /* AUTO may legitimately skip every burst under CPU/scheduling pressure.
     * Report observed activity; only OFF requires zero budget and bursts. */
    printf("CHANNEL_SCHEDULER {\"policy\":\"%s\",\"endpoints\":%u,\"waits\":%"PRIu64",\"bursts\":%"PRIu64",\"reserved_us\":%"PRIu64",\"spent_us\":%"PRIu64"}\n",
           POLICY_NAME, atomic_load(&scheduler_endpoints),
           (uint64_t)atomic_load(&scheduler_waits), (uint64_t)atomic_load(&scheduler_bursts),
           (uint64_t)atomic_load(&scheduler_reserved), (uint64_t)atomic_load(&scheduler_spent));
    printf("CHANNEL_COMPLETE {\"cases\":4,\"checks\":%u,\"uid\":%u}\n",atomic_load(&checks),(unsigned int)getuid());
    return 0;
}
