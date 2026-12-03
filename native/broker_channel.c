#include "broker_channel.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <linux/memfd.h>

static pthread_mutex_t registry_lock=PTHREAD_MUTEX_INITIALIZER;
static struct sucrune_broker_channel *registry;
static atomic_uint_fast64_t cookie_counter;
static atomic_int registry_pid;
static struct sucrune_channel_direction *incoming(struct sucrune_broker_channel *c) {return c->manager?&c->page->request:&c->page->response;}
static struct sucrune_channel_direction *outgoing(struct sucrune_broker_channel *c) {return c->manager?&c->page->response:&c->page->request;}
static int metadata(uint32_t op){return op==79U || op==80U || op==SUCRUNE_BROKER_PRIVATE_CLOSE;}
int sucrune_channel_control(uint32_t op){return op==SUCRUNE_CHANNEL_SETUP || op==SUCRUNE_CHANNEL_ACK || op==SUCRUNE_CHANNEL_ABORT;}
void sucrune_channel_reset(struct sucrune_broker_channel *c) {
    if(c->page)munmap(c->page,SUCRUNE_CHANNEL_BYTES);
    if(c->owner_fd>=0)close(c->owner_fd);
    c->page=NULL;c->owner_fd=-1;c->active=0;c->pending=0;c->cookie=0;c->next=1;c->inflight=0;c->consumed=0;c->inflight_operation=0;
}
int sucrune_channel_attach(int fd,int manager) {
#ifndef SUCRUNE_BROKER_ACCELERATION
    (void)fd;(void)manager;return 0;
#else
    if(fd<0)return -EINVAL;
    int pid=(int)getpid(),owner=atomic_load_explicit(&registry_pid,memory_order_relaxed);
    if(owner && owner!=pid)return -ENOTSUP;
    if(!owner){int empty=0;(void)atomic_compare_exchange_strong_explicit(&registry_pid,&empty,pid,memory_order_relaxed,memory_order_relaxed);}
    struct sucrune_broker_channel *c=calloc(1,sizeof(*c));if(!c)return -ENOMEM;
    c->trace_fd=-1;c->fd=fd;c->manager=manager;c->owner_fd=-1;c->next=1;atomic_init(&c->references,1U);
    int error=pthread_mutex_init(&c->transaction,NULL);if(error){free(c);return -error;}
#ifdef SUCRUNE_BROKER_SCHEDULER_AUTO
    enum sucrune_broker_schedule_policy policy=SUCRUNE_BROKER_SCHEDULE_AUTO;
#else
    enum sucrune_broker_schedule_policy policy=SUCRUNE_BROKER_SCHEDULE_OFF;
#endif
#ifdef SUCRUNE_BROKER_AFFINITY
    int affinity=1;
#else
    int affinity=0;
#endif
    sucrune_broker_scheduler_init(&c->scheduler,manager,policy,affinity);
    error=pthread_mutex_lock(&registry_lock);if(error){pthread_mutex_destroy(&c->transaction);free(c);return -error;}
    for(struct sucrune_broker_channel *p=registry;p;p=p->registry_next)if(p->fd==fd){pthread_mutex_unlock(&registry_lock);pthread_mutex_destroy(&c->transaction);free(c);return -EALREADY;}
    c->registry_next=registry;registry=c;pthread_mutex_unlock(&registry_lock);return 1;
#endif
}
struct sucrune_broker_channel *sucrune_channel_acquire(int fd) {
#ifndef SUCRUNE_BROKER_ACCELERATION
    (void)fd;return NULL;
#else
    if(atomic_load_explicit(&registry_pid,memory_order_relaxed)!=(int)getpid())return NULL;
    struct sucrune_broker_channel *found=NULL;
    if(pthread_mutex_lock(&registry_lock))return NULL;
    for(struct sucrune_broker_channel *p=registry;p;p=p->registry_next)if(p->fd==fd){found=p;atomic_fetch_add_explicit(&p->references,1U,memory_order_relaxed);break;}
    pthread_mutex_unlock(&registry_lock);return found;
#endif
}
void sucrune_channel_release(struct sucrune_broker_channel *c) {
    if(c && atomic_fetch_sub_explicit(&c->references,1U,memory_order_acq_rel)==1U){sucrune_channel_reset(c);pthread_mutex_destroy(&c->transaction);free(c);}
}
void sucrune_channel_detach(int fd) {
    if(atomic_load_explicit(&registry_pid,memory_order_relaxed)!=(int)getpid())return;
    struct sucrune_broker_channel *found=NULL;
    if(pthread_mutex_lock(&registry_lock))return;
    struct sucrune_broker_channel **at=&registry;
    while(*at){if((*at)->fd==fd){found=*at;*at=found->registry_next;break;}at=&(*at)->registry_next;}
    pthread_mutex_unlock(&registry_lock);sucrune_channel_release(found);
}
int sucrune_channel_offer(struct sucrune_broker_channel *c) {
    if(!c || !c->manager)return -ENOTSUP;
    if(c->inflight)return -EBUSY;
    sucrune_channel_reset(c);
    int fd=(int)syscall(SYS_memfd_create,"sucrune-broker-channel",MFD_CLOEXEC|MFD_ALLOW_SEALING);
    if(fd<0)return -errno;
    if(ftruncate(fd,(off_t)SUCRUNE_CHANNEL_BYTES)){int e=errno;close(fd);return -e;}
    void *map=mmap(NULL,SUCRUNE_CHANNEL_BYTES,PROT_READ|PROT_WRITE,MAP_SHARED,fd,0);
    if(map==MAP_FAILED){int e=errno;close(fd);return -e;}
    struct sucrune_channel_page *p=map;memset(p,0,sizeof(*p));
    uint64_t serial=atomic_fetch_add_explicit(&cookie_counter,1,memory_order_relaxed)+1U;
    if(!serial){munmap(map,SUCRUNE_CHANNEL_BYTES);close(fd);return -EOVERFLOW;}
    uint64_t cookie=((uint64_t)(uint32_t)getpid()<<32U)^serial;if(!cookie)cookie=serial;
    p->magic=SUCRUNE_CHANNEL_MAGIC;p->version=SUCRUNE_CHANNEL_VERSION;p->bytes=SUCRUNE_CHANNEL_BYTES;p->cookie=cookie;
    atomic_init(&p->request.sequence,0);atomic_init(&p->response.sequence,0);
    atomic_init(&p->request.sleeping,0);atomic_init(&p->response.sleeping,0);
    atomic_init(&p->request.packets,0);atomic_init(&p->response.packets,0);
    if(fcntl(fd,F_ADD_SEALS,F_SEAL_GROW|F_SEAL_SHRINK|F_SEAL_SEAL)<0){int e=errno;munmap(map,SUCRUNE_CHANNEL_BYTES);close(fd);return -e;}
    c->page=p;c->owner_fd=fd;c->cookie=cookie;c->pending=1;return fd;
}
int sucrune_channel_map(struct sucrune_broker_channel *c,int fd,const struct sucrune_channel_offer *offer) {
    if(!c || c->manager || !offer || fd<0){if(fd>=0)close(fd);return -EINVAL;}
    struct stat st;int flags=fcntl(fd,F_GETFL),descriptor=fcntl(fd,F_GETFD),seals=fcntl(fd,F_GET_SEALS);
    if(flags<0 || descriptor<0 || seals<0 || fstat(fd,&st)<0){int e=errno;close(fd);return -e;}
    const int needed=F_SEAL_GROW|F_SEAL_SHRINK|F_SEAL_SEAL;
    if(!S_ISREG(st.st_mode)||st.st_size!=(off_t)SUCRUNE_CHANNEL_BYTES || !(descriptor&FD_CLOEXEC) ||
       (flags&(O_ACCMODE|O_PATH))!=O_RDWR || (seals&needed)!=needed || (seals&F_SEAL_WRITE) ||
       offer->version!=SUCRUNE_CHANNEL_VERSION || offer->bytes!=SUCRUNE_CHANNEL_BYTES || !offer->cookie || offer->features!=1U){close(fd);return -EPROTO;}
    void *map=mmap(NULL,SUCRUNE_CHANNEL_BYTES,PROT_READ|PROT_WRITE,MAP_SHARED,fd,0);int e=errno;close(fd);
    if(map==MAP_FAILED)return -e;
    struct sucrune_channel_page *p=map;
    if(p->magic!=SUCRUNE_CHANNEL_MAGIC||p->version!=offer->version||p->bytes!=offer->bytes||p->reserved||p->cookie!=offer->cookie ||
       atomic_load_explicit(&p->request.sequence,memory_order_acquire)||atomic_load_explicit(&p->response.sequence,memory_order_acquire)||
       atomic_load_explicit(&p->request.sleeping,memory_order_acquire)||atomic_load_explicit(&p->response.sleeping,memory_order_acquire)||
       atomic_load_explicit(&p->request.packets,memory_order_acquire)||atomic_load_explicit(&p->response.packets,memory_order_acquire)){
        munmap(map,SUCRUNE_CHANNEL_BYTES);return -EPROTO;
    }
    sucrune_channel_reset(c);c->page=p;c->cookie=offer->cookie;c->pending=1;return 0;
}
int sucrune_channel_ready(struct sucrune_broker_channel *c) {
    if(!c || !c->active)return 0;if(c->poisoned)return c->poisoned;
    uint64_t seq=atomic_load_explicit(&incoming(c)->sequence,memory_order_acquire);
    if(seq==c->next-1U)return 0;
    if(seq!=c->next || c->next==UINT64_MAX || (c->manager?c->inflight!=0:c->inflight!=c->next))return -EPROTO;
    return 1;
}
static int request_valid(const struct sucrune_channel_request *p) {
    if(p->magic!=SUCRUNE_BROKER_MAGIC||p->reserved||!metadata(p->operation))return 0;
    if(p->operation==80U||p->operation==SUCRUNE_BROKER_PRIVATE_CLOSE)return !p->size&&!p->args[1]&&!p->args[2]&&!p->args[3];
    return p->size>0U&&p->size<=SUCRUNE_PATH_LIMIT&&!p->args[2]&&!p->args[3]&&memchr(p->data,0,p->size)==p->data+p->size-1U;
}
static int response_valid(const struct sucrune_channel_response *p,uint32_t op) {
    if(p->magic!=SUCRUNE_BROKER_MAGIC)return 0;
    if(op==SUCRUNE_BROKER_PRIVATE_CLOSE)return p->size==0U&&p->result>=-4095&&p->result<=0;
    return (op==79U||op==80U)&&((p->result==0&&p->size==sizeof(struct sucrune_arm64_stat))||(p->result>=-4095&&p->result<0&&!p->size));
}
int sucrune_channel_take(struct sucrune_broker_channel *c,void *packet,size_t capacity,size_t *size) {
    int ready=sucrune_channel_ready(c);if(ready!=1)return ready;
    if(c->manager){struct sucrune_channel_request p;memcpy(&p,&c->page->request_data,sizeof(p));if(!request_valid(&p))return -EPROTO;
        size_t bytes=48U+p.size;if(bytes>capacity)return -EPROTO;memcpy(packet,&p,bytes);*size=bytes;c->inflight=c->next;c->inflight_operation=p.operation;
    }else{struct sucrune_channel_response p;memcpy(&p,&c->page->response_data,sizeof(p));if(!response_valid(&p,c->inflight_operation))return -EPROTO;
        size_t bytes=16U+p.size;if(bytes>capacity)return -EPROTO;memcpy(packet,&p,bytes);*size=bytes;c->inflight=0;c->next++;
    }c->shared_taken++;if(!c->manager && c->shared_taken==1U)sucrune_channel_trace(c,"shared-response",0);return 1;
}
int sucrune_channel_publish(struct sucrune_broker_channel *c,uint32_t op,const void *packet,size_t size,int right,struct sucrune_channel_wake *wake) {
    memset(wake,0,sizeof(*wake));if(!c||!c->active)return 0;if(c->poisoned)return c->poisoned;
    if(!c->manager&&!metadata(op))return c->inflight?-EPROTO:0;
    if(c->manager&&!c->inflight)return 0;
    if(right>=0||!metadata(op))return -EPROTO;
    uint64_t seq=c->next;
    if(c->manager){
        if(c->next==UINT64_MAX||c->inflight!=c->next||op!=c->inflight_operation||size<16U||size>sizeof(struct sucrune_channel_response))return -EPROTO;
        struct sucrune_channel_response p={0};memcpy(&p,packet,size);if(!response_valid(&p,op)||size!=16U+p.size)return -EPROTO;
        memcpy(&c->page->response_data,&p,sizeof(p));c->inflight=0;c->next++;
    }else{
        if(c->inflight)return -EPROTO;if(size<48U||size>sizeof(struct sucrune_channel_request))return 0;
        struct sucrune_channel_request p={0};memcpy(&p,packet,size);if(!request_valid(&p)||p.operation!=op||size!=48U+p.size)return 0;
        if(c->next==UINT64_MAX)return -EOVERFLOW;
        memcpy(&c->page->request_data,&p,sizeof(p));c->inflight=c->next;c->inflight_operation=op;
    }
    atomic_store_explicit(&outgoing(c)->sequence,seq,memory_order_release);c->shared_sent++;
    uint32_t sleeping=atomic_exchange_explicit(&outgoing(c)->sleeping,0,memory_order_acq_rel);if(sleeping>1U)return -EPROTO;
    if(sleeping)*wake=(struct sucrune_channel_wake){SUCRUNE_CHANNEL_WAKE,SUCRUNE_CHANNEL_VERSION,c->manager?2U:1U,0,c->cookie,seq};return 1;
}
int sucrune_channel_wake_valid(struct sucrune_broker_channel *c,const void *packet,size_t size) {
    if(!c||!c->active||size!=sizeof(struct sucrune_channel_wake))return -EPROTO;
    struct sucrune_channel_wake p;memcpy(&p,packet,sizeof(p));uint64_t seq=atomic_load_explicit(&incoming(c)->sequence,memory_order_acquire);
    if(p.magic!=SUCRUNE_CHANNEL_WAKE||p.version!=SUCRUNE_CHANNEL_VERSION||p.reserved||p.direction!=(c->manager?1U:2U)||p.cookie!=c->cookie||!p.sequence||p.sequence>c->next||p.sequence>seq)return -EPROTO;
    c->wake_received++;return 0;
}
int sucrune_channel_arm(struct sucrune_broker_channel *c) {
    if(!c||!c->active)return 0;return atomic_exchange_explicit(&incoming(c)->sleeping,1,memory_order_acq_rel)>1U?-EPROTO:0;
}
void sucrune_channel_disarm(struct sucrune_broker_channel *c) {if(c&&c->active)(void)atomic_exchange_explicit(&incoming(c)->sleeping,0,memory_order_acq_rel);}
int sucrune_channel_hint(struct sucrune_broker_channel *c) {return c&&c->active?atomic_load_explicit(&incoming(c)->packets,memory_order_acquire)>c->consumed:-1;}
void sucrune_channel_sent(struct sucrune_broker_channel *c){if(c&&c->active){atomic_fetch_add_explicit(&outgoing(c)->packets,1,memory_order_release);c->ordinary_sent++;}}
void sucrune_channel_received(struct sucrune_broker_channel *c){if(c&&c->active){c->consumed++;c->ordinary_received++;}}

void sucrune_channel_trace(struct sucrune_broker_channel *c,const char *event,int error) {
    if(!c || c->trace_fd<0)return;
    int saved=errno;char line[384];
    int n=snprintf(line,sizeof(line),"[broker-channel] event=%s active=%d error=%d shared_sent=%llu shared_taken=%llu wire_sent=%llu wire_received=%llu\n",event,c->active,error,(unsigned long long)c->shared_sent,(unsigned long long)c->shared_taken,(unsigned long long)c->ordinary_sent,(unsigned long long)c->ordinary_received);
    if(n>0 && (size_t)n<sizeof(line))(void)write(c->trace_fd,line,(size_t)n);
    errno=saved;
}
