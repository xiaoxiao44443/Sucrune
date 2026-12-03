#ifndef SUCRUNE_BROKER_CHANNEL_H
#define SUCRUNE_BROKER_CHANNEL_H
#include "workspace_broker.h"
#include "guest_abi.h"
#include "broker_scheduler.h"
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#define SUCRUNE_CHANNEL_SETUP UINT32_C(0x5355ff00)
#define SUCRUNE_CHANNEL_ACK UINT32_C(0x5355ff01)
#define SUCRUNE_CHANNEL_ABORT UINT32_C(0x5355ff02)
#define SUCRUNE_CHANNEL_MAGIC UINT32_C(0x5355504c)
#define SUCRUNE_CHANNEL_WAKE UINT32_C(0x5355574b)
#define SUCRUNE_CHANNEL_VERSION 1U
#define SUCRUNE_CHANNEL_BYTES 4096U
#define SUCRUNE_CHANNEL_PROBES 65536U
#define SUCRUNE_CHANNEL_CLOCK_BATCH 32U
#define SUCRUNE_CHANNEL_CONTROLS 128U
struct sucrune_channel_direction {
    _Alignas(128) _Atomic uint64_t sequence;
    _Alignas(128) _Atomic uint32_t sleeping;
    _Alignas(128) _Atomic uint64_t packets;
};
struct sucrune_channel_request { uint32_t magic,operation;int64_t args[4];uint32_t size,reserved;unsigned char data[SUCRUNE_PATH_LIMIT]; };
struct sucrune_channel_response { uint32_t magic,size;int64_t result;unsigned char data[sizeof(struct sucrune_arm64_stat)]; };
struct sucrune_channel_page {
    uint32_t magic,version,bytes,reserved;uint64_t cookie;
    struct sucrune_channel_direction request,response;
    _Alignas(128) struct sucrune_channel_request request_data;
    _Alignas(128) struct sucrune_channel_response response_data;
};
struct sucrune_channel_wake { uint32_t magic,version,direction,reserved;uint64_t cookie,sequence; };
struct sucrune_channel_offer { uint32_t version,bytes;uint64_t cookie;uint64_t features; };
_Static_assert(ATOMIC_LLONG_LOCK_FREE==2 && ATOMIC_INT_LOCK_FREE==2,"shared atomics must be lock free");
_Static_assert(sizeof(struct sucrune_channel_page)<=SUCRUNE_CHANNEL_BYTES,"bounded shared mapping");
_Static_assert(sizeof(struct sucrune_channel_wake)==32U,"wake wire size");
_Static_assert(sizeof(struct sucrune_channel_offer)==24U,"offer wire size");
_Static_assert(sizeof(struct sucrune_channel_request)==48U+SUCRUNE_PATH_LIMIT,"private request snapshot");
_Static_assert(sizeof(struct sucrune_channel_response)==144U,"private response snapshot");
_Static_assert(offsetof(struct sucrune_channel_request,magic)==offsetof(struct sucrune_request,magic),"request magic offset");
_Static_assert(offsetof(struct sucrune_channel_request,operation)==offsetof(struct sucrune_request,operation),"request operation offset");
_Static_assert(offsetof(struct sucrune_channel_request,args)==offsetof(struct sucrune_request,args),"request args offset");
_Static_assert(offsetof(struct sucrune_channel_request,size)==offsetof(struct sucrune_request,size),"request size offset");
_Static_assert(offsetof(struct sucrune_channel_request,reserved)==offsetof(struct sucrune_request,reserved),"request reserved offset");
_Static_assert(offsetof(struct sucrune_channel_request,data)==offsetof(struct sucrune_request,data),"request data offset");
_Static_assert(offsetof(struct sucrune_channel_response,magic)==offsetof(struct sucrune_response,magic),"response magic offset");
_Static_assert(offsetof(struct sucrune_channel_response,size)==offsetof(struct sucrune_response,size),"response size offset");
_Static_assert(offsetof(struct sucrune_channel_response,result)==offsetof(struct sucrune_response,result),"response result offset");
_Static_assert(offsetof(struct sucrune_channel_response,data)==offsetof(struct sucrune_response,data),"response data offset");
struct sucrune_broker_channel {
    struct sucrune_broker_channel *registry_next;
    pthread_mutex_t transaction;
    atomic_uint references;
    int fd,manager,active,pending,poisoned,owner_fd,trace_fd;
    uint64_t cookie,next,inflight,consumed;
    uint32_t inflight_operation;
    struct sucrune_channel_page *page;
    struct sucrune_broker_scheduler scheduler;
    uint64_t shared_sent,shared_taken,ordinary_sent,ordinary_received,wake_sent,wake_received;
};
/* Explicit connection ownership. Never register a raw fork/vfork child: it
 * uses its separate ordinary socket until a fresh runner exec. Call detach
 * before the owner's close, only after its transactions are finished. */
int sucrune_channel_attach(int fd,int manager);
struct sucrune_broker_channel *sucrune_channel_acquire(int fd);
void sucrune_channel_release(struct sucrune_broker_channel *channel);
void sucrune_channel_detach(int fd);
void sucrune_channel_reset(struct sucrune_broker_channel *channel);
int sucrune_channel_offer(struct sucrune_broker_channel *channel);
int sucrune_channel_map(struct sucrune_broker_channel *channel,int owned_fd,const struct sucrune_channel_offer *offer);
int sucrune_channel_ready(struct sucrune_broker_channel *channel);
int sucrune_channel_take(struct sucrune_broker_channel *channel,void *packet,size_t capacity,size_t *size);
int sucrune_channel_publish(struct sucrune_broker_channel *channel,uint32_t operation,const void *packet,size_t size,int right,struct sucrune_channel_wake *wake);
int sucrune_channel_wake_valid(struct sucrune_broker_channel *channel,const void *packet,size_t size);
int sucrune_channel_arm(struct sucrune_broker_channel *channel);
void sucrune_channel_disarm(struct sucrune_broker_channel *channel);
int sucrune_channel_hint(struct sucrune_broker_channel *channel);
void sucrune_channel_sent(struct sucrune_broker_channel *channel);
void sucrune_channel_received(struct sucrune_broker_channel *channel);
void sucrune_channel_trace(struct sucrune_broker_channel *channel,const char *event,int error);
int sucrune_channel_control(uint32_t operation);
#endif
