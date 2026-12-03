#include <errno.h>
#include <inttypes.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <stdatomic.h>

static unsigned int checks;
#define CHECK(x) do { checks++; if (!(x)) { fprintf(stderr,"scheduler check failed line=%d: %s\n",__LINE__,#x); exit(93); } } while (0)
static cpu_set_t fake_allowed, fake_current;
static unsigned int get_calls, set_calls;
static int get_error, set_error;
static int fake_get(pid_t tid, size_t bytes, cpu_set_t *mask) {
    (void)tid; (void)bytes; get_calls++;
    if (get_error) { errno=get_error;return -1; }
    *mask=fake_current;return 0;
}
static int fake_set(pid_t tid, size_t bytes, const cpu_set_t *mask) {
    (void)tid;(void)bytes;set_calls++;
    if (set_error) { errno=set_error;return -1; }
    cpu_set_t next;CPU_ZERO(&next);unsigned int n=0;
    for (unsigned int i=0;i<CPU_SETSIZE;i++) if(CPU_ISSET(i,mask)&&CPU_ISSET(i,&fake_allowed)){CPU_SET(i,&next);n++;}
    if(!n){errno=EINVAL;return -1;}fake_current=next;return 0;
}
#define sched_getaffinity fake_get
#define sched_setaffinity fake_set
#include "../../broker_scheduler.c"
#undef sched_getaffinity
#undef sched_setaffinity

static void reset(unsigned int cpus) {
    CPU_ZERO(&fake_allowed);
    /* Non-contiguous allowed mask catches hard-coded CPU-ID assumptions. */
    for(unsigned int i=0;i<cpus;i++)CPU_SET(i*3U+1U,&fake_allowed);
    fake_current=fake_allowed;get_calls=set_calls=0;get_error=set_error=0;
    atomic_store(&process_budget,0);atomic_store(&next_group,0);
}
static void active(struct sucrune_broker_scheduler *s, int manager, int affinity, int64_t now) {
    sucrune_broker_scheduler_init(s,manager,SUCRUNE_BROKER_SCHEDULE_AUTO,affinity);
    CHECK(sucrune_broker_scheduler_begin(s,now,1)==0U);
    sucrune_broker_scheduler_end(s,now+1000,0,1,1);
}
static void basic(void) {
    reset(8);struct sucrune_broker_scheduler s;
    sucrune_broker_scheduler_init(&s,1,SUCRUNE_BROKER_SCHEDULE_OFF,1);
    errno=EDOM;CHECK(sucrune_broker_scheduler_begin(&s,1000000000,1)==0U);CHECK(errno==EDOM);
    CHECK(get_calls==0U&&set_calls==0U);sucrune_broker_scheduler_end(&s,1000001000,0,1,0);CHECK(errno==EDOM);
    active(&s,0,1,1000000000);CHECK(set_calls==0U); /* guest affinity always untouched */
    CHECK(sucrune_broker_scheduler_begin(&s,1000010000,0)==0U);
    sucrune_broker_scheduler_end(&s,1000011000,0,1,0);
    CHECK(sucrune_broker_scheduler_begin(&s,1000020000,1)==50U);
    sucrune_broker_scheduler_end(&s,1000025000,5000,1,0);
    CHECK(s.stats.spent_us==5U&&s.local_remaining_us==995U);
    for(unsigned int i=0;i<15U;i++){
        int64_t now=1000030000+(int64_t)i*10000;
        unsigned int n=sucrune_broker_scheduler_begin(&s,now,1);CHECK(n==(i<7U?50U:100U));
        sucrune_broker_scheduler_end(&s,now+1000,1000,1,0);
    }
    CHECK(s.target_us==200U);
    CHECK(sucrune_broker_scheduler_begin(&s,1000200000,1)==200U);
    sucrune_broker_scheduler_end(&s,1000201000,1000,1,0);
    CHECK(sucrune_broker_scheduler_begin(&s,1005000000,1)==0U);CHECK(s.target_us==50U);
    sucrune_broker_scheduler_end(&s,1005001000,0,1,1);
    for(unsigned int i=0;i<3U;i++){
        int64_t now=1005010000+(int64_t)i*60000;
        CHECK(sucrune_broker_scheduler_begin(&s,now,1)==50U);
        sucrune_broker_scheduler_end(&s,now+50000,50000,1,1);
    }
    CHECK(s.cooldown_until_ns>1009000000);
    CHECK(sucrune_broker_scheduler_begin(&s,1005200000,1)==0U);CHECK(s.stats.cooldown_skips==1U);
    sucrune_broker_scheduler_end(&s,1005201000,0,1,1);
    CHECK(sucrune_broker_scheduler_begin(&s,-1,1)==0U);CHECK(s.stats.clock_faults==1U);
    sucrune_broker_scheduler_end(&s,-1,-1,0,1);
    CHECK(errno==EDOM);sucrune_broker_scheduler_detach(&s);
    reset(1);active(&s,0,0,2000000000);CHECK(sucrune_broker_scheduler_begin(&s,2000010000,1)==0U);
    CHECK(s.stats.unavailable_skips==2U);
    reset(4);get_error=EPERM;active(&s,1,1,3000000000);CHECK(set_calls==0U&&s.affinity_disabled);
    CHECK(sucrune_broker_scheduler_begin(&s,3000010000,1)==0U);
    puts("SCHEDULER_CASE basic");
}
static void quotas(void) {
    reset(8);struct sucrune_broker_scheduler s[5];
    for(unsigned int j=0;j<5U;j++)active(&s[j],0,0,4000000000);
    unsigned int total=0;
    for(unsigned int j=0;j<4U;j++){
        /* Successful tiny responses keep the connection active. This test
         * deliberately sets target to 200, within the API's actual cap. */
        s[j].target_us=200U;
        for(unsigned int i=0;i<5U;i++){
            int64_t now=4000010000+(int64_t)i*200000;
            unsigned int n=sucrune_broker_scheduler_begin(&s[j],now,1);CHECK(n==200U);total+=n;
            sucrune_broker_scheduler_end(&s[j],now+200000,200000,1,0);
        }
        CHECK(sucrune_broker_scheduler_begin(&s[j],4001100000,1)==0U);
        sucrune_broker_scheduler_end(&s[j],4001101000,0,1,1);
        CHECK(s[j].local_remaining_us==0U&&s[j].stats.spent_us==1000U);
    }
    CHECK(total==4000U);CHECK(sucrune_broker_scheduler_begin(&s[4],4000010000,1)==0U);
    CHECK(s[4].stats.budget_skips==1U);
    sucrune_broker_scheduler_end(&s[4],4009999000,0,1,1);
    CHECK(sucrune_broker_scheduler_begin(&s[4],4010000000,1)==50U);
    sucrune_broker_scheduler_end(&s[4],4010005000,-1,1,0);CHECK(s[4].stats.spent_us==50U);
    CHECK(sucrune_broker_scheduler_begin(&s[4],4010010000,1)==50U);
    sucrune_broker_scheduler_end(&s[4],4010000000,0,0,1);CHECK(s[4].stats.spent_us==100U);
    /* An old reservation cannot refill a newer epoch. */
    uint64_t epoch=500U;atomic_store(&process_budget,packed(epoch+1U,123U));refund_process(epoch,200U);
    CHECK((uint64_t)atomic_load(&process_budget)==packed(epoch+1U,123U));
    CHECK(reserve_process(epoch,200U)==0U);
    /* Safe near int64 limit: no deadline/cooldown or packed-clock overflow. */
    reset(8);active(&s[0],0,0,INT64_MAX-1000000);
    CHECK(sucrune_broker_scheduler_begin(&s[0],INT64_MAX-1000,1)==50U);
    sucrune_broker_scheduler_end(&s[0],INT64_MAX,50000,0,1);
    CHECK(s[0].refresh_ns==INT64_MAX);
    puts("SCHEDULER_CASE quotas");
}
static void affinity(void) {
    reset(8);struct sucrune_broker_scheduler a,b;
    sucrune_broker_scheduler_init(&a,1,SUCRUNE_BROKER_SCHEDULE_AUTO,1);
    sucrune_broker_scheduler_attach(&a);CHECK(a.pinned&&a.cpu_count==4U&&a.allowed_cpu_count==8U);
    CHECK(CPU_ISSET(1,&fake_current)&&!CPU_ISSET(4,&fake_current));
    sucrune_broker_scheduler_suspend(&a);CHECK(CPU_EQUAL(&fake_current,&fake_allowed));
    sucrune_broker_scheduler_suspend(&a);CHECK(a.suspend_depth==2U);
    sucrune_broker_scheduler_resume(&a);CHECK(!a.pinned);
    /* Creation while suspended sees the full allowed set, not a pinned half. */
    sucrune_broker_scheduler_init(&b,1,SUCRUNE_BROKER_SCHEDULE_AUTO,1);
    sucrune_broker_scheduler_attach(&b);CHECK(b.cpu_count==4U&&CPU_ISSET(4,&fake_current)&&!CPU_ISSET(1,&fake_current));
    sucrune_broker_scheduler_detach(&b);CHECK(CPU_EQUAL(&fake_current,&fake_allowed));
    sucrune_broker_scheduler_resume(&a);CHECK(a.pinned&&a.suspend_depth==0U);
    sucrune_broker_scheduler_detach(&a);CHECK(CPU_EQUAL(&fake_current,&fake_allowed));
    CHECK(a.stats.affinity_restores>=2U);
    reset(8);set_error=EPERM;
    sucrune_broker_scheduler_init(&a,1,SUCRUNE_BROKER_SCHEDULE_AUTO,1);sucrune_broker_scheduler_attach(&a);
    CHECK(!a.pinned&&a.affinity_disabled&&a.stats.affinity_error==EPERM);
    CHECK(CPU_EQUAL(&fake_current,&fake_allowed));
    reset(8);active(&a,1,1,6000000000);
    /* System cpuset becomes a one-CPU set that the old broad mask includes. */
    CPU_ZERO(&fake_allowed);CPU_SET(4,&fake_allowed);fake_current=fake_allowed;
    CHECK(sucrune_broker_scheduler_begin(&a,6200000000,1)==0U);
    CHECK(!a.pinned&&a.cpu_count==1U);sucrune_broker_scheduler_detach(&a);
    reset(8);active(&a,1,1,7000000000);set_error=EPERM;
    sucrune_broker_scheduler_suspend(&a);CHECK(a.affinity_disabled&&a.pinned);
    set_error=0;sucrune_broker_scheduler_detach(&a);CHECK(!a.pinned&&CPU_EQUAL(&fake_current,&fake_allowed));
    puts("SCHEDULER_CASE affinity");
}
int main(void) {basic();quotas();affinity();printf("SCHEDULER_COMPLETE {\"checks\":%u,\"cases\":3,\"kind\":\"actual_module_mock_os\"}\n",checks);return 0;}
