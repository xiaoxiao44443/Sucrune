#include "broker_scheduler.h"
#include <errno.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
static unsigned int checks;
#define CHECK(x) do{checks++;if(!(x)){fprintf(stderr,"scheduler real failed line %d: %s\n",__LINE__,#x);exit(93);}}while(0)
static unsigned int count(const cpu_set_t *mask){unsigned int n=0;for(unsigned int i=0;i<CPU_SETSIZE;i++)if(CPU_ISSET(i,mask))n++;return n;}
static int subset(const cpu_set_t *a,const cpu_set_t *b){for(unsigned int i=0;i<CPU_SETSIZE;i++)if(CPU_ISSET(i,a)&&!CPU_ISSET(i,b))return 0;return 1;}
static int64_t now(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t))return -1;return(int64_t)t.tv_sec*1000000000+t.tv_nsec;}
struct record{cpu_set_t before,group,suspended,child,restored;struct sucrune_broker_scheduler_stats stats;};
static void *child_mask(void *arg){cpu_set_t *mask=arg;CHECK(sched_getaffinity(0,sizeof(*mask),mask)==0);return NULL;}
static void *worker(void *arg){
    struct record *r=arg;struct sucrune_broker_scheduler s;
    CHECK(sched_getaffinity(0,sizeof(r->before),&r->before)==0);
    sucrune_broker_scheduler_init(&s,1,SUCRUNE_BROKER_SCHEDULE_AUTO,1);
    errno=E2BIG;sucrune_broker_scheduler_attach(&s);CHECK(errno==E2BIG);
    CHECK(sched_getaffinity(0,sizeof(r->group),&r->group)==0);
    CHECK(subset(&r->group,&r->before)&&count(&r->group)>0U);
    sucrune_broker_scheduler_snapshot(&s,&r->stats,NULL);
    if(r->stats.affinity_enabled)CHECK(count(&r->group)<=((count(&r->before)+1U)/2U));
    sucrune_broker_scheduler_suspend(&s);
    CHECK(sched_getaffinity(0,sizeof(r->suspended),&r->suspended)==0);
    if(!r->stats.affinity_error)CHECK(CPU_EQUAL(&r->suspended,&r->before));
    pthread_t child;CHECK(pthread_create(&child,NULL,child_mask,&r->child)==0);CHECK(pthread_join(child,NULL)==0);
    CHECK(CPU_EQUAL(&r->suspended,&r->child));
    sucrune_broker_scheduler_resume(&s);
    int64_t t=now();CHECK(t>=0);CHECK(sucrune_broker_scheduler_begin(&s,t,1)==0U);
    sucrune_broker_scheduler_end(&s,now(),0,1,1);
    t=now();unsigned int budget=sucrune_broker_scheduler_begin(&s,t,1);CHECK(budget<=200U);
    sucrune_broker_scheduler_end(&s,now(),1000,1,0);
    sucrune_broker_scheduler_detach(&s);
    CHECK(sched_getaffinity(0,sizeof(r->restored),&r->restored)==0);
    sucrune_broker_scheduler_snapshot(&s,&r->stats,NULL);
    if(!r->stats.affinity_error)CHECK(CPU_EQUAL(&r->restored,&r->before));
    return NULL;
}
int main(void){
    cpu_set_t main_before,main_after;CHECK(sched_getaffinity(0,sizeof(main_before),&main_before)==0);
    struct record records[2];memset(records,0,sizeof(records));
    /* Sequential joins avoid test-counter races; two logical group tickets
     * still verify that allocations rotate without fixed CPU IDs. */
    for(unsigned int i=0;i<2U;i++){pthread_t t;CHECK(pthread_create(&t,NULL,worker,&records[i])==0);CHECK(pthread_join(t,NULL)==0);}
    CHECK(sched_getaffinity(0,sizeof(main_after),&main_after)==0);CHECK(CPU_EQUAL(&main_before,&main_after));
    if(records[0].stats.affinity_attempts&&records[1].stats.affinity_attempts&&!records[0].stats.affinity_error&&!records[1].stats.affinity_error&&CPU_EQUAL(&records[0].before,&records[1].before)){
        for(unsigned int i=0;i<CPU_SETSIZE;i++)CHECK(!(CPU_ISSET(i,&records[0].group)&&CPU_ISSET(i,&records[1].group)));
    }
    for(unsigned int i=0;i<2U;i++)printf("SCHEDULER_REAL {\"worker\":%u,\"allowed\":%u,\"group\":%u,\"attempts\":%"PRIu64",\"error\":%d,\"restores\":%"PRIu64",\"restored\":%s,\"child_inherited_full\":%s}\n",i,count(&records[i].before),count(&records[i].group),records[i].stats.affinity_attempts,records[i].stats.affinity_error,records[i].stats.affinity_restores,CPU_EQUAL(&records[i].before,&records[i].restored)?"true":"false",CPU_EQUAL(&records[i].suspended,&records[i].child)?"true":"false");
    printf("SCHEDULER_REAL_COMPLETE {\"checks\":%u,\"workers\":2,\"uid\":%u,\"main_mask_unchanged\":true}\n",checks,(unsigned int)getuid());return 0;
}
