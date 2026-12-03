/* Real byte-message broker, with only fstatat call counting interposed. */
#include "workspace_broker.h"
#include "broker_transport.h"
#include "guest_directory.h"
#include "guest_abi.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <inttypes.h>
#include <limits.h>
#include <poll.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static unsigned checks;
#define CHECK(c) do { ++checks; if (!(c)) { fprintf(stderr,"leaf-stat:%d: %s errno=%d\n",__LINE__,#c,errno);exit(93); } } while(0)
static atomic_uint plain_stats;
static atomic_bool count_plain;
int __real_fstatat(int,const char *,struct stat *,int);
int __wrap_fstatat(int fd,const char *name,struct stat *st,int flags) {
    if(atomic_load(&count_plain) && !strcmp(name,"plain")) atomic_fetch_add(&plain_stats,1U);
    return __real_fstatat(fd,name,st,flags);
}
struct client { int fd,done; };
static int fds(void) {
    DIR *d=opendir("/proc/self/fd");CHECK(d!=NULL);int count=0;struct dirent *e;
    while((e=readdir(d)))if(e->d_name[0]!='.')++count;
    CHECK(closedir(d)==0);return count;
}
static void join(char *out,size_t size,const char *base,const char *suffix) {
    int n=snprintf(out,size,"%s/%s",base,suffix);CHECK(n>0&&(size_t)n<size);
}
static void file(int root,const char *path,const char *value) {
    int fd=openat(root,path,O_CREAT|O_TRUNC|O_WRONLY|O_CLOEXEC,0600);CHECK(fd>=0);
    size_t n=strlen(value);CHECK(write(fd,value,n)==(ssize_t)n);CHECK(close(fd)==0);
}
static struct sucrune_request request(unsigned op,int64_t dir,int flags,const char *one,const char *two) {
    struct sucrune_request r={.magic=SUCRUNE_BROKER_MAGIC,.operation=op};r.args[0]=dir;r.args[1]=flags;
    if(one){size_t n=strlen(one)+1;CHECK(n<=sizeof(r.data));memcpy(r.data,one,n);r.size=(uint32_t)n;}
    if(two){size_t n=strlen(two)+1;CHECK(n<=sizeof(r.data)-r.size);memcpy(r.data+r.size,two,n);r.size+=(uint32_t)n;}
    return r;
}
static struct sucrune_response exchange(struct client c,struct sucrune_request *r) {
    struct sucrune_response s;CHECK(sucrune_broker_exchange(c.fd,r,&s,NULL,3000)==0);return s;
}
static struct sucrune_response path(struct client c,unsigned op,int64_t dir,int flags,const char *name) {
    struct sucrune_request r=request(op,dir,flags,name,NULL);return exchange(c,&r);
}
static struct sucrune_arm64_stat stat_path(struct client c,const char *name,int flags) {
    struct sucrune_response s=path(c,79,AT_FDCWD,flags,name);
    CHECK(s.result==0&&s.size==sizeof(struct sucrune_arm64_stat));
    struct sucrune_arm64_stat st;memcpy(&st,s.data,sizeof(st));return st;
}
static struct client connect_plain(const char *root) {
    struct client c;c.fd=sucrune_workspace_broker_profile(root,&c.done,0,0,SUCRUNE_WORKSPACE_LINUX);
    CHECK(c.fd>=0&&c.done>=0);return c;
}
static void stop(struct client c) {
    CHECK(close(c.fd)==0);struct pollfd p={.fd=c.done,.events=POLLIN};CHECK(poll(&p,1,5000)==1);
    char byte;CHECK(read(c.done,&byte,1)==0);CHECK(close(c.done)==0);
}
static int remove_entry(const char *name,const struct stat *st,int flag,struct FTW *ftw) {
    (void)st;(void)flag;(void)ftw;return remove(name);
}
struct provider {int fd;unsigned stats;bool destroyed;};
static int provider_stat(void *p,const char *name,struct stat *st) {
    struct provider *v=p;v->stats++;return fstatat(v->fd,*name?name:".",st,AT_SYMLINK_NOFOLLOW)==0?0:-errno;
}
static int provider_open(void *p,const char *name,int flags,mode_t mode) {
    int fd=openat(((struct provider *)p)->fd,*name?name:".",flags|O_CLOEXEC|O_NOFOLLOW,mode);return fd>=0?fd:-errno;
}
static int provider_list(void *p,const char *n,char ***out,size_t *size) {(void)p;(void)n;(void)out;(void)size;return -EOPNOTSUPP;}
static int provider_mkdir(void *p,const char *n) {(void)p;(void)n;return -EOPNOTSUPP;}
static int provider_remove(void *p,const char *n,bool d) {(void)p;(void)n;(void)d;return -EOPNOTSUPP;}
static int provider_rename(void *p,const char *a,const char *b,unsigned f) {(void)p;(void)a;(void)b;(void)f;return -EOPNOTSUPP;}
static void provider_destroy(void *p) {((struct provider *)p)->destroyed=true;}

int main(int argc,char **argv) {
    CHECK(argc==2&&argv[1][0]=='/');int before=fds();char base[PATH_MAX];
    join(base,sizeof(base),argv[1],"leaf-stat-XXXXXX");CHECK(mkdtemp(base)!=NULL);
    char guest[PATH_MAX],source[PATH_MAX];join(guest,sizeof(guest),base,"guest");join(source,sizeof(source),base,"source");
    CHECK(mkdir(guest,0700)==0&&mkdir(source,0700)==0);
    int root=open(guest,O_RDONLY|O_DIRECTORY|O_CLOEXEC),other=open(source,O_RDONLY|O_DIRECTORY|O_CLOEXEC);CHECK(root>=0&&other>=0);
    CHECK(mkdirat(root,"d",0700)==0&&mkdirat(root,"d/sub",0700)==0&&mkdirat(root,"workspace",0700)==0);
    CHECK(mkdirat(root,"workspace/.dsh",0700)==0); /* required bind mount placeholder */
    CHECK(mkdirat(other,".dsh",0700)==0);file(root,"d/sub/plain","one");file(other,".dsh/plain","bound");file(other,"plain","provider");
    CHECK(symlinkat("/d/sub/plain",root,"abs")==0&&symlinkat("d/sub/plain",root,"rel")==0);
    CHECK(symlinkat("missing",root,"dangling")==0&&symlinkat("loop",root,"loop")==0);
    struct client c=connect_plain(guest);
    atomic_store(&plain_stats,0);atomic_store(&count_plain,true);
    struct sucrune_arm64_stat st=stat_path(c,"/d/sub/plain",0);
    atomic_store(&count_plain,false);unsigned actual=atomic_load(&plain_stats);
    CHECK(actual==1U);const char *mode="reuse";
    CHECK(st.size==3&&S_ISREG(st.mode));
    file(root,"d/sub/plain","updated");CHECK(stat_path(c,"/d/sub/plain",0).size==7);
    int retained=openat(root,"d/sub/plain",O_RDONLY|O_CLOEXEC);CHECK(retained>=0);uint64_t inode=st.inode;
    CHECK(unlinkat(root,"d/sub/plain",0)==0);file(root,"d/sub/plain","new");st=stat_path(c,"/d/sub/plain",0);CHECK(st.inode!=inode&&st.size==3);
    CHECK(close(retained)==0);
    CHECK(stat_path(c,"/abs",0).inode==st.inode&&stat_path(c,"/rel",0).inode==st.inode);
    CHECK(S_ISLNK(stat_path(c,"/abs",AT_SYMLINK_NOFOLLOW).mode));
    CHECK(path(c,79,AT_FDCWD,0,"/dangling").result==-ENOENT);
    CHECK(path(c,79,AT_FDCWD,0,"/loop").result==-ELOOP);
    CHECK(path(c,79,AT_FDCWD,0,"/d/sub/plain/").result==-ENOTDIR);
    CHECK(S_ISDIR(stat_path(c,"/d/sub/",0).mode));
    CHECK(path(c,79,AT_FDCWD,0,"/../d").result==-EPERM);
    CHECK(path(c,79,AT_FDCWD,0,"/bad\\name").result==-EINVAL);
    CHECK(path(c,79,AT_FDCWD,0,"").result==-ENOENT);
    CHECK(path(c,79,AT_FDCWD,0x40000000,"/d/sub/plain").result==-EINVAL);
    int64_t dir=path(c,56,AT_FDCWD,O_RDONLY|O_DIRECTORY,"/d").result;CHECK(dir>=3);
    struct sucrune_response relative=path(c,79,dir,0,"sub/plain");CHECK(relative.result==0);
    struct sucrune_request close_request=request(SUCRUNE_BROKER_PRIVATE_CLOSE,dir,0,NULL,NULL);CHECK(exchange(c,&close_request).result==0);
    CHECK(path(c,79,dir,0,"sub/plain").result==-EBADF);
    struct sucrune_request link=request(SUCRUNE_BROKER_LINKAT,AT_FDCWD,AT_FDCWD,"/d/sub/plain","/alias");CHECK(exchange(c,&link).result==0);
    struct sucrune_arm64_stat a=stat_path(c,"/alias",0),b=stat_path(c,"/d/sub/plain",AT_SYMLINK_NOFOLLOW);
    CHECK(S_ISREG(a.mode)&&S_ISREG(b.mode)&&a.inode==b.inode&&a.nlink==2&&b.nlink==2);
    CHECK(path(c,35,AT_FDCWD,0,"/alias").result==0);CHECK(stat_path(c,"/d/sub/plain",0).nlink==1);
    stop(c);
    c.fd=sucrune_workspace_broker_bind(guest,&c.done,0,0,SUCRUNE_WORKSPACE_LINUX,SUCRUNE_WRITE_UNRESTRICTED,NULL,NULL,source,".dsh","/workspace/.dsh");
    CHECK(c.fd>=0&&c.done>=0);
    CHECK(stat_path(c,"/workspace/.dsh/plain",0).size==5);
    file(other,".dsh/plain","live-bound");CHECK(stat_path(c,"/workspace/.dsh/plain",0).size==10);
    CHECK(S_ISDIR(stat_path(c,"/workspace/.dsh/..",0).mode));stop(c);
    struct provider p={.fd=other};struct sucrune_guest_directory mount={.context=&p,.destroy=provider_destroy,.stat=provider_stat,.list=provider_list,.open=provider_open,.mkdir=provider_mkdir,.remove=provider_remove,.rename=provider_rename};
    c.fd=sucrune_workspace_broker_mounted(guest,&c.done,0,0,SUCRUNE_WORKSPACE_LINUX,SUCRUNE_WRITE_UNRESTRICTED,NULL,&mount);CHECK(c.fd>=0&&c.done>=0);
    CHECK(stat_path(c,"/workspace/plain",0).size==8);file(other,"plain","provider-new");CHECK(stat_path(c,"/workspace/plain",0).size==12);
    stop(c);CHECK(p.destroyed&&p.stats>0);
    CHECK(close(root)==0&&close(other)==0);CHECK(nftw(base,remove_entry,16,FTW_DEPTH|FTW_PHYS)==0);CHECK(fds()==before);
    printf("LEAF_STAT_COMPLETE {\"mode\":\"%s\",\"checks\":%u,\"ordinaryLeafFstatat\":%u,\"providerStats\":%u,\"fdRestored\":true,\"removedOwnedFixture\":true,\"uid\":%u}\n",mode,checks,actual,p.stats,(unsigned)getuid());
    return 0;
}
