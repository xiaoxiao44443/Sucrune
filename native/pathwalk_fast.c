/* Fresh lookup only. Every unavailable/ineligible/failed openat2 probe falls
 * back to the original walker, preserving error precedence. No directory,
 * metadata or application cache survives this call. Whole-family mappings
 * disable this shortcut: no virtual bind or mounted namespace is crossed.
 * Android App seccomp may terminate the manager on openat2 (SIGSYS), rather
 * than return ENOSYS/EPERM. Never probe this syscall in an Android build.
 * Shell-UID kernel support is not evidence of ordinary App permission. */
#include "pathwalk_fast.h"
#include "workspace_broker.h"
#include <fcntl.h>
#include <linux/openat2.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>
int sucrune_fast_parent(int root,const char *path,int mappings,const char **tail) {
    *tail=NULL;
#if !defined(SUCRUNE_BROKER_ACCELERATION) || defined(__ANDROID__)
    (void)root;(void)path;(void)mappings;return -1;
#else
    if (mappings) { return -1; }
    if (path[0]!='/') { return -1; }
    size_t n=strnlen(path,SUCRUNE_PATH_LIMIT);
    if (n<2U || n>=SUCRUNE_PATH_LIMIT) { return -1; }
    /* Only a single initial slash, single internal separators, ordinary
     * components, and zero or one final slash. Unusual spelling uses the old
     * walker so its NAME_MAX/error precedence remains exactly as before. */
    size_t end=n;
    if (path[end-1U]=='/') --end;
    size_t at=1U, leaf_at=1U, components=0;
    while (at<end) {
        size_t start=at;
        while(at<end && path[at]!='/') {
            if (path[at]=='\\') { return -1; }
            ++at;
        }
        size_t length=at-start;
        if (!length || length>255U || (length==1U && path[start]=='.') ||
            (length==2U && path[start]=='.' && path[start+1U]=='.')) { return -1; }
        leaf_at=start; ++components;
        if(at<end) {
            ++at;
            if(at==end) { return -1; }
        }
    }
    if(components<2U) { return -1; }
    char parent[SUCRUNE_PATH_LIMIT];
    size_t length=leaf_at-2U;
    memcpy(parent,path+1U,length); parent[length]=0;
    const struct open_how how={
        .flags=O_PATH|O_DIRECTORY|O_CLOEXEC,
        .resolve=RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS
    };
    int fd=(int)syscall(SYS_openat2,root,parent,&how,sizeof(how));
    if(fd>=0) { *tail=path+leaf_at; return fd; }
    return -1;
#endif
}
