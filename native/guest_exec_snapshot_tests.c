/* Linux kernel checks for the real sealed ELF receiver. Link with --wrap for
 * fault injection; no production hooks or guest environment options are used.
 * This maps ARM64 ELF data but never executes guest code or establishes Android
 * isolated-App admission. The same source can be built as an Android helper. */
#include "guest_exec_receive.h"
#include "linux_elf.h"
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#define DATA_SIZE (SUCRUNE_EXEC_SNAPSHOT_MMAP_MIN + 37U)
#define ALL_SEALS (F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL)
static unsigned int checks;
#define CHECK(test) do { checks++; if (!(test)) { \
    fprintf(stderr,"guest_exec_snapshot_tests.c:%d: %s (errno=%d)\n",__LINE__,#test,errno); exit(1); \
} } while (0)

void *__real_mmap(void *,size_t,int,int,int,off_t);
int __real_munmap(void *,size_t);
ssize_t __real_pread(int,void *,size_t,off_t);
void *__real_malloc(size_t);
void __real_free(void *);

static int selected_fd=-1, reader_active, map_failure, allocation_failure, unmap_failure;
static unsigned int map_calls, read_calls, allocation_calls, release_calls, heap_frees, interrupts;
static size_t read_chunk, stop_at;
static int read_failure;
static void *last_mapping, *tracked_heap;

void *__wrap_mmap(void *address,size_t length,int protection,int flags,int fd,off_t offset) {
    if (fd!=selected_fd || fd<0) return __real_mmap(address,length,protection,flags,fd,offset);
    map_calls++;
    CHECK(address==NULL && protection==PROT_READ && flags==MAP_PRIVATE && offset==0);
    if (map_failure) {errno=map_failure;return MAP_FAILED;}
    void *result=__real_mmap(address,length,protection,flags,fd,offset);
    if (result!=MAP_FAILED) last_mapping=result;
    return result;
}
int __wrap_munmap(void *address,size_t length) {
    if (address==last_mapping && address!=NULL) {
        release_calls++;
        if (unmap_failure) {errno=unmap_failure;return -1;}
    }
    return __real_munmap(address,length);
}
ssize_t __wrap_pread(int fd,void *bytes,size_t length,off_t offset) {
    if (!reader_active || fd!=selected_fd) return __real_pread(fd,bytes,length,offset);
    read_calls++;
    if (interrupts) {interrupts--;errno=EINTR;return -1;}
    if ((uint64_t)offset>=stop_at) {errno=read_failure;return read_failure ? -1 : 0;}
    if (read_chunk && length>read_chunk) length=read_chunk;
    return __real_pread(fd,bytes,length,offset);
}
void *__wrap_malloc(size_t size) {
    if (!reader_active) return __real_malloc(size);
    allocation_calls++;
    if (allocation_failure) {errno=ENOMEM;return NULL;}
    CHECK(tracked_heap==NULL);
    tracked_heap=__real_malloc(size);
    return tracked_heap;
}
void __wrap_free(void *address) {
    CHECK(address==NULL || address!=last_mapping);
    if (address!=NULL && address==tracked_heap) {heap_frees++;tracked_heap=NULL;}
    __real_free(address);
}
static void reset(int fd) {
    CHECK(tracked_heap==NULL);
    selected_fd=fd;reader_active=0;map_failure=0;allocation_failure=0;unmap_failure=0;
    map_calls=0;read_calls=0;allocation_calls=0;release_calls=0;heap_frees=0;interrupts=0;
    read_chunk=0;stop_at=SIZE_MAX;read_failure=0;last_mapping=NULL;
}
static int acquire(int fd,struct sucrune_image_bytes *image) {
    reader_active=1;
    int result=sucrune_exec_read_snapshot(fd,image);
    reader_active=0;
    return result;
}
static void empty(const struct sucrune_image_bytes *image) {
    CHECK(image->storage==SUCRUNE_IMAGE_EMPTY && image->data==NULL && image->size==0U);
}
static int image_fd(const unsigned char *bytes,size_t size,int seals) {
    int fd=(int)syscall(SYS_memfd_create,"sucrune-exec-test",MFD_CLOEXEC|MFD_ALLOW_SEALING);
    CHECK(fd>=0 && ftruncate(fd,(off_t)size)==0);
    if (bytes) CHECK(pwrite(fd,bytes,size,0)==(ssize_t)size);
    if (seals) CHECK(fcntl(fd,F_ADD_SEALS,seals)==0);
    CHECK(lseek(fd,13,SEEK_SET)==13);
    return fd;
}
static void unchanged_fd(int fd) {
    CHECK(fcntl(fd,F_GETFD)==FD_CLOEXEC && fcntl(fd,F_GET_SEALS)==ALL_SEALS);
    CHECK(lseek(fd,0,SEEK_CUR)==13);
    unsigned char byte=0;
    errno=0;CHECK(pwrite(fd,&byte,1U,0)==-1 && errno==EPERM);
    errno=0;CHECK(ftruncate(fd,0)==-1 && errno==EPERM);
}
static void absent_mapping(void *address,size_t size) {
    unsigned char pages[(DATA_SIZE+4095U)/4096U];
    CHECK((size+4095U)/4096U<=sizeof(pages));
    errno=0;
    CHECK(mincore(address,size,pages)==-1 && errno==ENOMEM);
}
static void readonly_private_mapping(void *address) {
    FILE *maps=fopen("/proc/self/maps","r");
    CHECK(maps!=NULL);
    char line[512],protection[5];
    unsigned long start,end;
    int found=0;
    while (fgets(line,sizeof(line),maps)) {
        if (sscanf(line,"%lx-%lx %4s",&start,&end,protection)==3 &&
                (uintptr_t)address>=(uintptr_t)start && (uintptr_t)address<(uintptr_t)end) {
            CHECK(strcmp(protection,"r--p")==0);found=1;break;
        }
    }
    CHECK(fclose(maps)==0 && found);
    /* MAP_PRIVATE can later become writable COW. Do not assert otherwise;
     * production requests PROT_READ and releases this view before guest entry. */
}
static void make_elf(unsigned char *bytes) {
    for (size_t i=0;i<DATA_SIZE;i++) bytes[i]=(unsigned char)(i*37U+11U);
    Elf64_Ehdr header={0};
    memcpy(header.e_ident,ELFMAG,SELFMAG);
    header.e_ident[EI_CLASS]=ELFCLASS64;header.e_ident[EI_DATA]=ELFDATA2LSB;
    header.e_ident[EI_VERSION]=EV_CURRENT;
    header.e_type=ET_DYN;header.e_machine=EM_AARCH64;header.e_version=EV_CURRENT;
    header.e_entry=0x800U;header.e_ehsize=sizeof(header);header.e_phoff=sizeof(header);
    header.e_phentsize=sizeof(Elf64_Phdr);header.e_phnum=1;
    memcpy(bytes,&header,sizeof(header));
    Elf64_Phdr segment={.p_type=PT_LOAD,.p_flags=PF_R|PF_X,.p_filesz=DATA_SIZE,
        .p_memsz=DATA_SIZE+16384U,.p_align=16384U};
    memcpy(bytes+sizeof(header),&segment,sizeof(segment));
}
static void mapping_and_loader(const unsigned char *expected) {
    int fd=image_fd(expected,DATA_SIZE,ALL_SEALS);reset(fd);
    struct sucrune_image_bytes bytes={0};
    CHECK(acquire(fd,&bytes)==0);
    CHECK(bytes.storage==SUCRUNE_IMAGE_HOST_MAPPING && bytes.size==DATA_SIZE && bytes.data==last_mapping);
    CHECK(map_calls==1U && read_calls==0U && allocation_calls==0U);
    CHECK(memcmp(bytes.data,expected,DATA_SIZE)==0);
    readonly_private_mapping(bytes.data);unchanged_fd(fd);
    struct sucrune_linux_plan plan;
    CHECK(sucrune_linux_validate(bytes.data,bytes.size,4096U,&plan)==SUCRUNE_ELF_OK);
    CHECK(sucrune_linux_validate(bytes.data,bytes.size,16384U,&plan)==SUCRUNE_ELF_OK);
    long actual_page=sysconf(_SC_PAGESIZE);
    CHECK(actual_page==4096 || actual_page==16384);
    CHECK(sucrune_linux_validate(bytes.data,bytes.size,(size_t)actual_page,&plan)==SUCRUNE_ELF_OK);
    struct sucrune_guest_space space;
    CHECK(sucrune_space_init(&space,8U*1024U*1024U,(size_t)actual_page)==0);
    CHECK(!sucrune_space_contains(&space,(uintptr_t)bytes.data,bytes.size));
    CHECK(!sucrune_space_access(&space,(uintptr_t)bytes.data,bytes.size,0));
    struct sucrune_guest_space collision;
    CHECK(sucrune_space_init_exact(&collision,(uintptr_t)bytes.data,(size_t)actual_page,(size_t)actual_page)<0);
    CHECK(memcmp(bytes.data,expected,DATA_SIZE)==0);
    struct sucrune_elf_image loaded;
    CHECK(sucrune_linux_map(bytes.data,bytes.size,&plan,&space,&loaded)==SUCRUNE_ELF_OK);
    CHECK(sucrune_space_access(&space,(uintptr_t)loaded.base,DATA_SIZE,0));
    CHECK(!sucrune_space_access(&space,(uintptr_t)loaded.base,DATA_SIZE,1));
    void *view=bytes.data;
    CHECK(sucrune_exec_release_image(&bytes)==0);empty(&bytes);
    CHECK(release_calls==1U && heap_frees==0U);absent_mapping(view,DATA_SIZE);
    CHECK(memcmp(loaded.base,expected,DATA_SIZE)==0);
    const unsigned char *mapped=loaded.base;
    for (size_t i=DATA_SIZE;i<DATA_SIZE+16384U;i++) CHECK(mapped[i]==0);
    CHECK(sucrune_exec_release_image(&bytes)==0);
    CHECK(sucrune_space_destroy(&space)==0);unchanged_fd(fd);CHECK(close(fd)==0);
}
static void fallback_and_failures(const unsigned char *expected) {
    int fd=image_fd(expected,DATA_SIZE,ALL_SEALS);reset(fd);
    struct sucrune_image_bytes bytes={0};
    map_failure=EACCES;read_chunk=997U;interrupts=2;
    CHECK(acquire(fd,&bytes)==0);
    CHECK(bytes.storage==SUCRUNE_IMAGE_HEAP && bytes.size==DATA_SIZE);
    CHECK(map_calls==1U && read_calls>3U && allocation_calls==1U);
    CHECK(memcmp(bytes.data,expected,DATA_SIZE)==0);unchanged_fd(fd);
    CHECK(sucrune_exec_release_image(&bytes)==0);empty(&bytes);
    CHECK(heap_frees==1U && release_calls==0U);
    reset(fd);map_failure=ENOMEM;allocation_failure=1;
    CHECK(acquire(fd,&bytes)==ENOMEM);empty(&bytes);
    CHECK(map_calls==1U && allocation_calls==1U && read_calls==0U && heap_frees==0U);
    const int read_errors[]={0,EIO,EBADF};
    for (size_t i=0;i<sizeof(read_errors)/sizeof(read_errors[0]);i++) {
        reset(fd);map_failure=EPERM;read_chunk=17U;stop_at=34U;read_failure=read_errors[i];
        CHECK(acquire(fd,&bytes)==(read_errors[i] ? read_errors[i] : EIO));empty(&bytes);
        CHECK(read_calls==3U && heap_frees==1U && tracked_heap==NULL);unchanged_fd(fd);
    }
    reset(fd);CHECK(acquire(fd,&bytes)==0);
    void *view=bytes.data;
    unmap_failure=EIO;
    CHECK(sucrune_exec_release_image(&bytes)==EIO);
    CHECK(bytes.data==view && bytes.size==DATA_SIZE && bytes.storage==SUCRUNE_IMAGE_HOST_MAPPING);
    CHECK(memcmp(bytes.data,expected,DATA_SIZE)==0);
    CHECK(acquire(fd,&bytes)==EINVAL && bytes.data==view && map_calls==1U);
    unmap_failure=0;
    CHECK(sucrune_exec_release_image(&bytes)==0);empty(&bytes);absent_mapping(view,DATA_SIZE);
    CHECK(release_calls==2U);CHECK(close(fd)==0);
}
static void rejected_inputs(const unsigned char *expected) {
    const int seals[]={0,F_SEAL_WRITE,F_SEAL_GROW,F_SEAL_SHRINK,F_SEAL_SEAL};
    for (size_t i=0;i<sizeof(seals)/sizeof(seals[0]);i++) {
        int fd=image_fd(expected,DATA_SIZE,i==0U ? 0 : ALL_SEALS & ~seals[i]);reset(fd);
        struct sucrune_image_bytes bytes={0};
        CHECK(acquire(fd,&bytes)==ENOEXEC);empty(&bytes);
        CHECK(map_calls==0U && allocation_calls==0U && read_calls==0U);CHECK(close(fd)==0);
    }
    const size_t sizes[]={0,sizeof(Elf64_Ehdr)-1U,(size_t)SUCRUNE_LINUX_MAX_FILE+1U};
    for (size_t i=0;i<sizeof(sizes)/sizeof(sizes[0]);i++) {
        int fd=image_fd(NULL,sizes[i],ALL_SEALS);reset(fd);
        struct sucrune_image_bytes bytes={0};
        CHECK(acquire(fd,&bytes)==ENOEXEC);empty(&bytes);
        CHECK(map_calls==0U && allocation_calls==0U);CHECK(close(fd)==0);
    }
    int pipes[2];CHECK(pipe(pipes)==0);reset(pipes[0]);
    struct sucrune_image_bytes bytes={0};
    CHECK(acquire(pipes[0],&bytes)==ENOEXEC);empty(&bytes);
    CHECK(map_calls==0U && close(pipes[0])==0 && close(pipes[1])==0);
    reset(-1);CHECK(acquire(-1,&bytes)==ENOEXEC);empty(&bytes);
    CHECK(sucrune_exec_read_snapshot(-1,NULL)==EINVAL && sucrune_exec_release_image(NULL)==EINVAL);
    int fd=image_fd(NULL,DATA_SIZE,ALL_SEALS);reset(fd);
    CHECK(acquire(fd,&bytes)==0);
    struct sucrune_linux_plan plan;
    CHECK(sucrune_linux_validate(bytes.data,bytes.size,4096U,&plan)!=SUCRUNE_ELF_OK);
    CHECK(sucrune_exec_release_image(&bytes)==0);empty(&bytes);CHECK(close(fd)==0);
}
/* These boundaries check receiver ownership; ELF layout validation is covered
 * by mapping_and_loader independently of trailing file bytes. */
static void size_routes(const unsigned char *expected) {
    const size_t sizes[]={32768U+37U,SUCRUNE_EXEC_SNAPSHOT_MMAP_MIN-1U,
        SUCRUNE_EXEC_SNAPSHOT_MMAP_MIN,SUCRUNE_EXEC_SNAPSHOT_MMAP_MIN+1U};
    for (size_t i=0;i<sizeof(sizes)/sizeof(sizes[0]);i++) {
        int fd=image_fd(expected,sizes[i],ALL_SEALS);reset(fd);
        int mapped=sizes[i]>=SUCRUNE_EXEC_SNAPSHOT_MMAP_MIN;
        struct sucrune_image_bytes bytes={0};
        CHECK(acquire(fd,&bytes)==0 && bytes.size==sizes[i]);
        CHECK(bytes.storage==(mapped ? SUCRUNE_IMAGE_HOST_MAPPING : SUCRUNE_IMAGE_HEAP));
        CHECK(map_calls==(mapped ? 1U : 0U) && allocation_calls==(mapped ? 0U : 1U));
        CHECK(read_calls==(mapped ? 0U : 1U));
        CHECK(memcmp(bytes.data,expected,sizes[i])==0);unchanged_fd(fd);
        void *view=bytes.data;
        CHECK(sucrune_exec_release_image(&bytes)==0);empty(&bytes);
        if (mapped) absent_mapping(view,sizes[i]);
        CHECK(release_calls==(mapped ? 1U : 0U) && heap_frees==(mapped ? 0U : 1U));
        if (!mapped) {
            reset(fd);allocation_failure=1;
            CHECK(acquire(fd,&bytes)==ENOMEM);empty(&bytes);
            CHECK(map_calls==0U && allocation_calls==1U && read_calls==0U);
            reset(fd);read_chunk=17U;stop_at=34U;read_failure=EIO;
            CHECK(acquire(fd,&bytes)==EIO);empty(&bytes);
            CHECK(map_calls==0U && read_calls==3U && heap_frees==1U);
        } else if (sizes[i]==SUCRUNE_EXEC_SNAPSHOT_MMAP_MIN) {
            reset(fd);map_failure=EACCES;
            CHECK(acquire(fd,&bytes)==0 && bytes.storage==SUCRUNE_IMAGE_HEAP);
            CHECK(map_calls==1U && allocation_calls==1U && read_calls==1U);
            CHECK(memcmp(bytes.data,expected,sizes[i])==0);
            CHECK(sucrune_exec_release_image(&bytes)==0);empty(&bytes);
            CHECK(heap_frees==1U && release_calls==0U);
        }
        unchanged_fd(fd);CHECK(close(fd)==0);
    }
}
static void repeated_owners(const unsigned char *expected) {
    int fd=image_fd(expected,DATA_SIZE,ALL_SEALS);reset(fd);
    for (unsigned int i=0;i<64U;i++) {
        struct sucrune_image_bytes bytes={0};
        map_failure=(i&1U) ? EACCES : 0;
        CHECK(acquire(fd,&bytes)==0);
        CHECK(bytes.storage==((i&1U) ? SUCRUNE_IMAGE_HEAP : SUCRUNE_IMAGE_HOST_MAPPING));
        CHECK(memcmp(bytes.data,expected,DATA_SIZE)==0);
        void *view=bytes.data;
        CHECK(sucrune_exec_release_image(&bytes)==0);empty(&bytes);
        if (!(i&1U)) absent_mapping(view,DATA_SIZE);
        CHECK(tracked_heap==NULL);
        last_mapping=NULL;
    }
    CHECK(map_calls==64U && allocation_calls==32U && heap_frees==32U && release_calls==32U);
    unchanged_fd(fd);CHECK(close(fd)==0);
}
int main(void) {
    static unsigned char expected[DATA_SIZE];make_elf(expected);
    mapping_and_loader(expected);
    fallback_and_failures(expected);
    rejected_inputs(expected);
    size_routes(expected);
    repeated_owners(expected);
    printf("Exec snapshot kernel: %u assertions; mapped/fallback bytes, seals, FD offset/lifetime, ELF/guest VMA, release failures and repeated owners passed. No guest/App execution claim.\n",checks);
    return 0;
}
