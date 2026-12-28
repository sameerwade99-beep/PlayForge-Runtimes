#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdarg.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include "producer-trace.h"
extern int pf450_make_fixed_data(int,const unsigned char*,size_t);
extern int __real_memfd_create(const char *,unsigned int);
extern ssize_t __real_write(int,const void *,size_t);
extern int __real_fchmod(int,mode_t);
extern int __real_fcntl(int,int,...);
extern int __real_fstat(int,struct stat *);
extern int __real_open(const char *,int,...);
extern ssize_t __real_pread(int,void *,size_t,off_t);
extern int __real_close(int);
extern off_t __real_lseek(int,off_t,int);
struct trace_state{bool active;int rw,ro;struct pf_observation o;};
static _Thread_local struct trace_state state;
#ifdef PF450_HOST_FAULT_TEST
static _Thread_local int host_fault;
void pf450_host_test_fault(int stage){host_fault=stage;}
static bool fault(int stage){return stage==host_fault;}
#else
static bool fault(int stage){(void)stage;return false;}
#endif
const char *pf450_stage_name(int stage){
    static const char *names[]={"NONE","MEMFD_CREATE","WRITE","FCHMOD","ADD_SEALS","GET_SEALS_RW","FSTAT_RW","OPEN_RO","GETFL_RO","GET_SEALS_RO","FSTAT_RO","HASH_PREAD","CLOSE_RW","FSTAT_FINAL","SEEK_FINAL","CLOSE_RO","INVARIANT"};
    return stage>=0&&stage<(int)(sizeof(names)/sizeof(names[0]))?names[stage]:"UNKNOWN";
}
static void attempt(int stage){if(state.active){state.o.last_stage=stage;state.o.attempted|=1u<<stage;}}
static void record(int stage,long long rc,int err,bool failed){
    if(state.active){
        if(!failed)state.o.completed|=1u<<stage;
        else if(state.o.first_stage==PF_NONE){state.o.first_stage=stage;state.o.first_rc=rc;state.o.first_errno=err;}
    }
    errno=err;
}
int __wrap_memfd_create(const char *name,unsigned int flags){
    if(!state.active)return __real_memfd_create(name,flags);
    int stage=PF_MEMFD_CREATE;attempt(stage);
    int rc;if(fault(stage)){errno=EACCES;rc=-1;}else rc=__real_memfd_create(name,flags);
    int e=errno;
    if(rc>=0){state.rw=rc;state.o.rw_created=1;}
    record(stage,rc,e,rc<0);return rc;
}
ssize_t __wrap_write(int fd,const void *buf,size_t len){
    if(!state.active)return __real_write(fd,buf,len);
    int stage=PF_WRITE;attempt(stage);
    ssize_t rc;if(fault(stage)){errno=EACCES;rc=-1;}else rc=__real_write(fd,buf,len);
    int e=errno;if(rc<0&&e==EINTR){errno=e;return rc;}record(stage,rc,e,rc<=0);return rc;
}
int __wrap_fchmod(int fd,mode_t mode){
    if(!state.active)return __real_fchmod(fd,mode);
    int stage=PF_FCHMOD;attempt(stage);
    int rc;if(fault(stage)){errno=EACCES;rc=-1;}else rc=__real_fchmod(fd,mode);
    int e=errno;record(stage,rc,e,rc<0);return rc;
}
int __wrap_fcntl(int fd,int cmd,...){
    int stage;bool arg_needed=false;int arg=0;
    switch(cmd){
        case F_ADD_SEALS:stage=PF_ADD_SEALS;arg_needed=true;break;
        case F_GET_SEALS:stage=fd==state.rw?PF_GET_SEALS_RW:PF_GET_SEALS_RO;break;
        case F_GETFL:stage=PF_GETFL_RO;break;
        default:errno=EINVAL;return -1;
    }
    if(arg_needed){va_list ap;va_start(ap,cmd);arg=va_arg(ap,int);va_end(ap);}
    if(!state.active)return arg_needed?__real_fcntl(fd,cmd,arg):__real_fcntl(fd,cmd);
    attempt(stage);
    int rc;if(fault(stage)){errno=EACCES;rc=-1;}else rc=arg_needed?__real_fcntl(fd,cmd,arg):__real_fcntl(fd,cmd);
    int e=errno;record(stage,rc,e,rc<0);return rc;
}
int __wrap_fstat(int fd,struct stat *st){
    if(!state.active)return __real_fstat(fd,st);
    int stage=fd==state.rw?PF_FSTAT_RW:state.o.rw_close_attempted?PF_FSTAT_FINAL:PF_FSTAT_RO;
    attempt(stage);int rc;if(fault(stage)){errno=EACCES;rc=-1;}else rc=__real_fstat(fd,st);
    int e=errno;record(stage,rc,e,rc<0);return rc;
}
int __wrap_open(const char *path,int flags,...){
    /* The only linked caller is the pinned producer's readonly own-fd reopen. */
    if(!state.active){
        if(flags&O_CREAT){va_list ap;va_start(ap,flags);int mode=va_arg(ap,int);va_end(ap);return __real_open(path,flags,mode);}
        return __real_open(path,flags);
    }
    int stage=PF_OPEN_RO;attempt(stage);
    int rc;if(fault(stage)){errno=EACCES;rc=-1;}else rc=__real_open(path,flags);
    int e=errno;if(rc>=0){state.ro=rc;state.o.ro_created=1;}
    record(stage,rc,e,rc<0);return rc;
}
ssize_t __wrap_pread(int fd,void *buf,size_t len,off_t off){
    if(!state.active)return __real_pread(fd,buf,len,off);
    int stage=PF_HASH_PREAD;attempt(stage);
    ssize_t rc;if(fault(stage)){errno=EACCES;rc=-1;}else rc=__real_pread(fd,buf,len,off);
    int e=errno;if(rc<0&&e==EINTR){errno=e;return rc;}record(stage,rc,e,rc<0);return rc;
}
int __wrap_close(int fd){
    if(!state.active)return __real_close(fd);
    int stage=fd==state.rw?PF_CLOSE_RW:PF_CLOSE_RO;
    attempt(stage);
    int rc=__real_close(fd),e=errno;
#ifdef PF450_HOST_FAULT_TEST
    /* Simulate a close error after real host descriptor disposal, only for tests. */
    if(rc==0&&fault(stage)){rc=-1;e=EACCES;}
#endif
    if(stage==PF_CLOSE_RW){state.o.rw_close_attempted=1;state.o.rw_close_rc=rc;}
    else{state.o.ro_close_attempted=1;state.o.ro_close_rc=rc;}
    record(stage,rc,e,rc<0);return rc;
}
off_t __wrap_lseek(int fd,off_t off,int whence){
    if(!state.active)return __real_lseek(fd,off,whence);
    int stage=PF_SEEK_FINAL;attempt(stage);off_t rc;
    if(fault(stage)){errno=EACCES;rc=-1;}else rc=__real_lseek(fd,off,whence);
    int e=errno;record(stage,rc,e,rc<0);return rc;
}
struct pf_observation pf450_probe_fixed_data(int kind,const unsigned char *data,size_t size){
    state=(struct trace_state){.active=true,.rw=-1,.ro=-1,.o={.kind=kind,.outcome=1,.rw_close_rc=-2,.ro_close_rc=-2}};
    errno=0;int fd=pf450_make_fixed_data(kind,data,size);
    int source_errno=fd<0?errno:0;state.o.source_errno=source_errno;
    if(fd<0&&state.o.first_stage==PF_NONE){
        state.o.first_stage=PF_INVARIANT;state.o.first_errno=source_errno;state.o.first_rc=-1;
    }
    /* The exact producer result is consumed here, never returned to Java or IPC. */
    if(fd>=0)__wrap_close(fd);
    state.o.cleanup_verified=(!state.o.rw_created||(state.o.rw_close_attempted&&state.o.rw_close_rc==0))&&
        (!state.o.ro_created||(state.o.ro_close_attempted&&state.o.ro_close_rc==0));
    if(fd>=0&&state.o.first_stage==PF_NONE&&state.o.cleanup_verified)state.o.outcome=0;
    state.active=false;return state.o;
}
