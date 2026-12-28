#define _GNU_SOURCE
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "producer-trace.h"
static int fd_count(void){
    DIR *d=opendir("/proc/self/fd");assert(d);struct dirent *e;int n=0;
    while((e=readdir(d)))if(strcmp(e->d_name,".")&&strcmp(e->d_name,".."))n++;
    assert(closedir(d)==0);return n;
}
static unsigned char *read_exact(const char *name,size_t bytes){
    FILE *f=fopen(name,"rb");assert(f);unsigned char *p=malloc(bytes);assert(p);
    assert(fread(p,1,bytes,f)==bytes&&fgetc(f)==EOF);assert(fclose(f)==0);return p;
}
int main(void){
    unsigned char *guest=read_exact("guest.data",9392),*data=read_exact("fixture.data",4096);
    int before=fd_count();pf450_host_test_fault(PF_NONE);
    for(int kind=0;kind<2;kind++){
        struct pf_observation o=pf450_probe_fixed_data(kind,kind?data:guest,kind?4096:9392);
        assert(o.outcome==0&&o.source_errno==0&&o.first_stage==PF_NONE&&o.cleanup_verified&&o.rw_created&&o.ro_created);
        assert(o.attempted==((1u<<PF_INVARIANT)-2u)&&o.completed==o.attempted&&fd_count()==before);
    }
    puts("PF450_PRODUCER_TRACE_HOST_EXACT_SUCCESS_BOTH_ASSETS_FD_CLEAN");
    for(int s=PF_MEMFD_CREATE;s<=PF_CLOSE_RO;s++){
        pf450_host_test_fault(s);
        struct pf_observation o=pf450_probe_fixed_data(0,guest,9392);
        assert(o.outcome==1&&o.first_stage==s&&o.first_errno==EACCES&&o.first_rc==-1);
        assert((o.attempted&(1u<<s))&&!(o.completed&(1u<<s)));
        if(s==PF_CLOSE_RW||s==PF_CLOSE_RO)assert(!o.cleanup_verified);else assert(o.cleanup_verified);
        assert(fd_count()==before);
        printf("PF450_PRODUCER_TRACE_HOST_FAULT stage=%s first_errno=%d source_errno=%d cleanup_verified=%d actual_fd_count_unchanged=1\n",pf450_stage_name(s),o.first_errno,o.source_errno,o.cleanup_verified);
    }
    pf450_host_test_fault(PF_NONE);
    guest[0]^=1;
    struct pf_observation o=pf450_probe_fixed_data(0,guest,9392);
    assert(o.outcome==1&&o.first_stage==PF_INVARIANT&&o.source_errno==EINVAL&&o.attempted==0&&o.cleanup_verified&&fd_count()==before);
    o=pf450_probe_fixed_data(2,data,4096);
    assert(o.outcome==1&&o.first_stage==PF_INVARIANT&&o.source_errno==EINVAL&&o.attempted==0&&o.cleanup_verified&&fd_count()==before);
    o=pf450_probe_fixed_data(1,data,4095);
    assert(o.outcome==1&&o.first_stage==PF_INVARIANT&&o.source_errno==EINVAL&&o.attempted==0&&o.cleanup_verified&&fd_count()==before);
    free(guest);free(data);
    puts("PF450_PRODUCER_TRACE_HOST_FAULTS_15_AND_INPUT_3_OK_NO_GUEST_EXECUTION");
}
