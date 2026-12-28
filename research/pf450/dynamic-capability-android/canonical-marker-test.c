#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "canonical-markers.h"
/* Original DSO predicate consumes exact regions; a test map model distinguishes
 * allowed anonymous ranges from wrong addresses/lengths. */
struct maps { uint64_t lo,hi; };
static bool data_range(const struct maps*m,uint64_t lo,uint64_t hi){return m->lo<=lo&&lo<hi&&hi<=m->hi;}
#include "original-marker-parser.h"
static const char pre[]="PF450_DYN_MAIN_BIAS=0x4000\nPF450_DYN_INTERP_BIAS=0x8000\nPF450_DYN_HOST_GUEST_BASE=0x0\nPF450_DYN_ANDROID_META_ADDR=0x10000\n";
static void good(const char*s,const char*expected){
    char out[4096];assert(pf450_canonical_fixed_markers(s,strlen(s),out,sizeof out));
    assert(!strcmp(out,expected));uint64_t n=0;
    assert(line_number(out,"PF450_DYN_SCRATCH_ADDR=0x",&n)&&n==0x5000);
    struct maps m={0x1000,0x4000};assert(dso_maps(&m,out,0));
    m.hi=0x2000;assert(!dso_maps(&m,out,0)); /* actual original range rejection retained */
}
static void bad(const char*s){char out[512];assert(!pf450_canonical_fixed_markers(s,strlen(s),out,sizeof out));}
int main(void){
    char actual[4096],expected[4096],fmt[256];
    snprintf(fmt,sizeof fmt,"PF450_DYN_DSO_MAP=0x%" PRIx64 ":%" PRIu64 "\\nPF450_DYN_DSO_MAP=0x%" PRIx64 ":%" PRIu64 "\\nPF450_DYN_UNSUPPORTED_SYSCALL 101\nPF450_DYN_SCRATCH_ADDR=0x%" PRIx64 "\\n",(uint64_t)0x1000,(uint64_t)4096,(uint64_t)0x2000,(uint64_t)4096,(uint64_t)0x5000);
    snprintf(actual,sizeof actual,"%s%s",pre,fmt);
    snprintf(expected,sizeof expected,"%sPF450_DYN_DSO_MAP=0x1000:4096\nPF450_DYN_DSO_MAP=0x2000:4096\nPF450_DYN_UNSUPPORTED_SYSCALL 101\nPF450_DYN_SCRATCH_ADDR=0x5000\n",pre);
    uint64_t n=0;struct maps m={0x1000,0x4000};
    assert(!line_number(actual,"PF450_DYN_SCRATCH_ADDR=0x",&n));
    assert(!dso_maps(&m,actual,0));
    good(actual,expected);good(expected,expected);
    /* Scratch may immediately follow a DSO's literal delimiter (single physical line). */
    good("PF450_DYN_DSO_MAP=0x1000:4096\\nPF450_DYN_SCRATCH_ADDR=0x5000\\n","PF450_DYN_DSO_MAP=0x1000:4096\nPF450_DYN_SCRATCH_ADDR=0x5000\n");
    bad("PF450_DYN_SCRATCH_ADDR=0x5000\\nPF450_DYN_SCRATCH_ADDR=0x5000\n");
    bad("prefix PF450_DYN_SCRATCH_ADDR=0x5000\\n");
    bad("PF450_DYN_DSO_MAP=0x1000:4096x\\n");
    bad("PF450_DYN_DSO_MAP=0x1000:18446744073709551616\\n");
    bad("PF450_DYN_SCRATCH_ADDR=0x10000000000000000\\n");
    bad("PF450_DYN_SCRATCH_ADDR=0x05000\\n");
    bad("PF450_DYN_SCRATCH_ADDR=0x500G\\n");
    bad("PF450_DYN_SCRATCH_ADDR=0x5000\\t");
    bad("PF450_DYN_SCRATCH_ADDR=0x5000\\nunknown\\n");
    bad("unknown\\nPF450_DYN_SCRATCH_ADDR=0x5000\\n");
    bad("PF450_DYN_DSO_MAP=0x1000;4096\\n");
    bad("PF450_DYN_SCRATCH_ADDR=0x5000\\npartial");
    bad("PF450_DYN_SCRATCH_ADDR=0x\\n");
    bad("PF450_DYN_SCRATCH_ADDR=0x5000");
    char embedded[]={'x',0,'\n'};char out[64];assert(!pf450_canonical_fixed_markers(embedded,sizeof embedded,out,sizeof out));
    assert(!pf450_canonical_fixed_markers("x\n",2,out,2));
    puts("PF450_EXACT_LEGACY_MARKERS_CANONICAL_ORIGINAL_PARSER_AND_BLIND_NEGATIVES_OK");
    return 0;
}
