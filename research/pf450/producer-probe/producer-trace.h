#ifndef PF450_PRODUCER_TRACE_H
#define PF450_PRODUCER_TRACE_H
#include <stddef.h>
#include <stdint.h>
enum pf_stage {
    PF_NONE=0, PF_MEMFD_CREATE, PF_WRITE, PF_FCHMOD, PF_ADD_SEALS,
    PF_GET_SEALS_RW, PF_FSTAT_RW, PF_OPEN_RO, PF_GETFL_RO, PF_GET_SEALS_RO,
    PF_FSTAT_RO, PF_HASH_PREAD, PF_CLOSE_RW, PF_FSTAT_FINAL, PF_SEEK_FINAL,
    PF_CLOSE_RO, PF_INVARIANT
};
struct pf_observation {
    int kind, outcome, source_errno, first_stage, first_errno;
    long long first_rc;
    int last_stage;
    uint32_t attempted, completed;
    int rw_created, ro_created, rw_close_attempted, ro_close_attempted;
    int rw_close_rc, ro_close_rc, cleanup_verified;
};
struct pf_observation pf450_probe_fixed_data(int kind,const unsigned char *data,size_t size);
const char *pf450_stage_name(int stage);
#ifdef PF450_HOST_FAULT_TEST
void pf450_host_test_fault(int stage);
#endif
#endif
