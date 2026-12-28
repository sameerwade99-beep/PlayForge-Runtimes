#ifndef PF450_C0_HOST_UNIFIED_H
#define PF450_C0_HOST_UNIFIED_H
#include "c0_section_provider.h"
#include "pfw_native_catalogue.h"
/* Host-only trusted in-process fixture API; no guest opcode or native FD export.
 * Caller must reap all workers before finish; this test has none. */
bool pfw_c0_host_session_create(const struct pfw_verified_catalogue*,struct pfw_session**);
bool pfw_c0_host_finish(struct pfw_session*);
int pfw_c0_host_probe(struct pfw_session*,const struct pfw_authenticated_peer*,const uint8_t h[16],size_t,unsigned,unsigned,size_t);
int pfw_c0_host_map(struct pfw_session*,const struct pfw_authenticated_peer*,const uint8_t h[16],uint64_t,unsigned,size_t,unsigned,unsigned,size_t,struct c0_lease*);
int pfw_c0_host_unmap(struct pfw_session*,const struct pfw_authenticated_peer*,struct c0_lease*,size_t,size_t);
bool pfw_c0_host_state(struct pfw_session*,size_t*,uint32_t*,bool retired[2]);
#endif
