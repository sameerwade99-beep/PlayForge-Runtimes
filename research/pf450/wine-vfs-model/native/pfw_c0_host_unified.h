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
/* Additional trusted host supervisor-only path. Before startup bind exact two
 * fixed server descriptors. No wire/guest native FD access. Lease and
 * challenge passed only to trusted supervisor; worker proof must be verified
 * externally against exact pinned PID/maps/FDs before commit. */
bool pfw_c0_worker_bootstrap(struct pfw_session*,const struct pfw_authenticated_peer*,int out[2]);
int pfw_c0_worker_prepare(struct pfw_session*,const struct pfw_authenticated_peer*,const uint8_t h[16],uint64_t,unsigned,size_t,unsigned,unsigned,size_t,struct c0_lease*,uint8_t challenge[16]);
int pfw_c0_worker_commit(struct pfw_session*,const struct pfw_authenticated_peer*,const uint8_t h[16],const struct c0_lease*,const uint8_t challenge[16]);
int pfw_c0_worker_release(struct pfw_session*,const struct pfw_authenticated_peer*,struct c0_lease*,size_t,size_t);
/* Exact C0 role transition and immutable ELF data copy, trusted test only.
 * Freeze returns 0 only after exact exec snapshot and empty client ledger;
 * old peer becomes inactive. Resume after trusted PIDFD/EOF/replacement proof
 * given by supervisor, never a guest operation. No host exec target supplied. */
int pfw_c0_host_exec_request(struct pfw_session*,const struct pfw_authenticated_peer*,const char *path,const char *const argv[],size_t argc,const char *const env[],size_t envc,uint8_t epoch[16]);
bool pfw_c0_host_exec_resume(struct pfw_session*,const uint8_t epoch[16]);
bool pfw_c0_host_image_size(struct pfw_session*,const struct pfw_authenticated_peer*,unsigned id,size_t*out);
bool pfw_c0_host_image_copy(struct pfw_session*,const struct pfw_authenticated_peer*,unsigned id,uint8_t*out,size_t len);
/* C0 engine-side trusted bootstrap additions. No guest native descriptors.
 * Three exact virtual stdio tokens, role/frozen-epoch scoped. */
bool pfw_c0_engine_stdio(struct pfw_session*,const struct pfw_authenticated_peer*,uint8_t out[3][16]);
bool pfw_c0_engine_frozen_stdio(struct pfw_session*,const uint8_t epoch[16],uint8_t out[3][16]);
bool pfw_c0_engine_bootpack(struct pfw_session*,const struct pfw_authenticated_peer*,const uint8_t epoch[16],unsigned role,uint8_t*out,size_t len);
size_t pfw_c0_engine_log(struct pfw_session*,unsigned role,unsigned stream,uint8_t*out,size_t cap);
uint64_t pfw_c0_engine_peer_sequence(struct pfw_session*,const struct pfw_authenticated_peer*,const uint8_t epoch[16]);
int pfw_c0_engine_worker_commit(struct pfw_session*,const struct pfw_authenticated_peer*,const uint8_t h[16],const struct c0_lease*,const uint8_t challenge[16]);
bool pfw_c0_engine_observe(struct pfw_session*,const struct pfw_authenticated_peer*,const uint8_t token[16],unsigned*,uint64_t*,uint64_t*);
#endif
