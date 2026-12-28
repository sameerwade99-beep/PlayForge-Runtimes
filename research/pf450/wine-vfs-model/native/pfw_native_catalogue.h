#ifndef PF450_NATIVE_CATALOGUE_H
#define PF450_NATIVE_CATALOGUE_H
#include "pfw_wire_v1.h"
/* Trusted host fixture setup only; immutable buffers remain owned by caller,
 * never made available to guest or wire. Signature and all pack/member hashes
 * verified before publishing opaque catalogue. No filesystem operations. */
bool pfw_catalogue_verify(const uint8_t *cat,size_t cat_len,const uint8_t *sig,size_t sig_len,
                          const uint8_t pub[32],const uint8_t *pack,size_t pack_len,
                          struct pfw_verified_catalogue **out);
void pfw_catalogue_close(struct pfw_verified_catalogue *catalogue);
/* Trusted host harness only: no wire registration opcode. */
const struct pfw_authenticated_peer *pfw_test_peer(struct pfw_session *session,unsigned role);
#endif
