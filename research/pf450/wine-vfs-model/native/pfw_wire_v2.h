#ifndef PF450_WINE_VFS_WIRE_V2_H
#define PF450_WINE_VFS_WIRE_V2_H
#include "pfw_wire_v1.h"
/* New fixed two-peer host-only session. Explicit trusted v2 constructor only; legacy constructor still rejects v2 frames.
 * v1 byte framing and operations stay unchanged. V2 uses old op IDs for
 * supported regular ops but FORBIDS old count-based GETDENTS. Existing
 * OPENAT body uses target NONBLOCK additionally; no new creation modes. */
#define PFW_PROTOCOL_V2 UINT16_C(2)
#define PFW_V2_O_NONBLOCK UINT32_C(0x800)
#define PFW_V2_BUSY UINT32_C(65536) /* broker-only, never return as x86 errno */
#define PFW_V2_SNAPSHOT_MAX 15u
#define PFW_V2_DENTS_DATA_MAX (PFW_IO_MAX-20u)
enum pfw_v2_op {
 PFW_V2_DENTS_PREPARE=20, /* H16 + u32 budget -> tx16 + u32 bytes + dirent64 */
 PFW_V2_DENTS_COMMIT=21,  /* tx16 -> empty */
 PFW_V2_DENTS_ABORT=22,   /* tx16 -> empty */
 PFW_V2_CWD_GET=23,       /* empty -> canonical virtual NUL string */
 PFW_V2_CWD_SET_PATH=24,  /* dir H16 + u16 len + path -> empty */
 PFW_V2_CWD_SET_FD=25,    /* dir H16 -> empty */
 PFW_V2_GET_FD_FLAGS=26,  /* H16 -> u32 FD_CLOEXEC or 0 */
 PFW_V2_SET_FD_FLAGS=27,  /* H16+u32 0/1 -> empty */
 PFW_V2_GET_STATUS=28,    /* H16 -> access + append/nonblock + immutable x86 largefile/directory/nofollow bits */
 PFW_V2_SET_STATUS=29,    /* H16+u32: known access/static bits ignored, allowed mutable status bits */
 PFW_V2_DUP_REPLACE=30    /* source H16 + existing target H16 -> new H16; atomic */
};
/* CWD marker all-FF bytes is reserved in v2, only as a dir token for relative
 * paths. Zero token still means absolute only. No token is a host fd. */
bool pfw_session_create_v2(const struct pfw_verified_catalogue*,struct pfw_session**);
#endif
