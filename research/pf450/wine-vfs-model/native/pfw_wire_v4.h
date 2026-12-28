#ifndef PF450_WINE_VFS_WIRE_V4_H
#define PF450_WINE_VFS_WIRE_V4_H
#include "pfw_wire_v3.h"
#define PFW_PROTOCOL_V4 UINT16_C(4)
#define PFW_V4_PIPE_MAX 256u
#define PFW_V4_STREAM_MAX 32u
#define PFW_V4_QUEUE_BYTES 65536u
#define PFW_V4_QUEUE_TOTAL (16u*1024u*1024u)
#define PFW_V4_PIPE_BUF 4096u
#define PFW_V4_BULK_MAX (1024u*1024u)
#define PFW_V4_WOULD_BLOCK UINT32_C(65537) /* internal, not guest errno */
enum pfw_v4_kind {PFW_VPIPE_READ=9,PFW_VPIPE_WRITE=10,PFW_VSTREAM_ENDPOINT=11};
enum pfw_v4_op {
 PFW_V4_PIPE_NEW=41, /* target flags u32 -> read H16, write H16 */
 PFW_V4_STREAM_PAIR=42, /* target flags u32 -> endpoints H16,H16 */
 PFW_V4_READ_PREPARE=43, /* H16 + count u32 -> tx16 + u32 bytes + bytes */
 PFW_V4_READ_COMMIT=44, /* tx16 */
 PFW_V4_READ_ABORT=45,  /* tx16 */
 PFW_V4_BULK_PREPARE=46, /* H16 + mode u8 (0 sequential/1 positional) + offset u64 + count u32 -> tx16 + total u32 */
 PFW_V4_BULK_CHUNK=47 /* tx16 + offset u32 + count u32 -> bytes (strict sequential retrieval) */
};
/* Existing PFW_WRITE for typed endpoints only; READ must use transaction.
 * No guest sockets/ancillary/poll/epoll/scheduler/pipe creation on host.
 * Internal WOULD_BLOCK is not an emulated errno, actual scheduler later. */
bool pfw_session_create_v4(const struct pfw_verified_catalogue*,struct pfw_session**);
#endif
