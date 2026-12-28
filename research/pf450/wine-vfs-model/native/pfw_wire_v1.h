#ifndef PF450_WINE_VFS_WIRE_H
#define PF450_WINE_VFS_WIRE_H
/*
 * Proposed native integration ABI -- design only, no process/syscall forwarding.
 * Wire bytes are little endian, decoded individually; never cast a guest or
 * transport buffer to a C struct. Supervisor authenticates peer out of band.
 * No HOST FD, PID, pathname, executable bytes, guest pointer or host syscall
 * number are accepted as a request parameter.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#define PFW_PROTOCOL_VERSION UINT16_C(1)
#define PFW_FRAME_MAGIC UINT32_C(0x50574634) /* fixed wire contract */
#define PFW_HEADER_BYTES 32u
#define PFW_IO_MAX 65536u
#define PFW_PATH_MAX 1024u
#define PFW_FRAME_MAX (PFW_HEADER_BYTES + PFW_IO_MAX + 128u)
#define PFW_PAGE_BYTES 4096u
#define PFW_CACHE_MAX (32u*1024u*1024u)
#define PFW_DIRTY_MAX (16u*1024u*1024u)
#define PFW_PREFIX_MAX (256u*1024u*1024u)
#define PFW_FILE_MAX (32u*1024u*1024u)
#define PFW_SECTION_MAX (2u*1024u*1024u)
#define PFW_SECTION_TOTAL_MAX (16u*1024u*1024u)
#define PFW_SECTION_COUNT_MAX 32u
#define PFW_NODES_MAX 512u
#define PFW_HANDLES_MAX 512u
#define PFW_TICKETS_MAX 64u
/* Byte offsets: magic u32, version u16, op u16, request u64,
 * payload u32, flags u32 (zero), reserved u64 (zero).
 * Peer/session identity is NOT caller-provided in the wire frame. */
enum pfw_header_offset {
    PFW_HDR_MAGIC=0, PFW_HDR_VERSION=4, PFW_HDR_OP=6, PFW_HDR_REQUEST=8,
    PFW_HDR_PAYLOAD=16, PFW_HDR_FLAGS=20, PFW_HDR_RESERVED=24
};
/* Wire operations are protocol IDs, NOT native Linux syscall numbers.
 * Only these are proposed for the first host VFS transport milestone.
 * No proc, exec, fork, clone, signal, socket, mmap or generic syscall opcode. */
enum pfw_op {
    PFW_OPENAT=1, PFW_CLOSE=2, PFW_DUP=3, PFW_READ=4, PFW_PREAD=5,
    PFW_WRITE=6, PFW_PWRITE=7, PFW_LSEEK=8, PFW_FSTAT=9, PFW_STATAT=10,
    PFW_READLINKAT=11, PFW_GETDENTS=12, PFW_MKDIRAT=13, PFW_UNLINKAT=14,
    PFW_RENAMEAT=15, PFW_FTRUNCATE=16, PFW_SECTION_NEW=17,
    PFW_TRANSFER_ISSUE=18, PFW_TRANSFER_RECEIVE=19
};
enum pfw_kind {
    PFW_RUNTIME=1, PFW_PREFIX=2, PFW_FIXED_PE=3, PFW_DIR=4,
    PFW_FIXED_SYMLINK=5, PFW_NX_SECTION=6, PFW_PINNED_SYSTEM_DATA=7,
    PFW_PINNED_GLIBC=8
};
/* Guest x86 open flags known from target UAPI. Don't use host O_*.
 * Unsupported bits failed closed, access mode=3 invalid. */
enum pfw_x86_open {
    PFW_O_RDONLY=0, PFW_O_WRONLY=1, PFW_O_RDWR=2, PFW_O_CREAT=0x40,
    PFW_O_EXCL=0x80, PFW_O_TRUNC=0x200, PFW_O_APPEND=0x400,
    PFW_O_LARGEFILE=0x8000, PFW_O_DIRECTORY=0x10000,
    PFW_O_NOFOLLOW=0x20000, PFW_O_CLOEXEC=0x80000
};
#define PFW_X86_OPEN_ALLOWED (3u|PFW_O_CREAT|PFW_O_EXCL|PFW_O_TRUNC|PFW_O_APPEND|PFW_O_LARGEFILE|PFW_O_DIRECTORY|PFW_O_NOFOLLOW|PFW_O_CLOEXEC)
/* Capability tokens are opaque in transport response; QEMU adapter owns virtual
 * x86 fd numbers and stores tokens privately. Never return an OS fd/handle.
 * Guest can only choose its own integer fd; it cannot construct a token. */
#define PFW_TOKEN_BYTES 16u
#define PFW_TICKET_BYTES 32u
#define PFW_NO_DIR_TOKEN_BYTES PFW_TOKEN_BYTES /* all zeros => explicit absolute only */
/* Response body: signed target x86 errno (0 success, positive error) u32,
 * data length u32, then opcode-specific data. Original request ID echoed
 * in frame header. errno is translated explicitly from virtual semantics;
 * no host errno, pointer, registered credential or path disclosure. */
#define PFW_RESPONSE_PREFIX 8u
/* Fixed metadata record, serialized in order: oid u64, logical size u64,
 * mtime_ns u64, guest permission bits u32, kind u16, nlink u16,
 * virtual uid/gid u32 each. Stable virtual st_dev constant in guest adapter.
 * Not a host struct stat and not the x86 stat wire representation. */
#define PFW_META_BYTES 40u
/* Provider is TRUSTED supervisor bootstrap, no guest or transport caller.
 * It accepts only already verified catalogue object IDs and bounded offsets.
 * Its implementation owns exact signed source capability; do not pass an
 * archive FD, OS directory or callback address into guest engine. */
struct pfw_verified_catalogue;
struct pfw_session;
struct pfw_authenticated_peer;
typedef bool (*pfw_verified_read)(void *trusted_state,uint64_t catalogue_id,
                                  uint64_t offset,uint8_t *out,size_t count);
/* Proposed contract only. Constructor rejects any catalogue not independently
 * verified and signed against trusted key/pins before creating session.
 * Provider serves only exact verified bytes; no arbitrary host callbacks. */
bool pfw_session_create(const struct pfw_verified_catalogue *catalogue,
                        pfw_verified_read provider,void *trusted_state,
                        struct pfw_session **out);
bool pfw_dispatch_frame(struct pfw_session *session,
                        const struct pfw_authenticated_peer *peer,
                        const uint8_t *request,size_t request_bytes,
                        uint8_t *response,size_t response_cap,size_t *response_bytes);
/* Trusted supervisor processes only fixed phase peers, no guest registration.
 * All outstanding tickets/handles/dirty pages revoked and zeroized on death. */
void pfw_peer_close(struct pfw_session *session,const struct pfw_authenticated_peer *peer);
void pfw_session_close(struct pfw_session *session);
_Static_assert(PFW_HEADER_BYTES==32u,"fixed wire header");
_Static_assert(PFW_X86_OPEN_ALLOWED==0xb86c3u,"x86 flags; not host flags");
#endif
