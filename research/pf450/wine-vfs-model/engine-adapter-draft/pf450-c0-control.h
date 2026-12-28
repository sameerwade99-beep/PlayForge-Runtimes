#ifndef PF450_C0_CONTROL_H
#define PF450_C0_CONTROL_H
/* Trusted native supervisor/worker control only, distinct from virtual V6.
 * No direct guest opcode, host path, raw guest FD, host syscall number.
 * All integers LE, no wire struct casts. Source pipe header fixed 144 bytes:
 * magic8, role32, pack bytes32, V6 seq64, parent pid/uid/gid32, reserved32,
 * epoch16, three opaque stdio tokens16 each, exact server data dev/ino x2,
 * reserved8. Native data descriptors 5,6 are fixed server-only startup slots.
 * Control frame fixed 128 bytes: magic32, op32, seq64, epoch16, payload96.
 * No SCM_RIGHTS; every packet independently kernel credential checked.
 */
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#define C0_SOURCE_HEADER 144u
#define C0_CONTROL_BYTES 128u
#define C0_CONTROL_MAGIC UINT32_C(0x43304330)
#define C0_NATIVE_SOURCE 3
#define C0_NATIVE_CONTROL 4
#define C0_NATIVE_D0 5
#define C0_NATIVE_D1 6
#define C0_ROLE_WRAPPER 1u
#define C0_ROLE_WINESERVER 2u
#define C0_ROLE_PRELOADER 3u
#define C0_EXIT_FROZEN 73
#define C0_EXIT_HANDSHAKE 74
#define C0_EXIT_BLOCKED 75
enum c0_control_op{C0_READY=1,C0_MAP_PREPARE,C0_MAP_PROOF,C0_UNMAP_PROOF,C0_EXEC_REQUEST,C0_PROBE_RX,C0_HANDSHAKE_STOP};
enum c0_exec_attempt{C0_EXEC_I386_PRE=1,C0_EXEC_I386_WINE,C0_EXEC_X64_PRE};
/* Request payload shapes (all unused bytes zero):
 READY empty.
 MAP_PREPARE token16 @32, gen64 @48, section32 @56, prot32 @60,
 flags32 @64, len64 @68, offset64 @76.
 MAP_PROOF token16 @32, opaque lease16 @48, challenge16 @64,
 observed native address64 @80, len64 @88 (trusted worker observation only;
 supervisor never dereferences address, checks exact child's maps).
 UNMAP_PROOF lease16 @32, observed native address64 @48, len64 @56,
 section32 @64.
 PROBE_RX token16 @32,len64 @48,prot32 @56,flags32 @60,offset64 @64.
 EXEC_REQUEST attempt32 @32 (worker must validate exact bounded guest
 path/argv/env snapshot; no guest path sent to native supervisor).
 Reply status32 @32; MAP_PREPARE lease16 @36 challenge16 @52;
 EXEC_REQUEST success epoch16 @36, otherwise zero. READY/MAP_PROOF/
 UNMAP_PROOF replies only status. HANDSHAKE_STOP is supervisor-only
 terminal control (seq=0, epoch pinned), after genuine observed Wine reply.
 */
static inline uint16_t c0_u16(const uint8_t*p){return p[0]|(uint16_t)p[1]<<8;}
static inline uint32_t c0_u32(const uint8_t*p){return c0_u16(p)|(uint32_t)c0_u16(p+2)<<16;}
static inline uint64_t c0_u64(const uint8_t*p){return c0_u32(p)|(uint64_t)c0_u32(p+4)<<32;}
static inline void c0_p16(uint8_t*p,uint16_t v){p[0]=(uint8_t)v;p[1]=(uint8_t)(v>>8);}
static inline void c0_p32(uint8_t*p,uint32_t v){c0_p16(p,(uint16_t)v);c0_p16(p+2,(uint16_t)(v>>16));}
static inline void c0_p64(uint8_t*p,uint64_t v){c0_p32(p,(uint32_t)v);c0_p32(p+4,(uint32_t)(v>>32));}
static inline bool c0_zero(const uint8_t*p,size_t n){for(size_t i=0;i<n;i++)if(p[i])return false;return true;}
#endif
