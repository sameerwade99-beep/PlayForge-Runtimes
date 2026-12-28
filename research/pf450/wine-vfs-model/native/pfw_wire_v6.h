#ifndef PF450_WINE_VFS_WIRE_V6_H
#define PF450_WINE_VFS_WIRE_V6_H
#include "pfw_wire_v5.h"
#define PFW_PROTOCOL_V6 UINT16_C(6)
#define PFW_V6_EPOLL_MAX 4u
#define PFW_V6_INTEREST_MAX 128u
#define PFW_V6_DEFERRED UINT32_C(65538) /* transport internal, no client response */
#define PFW_V6_WAIT_TIMEOUT UINT32_C(65539) /* internal lock waiter deadline */
enum pfw_v6_kind{PFW_VEPOLL=15};
enum pfw_v6_op {
 PFW_V6_SHUT_WR=58, /* stream H16, how u32=1 */
 PFW_V6_WRITEV=59, /* H16,nvec u16,lengths[n] u32,concatenated bytes */
 PFW_V6_POLL_ONE=60, /* H16, events u32 -> revents u32 */
 PFW_V6_EPOLL_NEW=61, /* size hint u32=128 -> H16 */
 PFW_V6_EPOLL_CTL=62, /* epoll H16,target H16,slot u32,ctl u32,events u32,data u64 */
 PFW_V6_EPOLL_NOW=63, /* H16,maxevents u32 -> count u32 + packed event12 */
 PFW_V6_LOCK_SET=64, /* H16,type u16=1,whence u16=0,start u64=0,len u64=1 */
 PFW_V6_WAIT_ARM=65, /* H16,kind u16,reserved u16,events u32,maxevents u32,sec u64,nsec u64 -> ticket16 */
 PFW_V6_WAIT_RESUME=66, /* ticket16, reply deferred when not ready */
 PFW_V6_WAIT_CANCEL=67 /* ticket16 before deferred resume */
};
enum pfw_v6_wait_kind{PFW_V6_WAIT_READY=1,PFW_V6_WAIT_EPOLL=2,PFW_V6_WAIT_LOCK=3};
#define PFW_V6_IN 1u
#define PFW_V6_OUT 4u
#define PFW_V6_ERR 8u
#define PFW_V6_HUP 16u
#define PFW_V6_NVAL 32u
/* Trusted supervisor only; never expose actual host time to guest.
 * Strictly nondecreasing monotonic ns, deadline query for control poll. */
bool pfw_session_create_v6(const struct pfw_verified_catalogue*,struct pfw_session**);
bool pfw_v6_advance_time(struct pfw_session*,uint64_t now);
bool pfw_v6_idle(const struct pfw_session*);
uint64_t pfw_v6_next_deadline(const struct pfw_session*);
bool pfw_v6_collect_ready(struct pfw_session*,const struct pfw_authenticated_peer*,uint8_t*,size_t,size_t*);
#endif
