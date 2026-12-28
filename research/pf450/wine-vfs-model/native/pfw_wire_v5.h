#ifndef PF450_WINE_VFS_WIRE_V5_H
#define PF450_WINE_VFS_WIRE_V5_H
#include "pfw_wire_v4.h"
#define PFW_PROTOCOL_V5 UINT16_C(5)
#define PFW_V5_CHANNEL 1u
#define PFW_V5_BACKLOG 5u
#define PFW_V5_CONTROLS 64u
#define PFW_V5_MSG_CTRUNC 8u
#define PFW_V5_MSG_CMSG_CLOEXEC UINT32_C(0x40000000)
#define PFW_V5_RECV_MAX 64u /* fixed host reference shapes; source Wine uses4/8 */
#define PFW_V5_CONTROL_MAX 256u
#define PFW_V5_CTRL_PLAN 48u
enum pfw_v5_kind{PFW_VUNBOUND_STREAM=12,PFW_VLISTENER=13,PFW_VSOCKET_PATH=14};
enum pfw_v5_op {
 PFW_V5_SOCKET_NEW=48, /* flags u32=0 -> H16 */
 PFW_V5_PASSCRED=49, /* H16,bool u32 */
 PFW_V5_BIND=50, /* H16, fixed channel u32 */
 PFW_V5_LISTEN=51, /* H16, backlog u32=5 */
 PFW_V5_CONNECT=52, /* H16, channel u32 */
 PFW_V5_ACCEPT=53, /* H16 -> new H16 */
 PFW_V5_SEND_RIGHT=54, /* stream H16, right H16, u32 length,data4/8 */
 PFW_V5_RECV_PREPARE=55, /* H16,count u32,cap u32,flags u32 -> plan48+bytes */
 PFW_V5_RECV_COMMIT=56, /* tx16 -> optional delivered virtual H16 */
 PFW_V5_RECV_ABORT=57 /* tx16 */
};
/* plan: tx16, data_len u32, returned_controllen u32, msg_flags u32,
 * cred_cmsg_len u32 (0 or16..28), right_cmsg_len u32 (0/20),
 * virtual ucred 12 (trusted synthetic role, zero if absent).
 * Client builds guest CMSG only after later verified guest fd reservation.
 * No host PID, kernel SCM_RIGHTS or arbitrary addr in protocol. */
bool pfw_session_create_v5(const struct pfw_verified_catalogue*,struct pfw_session**);
#endif
