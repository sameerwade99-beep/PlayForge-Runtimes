#ifndef PF450_WINE_VFS_WIRE_V3_H
#define PF450_WINE_VFS_WIRE_V3_H
#include "pfw_wire_v2.h"
#define PFW_PROTOCOL_V3 UINT16_C(3)
#define PFW_V3_NAME_MAX 255u
#define PFW_V3_STAT_BYTES 144u
#define PFW_V3_STATFS_BYTES 120u
#define PFW_V3_FS_TYPE UINT64_C(0x50465734) /* synthetic, not ext4 or host fs */
enum pfw_v3_op {
 PFW_V3_UMASK=31,       /* u32 mask -> old u32 */
 PFW_V3_OPEN_MODE=32,   /* H16 + flags u32 + requested u32 + path P -> H16 */
 PFW_V3_MKDIR_MODE=33,  /* H16 + mode u32 + path P */
 PFW_V3_CHMOD_MODE=34,  /* H16 + mode u32 + path P */
 PFW_V3_ACCESS=35,      /* H16 + mode u32 + flags u32 + path P */
 PFW_V3_GETXATTR=36,    /* H16 + count u32 + path P + attr P */
 PFW_V3_FGETXATTR=37,   /* H16 + count u32 + attr P */
 PFW_V3_FSTATFS=38,     /* H16 -> x86 statfs120 */
 PFW_V3_FSTAT_X86=39,   /* H16 -> x86 stat144 */
 PFW_V3_STATAT_X86=40   /* H16 + follow u8 + path P -> x86 stat144 */
};
/* Explicit trusted session creation only, fixed role0 Wine/role1 wineserver
 * signed source IDs, not caller-supplied path. Virtual proc self/exe readlink
 * only through old READLINKAT shape. No v3 operation exposed to guest. */
bool pfw_session_create_v3(const struct pfw_verified_catalogue*,struct pfw_session**);
#endif
