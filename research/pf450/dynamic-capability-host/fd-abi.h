#ifndef PF450_FD_ABI_H
#define PF450_FD_ABI_H
#include <stdint.h>
/* Linux fd arguments are signed int, not raw ABI register-width longs. */
static inline int32_t pf450_fd_int(uint64_t raw){return (int32_t)(uint32_t)raw;}
#endif
