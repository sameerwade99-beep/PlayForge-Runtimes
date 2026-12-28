#ifndef PF450_HOST_TRANSPORT_V6_H
#define PF450_HOST_TRANSPORT_V6_H
#include "pfw_host_transport.h"
#include "pfw_wire_v6.h"
/* Same authenticated fixed control channels, one outstanding deferred reply
 * per role. Poll only trusted control/cancel fds and monotonic deadlines. */
struct pfw_transport_result pfw_serve_v6(struct pfw_session*,const struct pfw_channel[2],int,unsigned,unsigned,int);
#endif
