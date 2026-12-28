#ifndef PF450_HOST_TRANSPORT_H
#define PF450_HOST_TRANSPORT_H
/* Host research transport for precreated SOCK_SEQPACKET channels only.
 * No socket creation in request processing, no host fd export, no guest process. */
#include "pfw_wire_v1.h"
#include <sys/types.h>
enum pfw_transport_code{
 PFW_TRANSPORT_OK=0, PFW_TRANSPORT_PEER_LOST=1, PFW_TRANSPORT_CANCEL=2,
 PFW_TRANSPORT_TIMEOUT=3, PFW_TRANSPORT_FRAME=4, PFW_TRANSPORT_CREDENTIAL=5,
 PFW_TRANSPORT_ANCILLARY=6, PFW_TRANSPORT_OVERSIZE=7, PFW_TRANSPORT_IO=8
};
struct pfw_kernel_peer{pid_t pid;uid_t uid;gid_t gid;};
struct pfw_transport_result{
 enum pfw_transport_code code;
 unsigned role,requests[2],credentials[2],unexpected_fds,closed_fds;
};
struct pfw_channel{int fd;uint64_t dev,ino;bool prepared;struct pfw_kernel_peer expected;const struct pfw_authenticated_peer*peer;};
/* Trusted supervisor only, before spawn/send: pin exact unnamed socketpair endpoint. */
bool pfw_prepare_channel(int fd,struct pfw_channel *channel);
bool pfw_enable_credentials(int fd);
enum pfw_transport_code pfw_receive_packet(int fd,const struct pfw_kernel_peer *expected,uint8_t *buf,size_t capacity,size_t *len,unsigned *received,unsigned *closed);
bool pfw_send_packet(int fd,const uint8_t *buf,size_t bytes);
struct pfw_transport_result pfw_serve_fixed(struct pfw_session *session,const struct pfw_channel channels[2],
                                           int cancel_fd,unsigned max0,unsigned max1,int timeout_ms);
#endif
