#ifndef PF450_C0_SECTION_PROVIDER_H
#define PF450_C0_SECTION_PROVIDER_H
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
/* Host-only fixed source lifecycle proof. Native members are trusted fixture
 * state, not guest wire fields or a production VFS integration. */
#define C0_D0 4096u
#define C0_D1 1327104u
#define C0_TOTAL (C0_D0+C0_D1)
#define C0_QUOTA (C0_TOTAL+4u)
#define C0_ROLE_SERVER 1u
#define C0_OPEN 0xc2u /* x86 O_RDWR|O_CREAT|O_EXCL */
#define C0_PRIVATE 2u
#define C0_SHARED 1u
#define C0_R 1u
#define C0_W 2u
#define C0_X 4u
#define C0_SERVER_DIR "/runtime/prefix/.wineserver/server-50465732-1e"
#define C0_CONFIG_DIR "/runtime/prefix"
struct c0_provider;
struct c0_handle {uint64_t node,gen;uint8_t token[16];};
struct c0_lease {uint64_t node,gen;uint8_t token[16];unsigned section;size_t length;void *trusted_view;};
/* No host path arguments, resource provider is exact fixed test. */
int c0_create(struct c0_provider **out);
int c0_destroy(struct c0_provider **p);
int c0_open(struct c0_provider*,unsigned role,const char *path,unsigned flags,unsigned mode,uint64_t node,uint64_t gen,struct c0_handle*);
int c0_dup(struct c0_provider*,unsigned role,const struct c0_handle*,struct c0_handle*);
int c0_pwrite_zero(struct c0_provider*,unsigned role,const struct c0_handle*,size_t off,const uint8_t*,size_t len);
int c0_truncate(struct c0_provider*,unsigned role,const struct c0_handle*,size_t size);
int c0_unlink(struct c0_provider*,unsigned role,const char *path,uint64_t node,uint64_t gen);
int c0_close(struct c0_provider*,unsigned role,struct c0_handle*);
int c0_probe_rx(struct c0_provider*,unsigned role,const struct c0_handle*,size_t length,unsigned prot,unsigned flags,size_t offset);
int c0_map(struct c0_provider*,unsigned role,const struct c0_handle*,uint64_t gen,unsigned section,int trusted_fd,size_t length,unsigned prot,unsigned flags,size_t offset,struct c0_lease*);
int c0_unmap(struct c0_provider*,unsigned role,struct c0_lease*,size_t length,size_t offset);
int c0_io(struct c0_provider*,unsigned role,const struct c0_handle*,size_t off,uint8_t *data,size_t len,bool write);
size_t c0_logical(const struct c0_provider*);
/* Test's trusted launcher prebind. Never expose these to guest. */
int c0_pinned_fd(const struct c0_provider*,unsigned section);
bool c0_retired_zero(const struct c0_provider*,unsigned section);
#endif
