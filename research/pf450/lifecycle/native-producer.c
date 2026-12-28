#define _GNU_SOURCE
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include "pf_sha256.h"
#include "pf450-fixed-pins.h"
#ifndef MFD_NOEXEC_SEAL
#define MFD_NOEXEC_SEAL 0x0008U
#endif
#ifndef F_SEAL_EXEC
#define F_SEAL_EXEC 0x0020
#endif
static const int required=F_SEAL_SEAL|F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_WRITE|F_SEAL_EXEC;
/* Only trusted application producer calls this. The isolated consumer has no
 * source path and never opens /proc/self/fd. The two fixed asset types are
 * compile-time pinned, not user-provided executable selectors. */
int pf450_make_fixed_data(int which,const unsigned char *bytes,size_t size){
    if(which!=0&&which!=1){errno=EINVAL;return -1;}
    if(!bytes||size!=(which?PF450_DATA_SIZE:PF450_GUEST_SIZE)){errno=EINVAL;return -1;}
    const char *want=which?PF450_DATA_SHA:PF450_GUEST_SHA;
    pf_sha s;pf_init(&s);pf_update(&s,bytes,size);char hash[65];pf_final(&s,hash);
    if(strcmp(hash,want)){errno=EINVAL;return -1;}
    int w=memfd_create(which?"pf450-fixture-data":"pf450-guest-data",MFD_CLOEXEC|MFD_ALLOW_SEALING|MFD_NOEXEC_SEAL);
    if(w<0)return -1;
    int ro=-1,keep=0;size_t off=0;
    while(off<size){ssize_t n=write(w,bytes+off,size-off);if(n<0&&errno==EINTR)continue;if(n<=0)goto fail;off+=(size_t)n;}
    if(fchmod(w,0400)||fcntl(w,F_ADD_SEALS,required))goto fail;
    struct stat a,b,c;
    int seals=fcntl(w,F_GET_SEALS);
    if(seals<0||(seals&required)!=required||fstat(w,&a)||!S_ISREG(a.st_mode)||(a.st_mode&07777)!=0400||a.st_size!=(off_t)size){errno=EPERM;goto fail;}
    char self[64];if(snprintf(self,sizeof(self),"/proc/self/fd/%d",w)>=(int)sizeof(self)){errno=EINVAL;goto fail;}
    ro=open(self,O_RDONLY|O_CLOEXEC);
    if(ro<0)goto fail;
    int flags=fcntl(ro,F_GETFL),ro_seals=fcntl(ro,F_GET_SEALS);
    if(flags<0||(flags&O_ACCMODE)!=O_RDONLY||ro_seals<0||ro_seals!=seals||(ro_seals&required)!=required||fstat(ro,&b)||
       a.st_dev!=b.st_dev||a.st_ino!=b.st_ino||a.st_mode!=b.st_mode||a.st_size!=b.st_size||pf_hash_fd(ro,size,hash)||strcmp(hash,want)){errno=EPERM;goto fail;}
    if(close(w)){w=-1;goto fail;}w=-1;
    if(fstat(ro,&c)||b.st_dev!=c.st_dev||b.st_ino!=c.st_ino||b.st_mode!=c.st_mode||b.st_size!=c.st_size||lseek(ro,0,SEEK_CUR)!=0){errno=EPERM;goto fail;}
    return ro;
fail:
    keep=errno;if(ro>=0)close(ro);if(w>=0)close(w);errno=keep?keep:EIO;return -1;
}
