/* Restricted QEMU user research target: exactly one compile-time pinned
 * freestanding guest ELF from bounded verified data pipe. No source path,
 * native guest execution, memfd producer, arbitrary input or descriptor reopen. */
#include "qemu/osdep.h"
#include <dirent.h>
#include <sys/stat.h>
#include "pf450-asset-pins.h"
static bool pf450_asset_inventory(bool guest){
    DIR *d=opendir("/proc/self/fd");if(!d)return false;
    int own=dirfd(d),max=guest?3:2;unsigned seen=0;bool ok=true;
    struct dirent *e;errno=0;
    while((e=readdir(d))){
        if(!strcmp(e->d_name,".")||!strcmp(e->d_name,".."))continue;
        char *end;long n=strtol(e->d_name,&end,10);
        if(*end||n<0||n>INT_MAX){ok=false;break;}
        if(n==own)continue;
        if(n>max||(seen&(1u<<n))){ok=false;break;}
        seen|=1u<<n;
        struct stat st;if(fstat((int)n,&st)||!S_ISFIFO(st.st_mode)){ok=false;break;}
        if(n==3){int flags=fcntl(3,F_GETFL);if(flags<0||(flags&O_ACCMODE)!=O_RDONLY){ok=false;break;}}
        errno=0;
    }
    if(errno)ok=false;if(closedir(d))ok=false;
    return ok&&seen==((1u<<(max+1))-1);
}
static uint64_t pf450_le(const uint8_t *b,unsigned n){
    uint64_t v=0;for(unsigned i=0;i<n;i++)v|=(uint64_t)b[i]<<(8*i);return v;
}
static bool pf450_asset_elf(const uint8_t *b,size_t len){
    if(len<64||memcmp(b,"\177ELF\002\001\001",7)||pf450_le(b+16,2)!=2||
       pf450_le(b+18,2)!=62||pf450_le(b+20,4)!=1||pf450_le(b+48,4)!=0||
       pf450_le(b+52,2)!=64||pf450_le(b+54,2)!=56)return false;
    uint64_t phoff=pf450_le(b+32,8),entry=pf450_le(b+24,8),count=pf450_le(b+56,2);
    if(count==0||count>16||phoff>len||count>(len-phoff)/56)return false;
    bool entry_x=false;unsigned loads=0,stack=0;
    for(unsigned i=0;i<count;i++){
        const uint8_t *p=b+phoff+56*i;uint64_t type=pf450_le(p,4),flags=pf450_le(p+4,4);
        uint64_t off=pf450_le(p+8,8),va=pf450_le(p+16,8),fs=pf450_le(p+32,8),ms=pf450_le(p+40,8),align=pf450_le(p+48,8);
        if(type==2||type==3)return false; /* no dynamic/interpreter */
        if(type==1){
            loads++;
            if((flags&3)==3||off>len||fs>len-off||fs>ms||ms>UINT64_MAX-va||align<4096||(align&(align-1))||off%align!=va%align)return false;
            if((flags&1)&&entry>=va&&entry-va<fs)entry_x=true;
        }else if(type==0x6474e551){stack++;if(flags&1)return false;}
    }
    return loads>=2&&stack==1&&entry_x;
}
static void pf450_asset_die(const char *why){
    fprintf(stderr,"PF450_ASSET_DENY_%s errno=%d\n",why,errno);
    exit(64);
}
static uint8_t *pf450_asset_start(int argc,char **argv,char **envp){
    bool version=argc==2&&!strcmp(argv[1],"--version");
    bool positive=argc==2&&!strcmp(argv[1],"--pf450-asset-positive");
    bool nx=argc==2&&!strcmp(argv[1],"--pf450-asset-nx");
    if(!version&&!positive&&!nx)pf450_asset_die("ARGS");
    if(!envp||!envp[0]||strcmp(envp[0],"LC_ALL=C")||envp[1])pf450_asset_die("ENV");
    if(!pf450_asset_inventory(!version))pf450_asset_die("INVENTORY");
    if(version)return NULL;
    uint8_t *b=g_malloc(PF450_ASSET_SIZE);
    size_t done=0;
    while(done<PF450_ASSET_SIZE){
        ssize_t n=read(3,b+done,PF450_ASSET_SIZE-done);
        if(n<0&&errno==EINTR)continue;
        if(n<=0){close(3);pf450_asset_die("PIPE_TRUNCATED");}
        done+=n;
    }
    uint8_t extra;ssize_t n;do{n=read(3,&extra,1);}while(n<0&&errno==EINTR);
    if(n!=0){close(3);pf450_asset_die("PIPE_EXTRA_OR_ERROR");}
    if(close(3))pf450_asset_die("PIPE_CLOSE");
    GChecksum *sum=g_checksum_new(G_CHECKSUM_SHA256);
    if(!sum)pf450_asset_die("CHECKSUM_ALLOC");
    g_checksum_update(sum,b,PF450_ASSET_SIZE);
    bool match=!strcmp(g_checksum_get_string(sum),PF450_ASSET_SHA);
    g_checksum_free(sum);
    if(!match)pf450_asset_die("INPUT_HASH");
    if(!pf450_asset_elf(b,PF450_ASSET_SIZE))pf450_asset_die("ELF_METADATA");
    fprintf(stderr,"PF450_ASSET_FIXED_PIPE_SHA_ELF_OK SOURCE_PIPE_CLOSED_BEFORE_LOADER\n");
    return b;
}
