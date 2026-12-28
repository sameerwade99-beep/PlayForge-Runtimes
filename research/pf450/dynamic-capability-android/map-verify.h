#ifndef PF450_DYNAMIC_MAP_VERIFY_H
#define PF450_DYNAMIC_MAP_VERIFY_H
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <inttypes.h>
#include <sys/types.h>
#ifndef CAP
#define CAP 65536
#endif
/* Read only own exact child maps; no paths or addresses exposed in report. */
struct row{uint64_t lo,hi,off,ino;unsigned maj,min;char perm[5];bool anon,jit;};
struct maps{struct row rows[512];size_t n;};
static bool getmaps(pid_t pid,struct maps*m){
    char p[64];snprintf(p,sizeof(p),"/proc/%ld/maps",(long)pid);FILE*f=fopen(p,"re");if(!f)return false;
    char*line=NULL;size_t cap=0,total=0;ssize_t n;bool ok=true;m->n=0;
    while((n=getline(&line,&cap,f))>=0){total+=(size_t)n;if(total>CAP||m->n>=512){ok=false;break;}struct row*r=&m->rows[m->n];int pos=0;
        if(sscanf(line,"%" SCNx64 "-%" SCNx64 " %4s %" SCNx64 " %x:%x %" SCNu64 "%n",&r->lo,&r->hi,r->perm,&r->off,&r->maj,&r->min,&r->ino,&pos)!=7||r->hi<=r->lo||strlen(r->perm)!=4||(r->perm[1]=='w'&&r->perm[2]=='x')){ok=false;break;}
        char*x=line+pos;while(*x==' '||*x=='\t')x++;r->anon=*x=='\n'||!*x||!strncmp(x,"[anon:",6);r->jit=!strcmp(x,"/memfd:tcg-jit (deleted)\n");
        if(strstr(x,"base.apk")||strstr(x,"fixed-pack.data")){ok=false;break;}m->n++;
    }
    if(ferror(f))ok=false;free(line);if(fclose(f))ok=false;return ok&&m->n;
}
static bool exact_rw(const struct maps*m,uint64_t addr,uint64_t len,uint64_t off){
    if(!addr||(addr&4095)||len>UINT64_MAX-addr)return false;bool found=false;for(size_t i=0;i<m->n;i++){const struct row*r=&m->rows[i];if(r->lo<addr+len&&r->hi>addr){if(found||r->lo!=addr||r->hi-addr!=len||r->off!=off||strcmp(r->perm,"rw-s"))return false;found=true;}}return found;
}
static bool data_range(const struct maps*m,uint64_t lo,uint64_t hi){
    if(hi<=lo)return false;while(lo<hi){const struct row*r=NULL;for(size_t i=0;i<m->n;i++)if(m->rows[i].lo<=lo&&lo<m->rows[i].hi){if(r)return false;r=&m->rows[i];}
        if(!r||r->perm[2]=='x'||!r->anon)return false;lo=r->hi<hi?r->hi:hi;}return true;
}
static bool split_wx(const struct maps*m){
    for(size_t i=0;i<m->n;i++)for(size_t j=0;j<m->n;j++){const struct row*a=&m->rows[i],*b=&m->rows[j];if(a->jit&&b->jit&&a->ino&&a->ino==b->ino&&a->maj==b->maj&&a->min==b->min&&a->perm[1]=='w'&&a->perm[2]!='x'&&b->perm[1]!='w'&&b->perm[2]=='x')return true;}return false;
}
#endif
