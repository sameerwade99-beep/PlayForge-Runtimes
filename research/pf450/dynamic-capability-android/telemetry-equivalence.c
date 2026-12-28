#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static char *maps_fixture;
static int maps_open_errno;
static FILE*fixture_fopen(const char *path,const char*mode){
    (void)path;(void)mode;
    if(maps_open_errno){errno=maps_open_errno;return NULL;}
    return fmemopen(maps_fixture,strlen(maps_fixture),"r");
}
#include "old-map.h"
#include "new-map.h"
struct identity{uint64_t dev,ino;mode_t type;};
struct child{pid_t pid;struct identity known[10];};
static bool equal(struct identity a,struct identity b){return a.dev==b.dev&&a.ino==b.ino&&a.type==b.type;}
struct mock_fd{int fd;struct identity id;const char*target;};
static struct mock_fd fds[32];static unsigned count,indexer;
static int open_errno,readlink_error_fd,stat_error_fd,close_errno,readdir_errno;
static DIR*fixture_opendir(const char*path){
    (void)path;indexer=0;if(open_errno){errno=open_errno;return NULL;}return (DIR*)(uintptr_t)1;
}
static struct dirent*fixture_readdir(DIR*d){
    (void)d;static struct dirent entry;if(indexer>=count){errno=readdir_errno;return NULL;}
    snprintf(entry.d_name,sizeof(entry.d_name),"%d",fds[indexer++].fd);return &entry;
}
static struct mock_fd*fixture_lookup(const char*path){int fd=atoi(strrchr(path,'/')+1);for(unsigned n=0;n<count;n++)if(fds[n].fd==fd)return &fds[n];abort();}
static ssize_t fixture_readlink(const char*path,char*target,size_t cap){
    struct mock_fd*x=fixture_lookup(path);if(x->fd==readlink_error_fd){errno=EACCES;return -1;}
    size_t n=strlen(x->target);if(n>cap)n=cap;memcpy(target,x->target,n);return (ssize_t)n;
}
static int fixture_stat(const char*path,struct stat*st){
    struct mock_fd*x=fixture_lookup(path);if(x->fd==stat_error_fd){errno=ENOENT;return -1;}
    memset(st,0,sizeof(*st));st->st_dev=x->id.dev;st->st_ino=x->id.ino;st->st_mode=x->id.type;return 0;
}
static int fixture_closedir(DIR*d){(void)d;if(close_errno){errno=close_errno;return -1;}return 0;}
#include "old-fd.h"
#include "new-fd.h"
static void map_case(char *fixture,int expected,int code){
    struct old_maps a={0};struct new_maps b={0};struct pf_gate g={0};maps_fixture=fixture;
    bool x=old_getmaps(1,&a),y=new_getmaps_detail(1,&b,&g);
    assert(x==y&&y==expected&&g.code==code);
    if(expected)assert(a.n==b.n);
}
static void rw_case(struct old_maps*a,struct new_maps*b,uint64_t addr,uint64_t len,uint64_t off,int expected,int code){
    struct pf_gate g={0};bool x=old_exact_rw(a,addr,len,off),y=new_exact_rw_detail(b,addr,len,off,&g,130);
    assert(x==y&&y==expected&&g.code==code);
}
static void fd_base(struct child*c,int role){
    count=0;open_errno=close_errno=readdir_errno=0;readlink_error_fd=stat_error_fd=-1;
    for(int fd=0;fd<10;fd++)c->known[fd]=(struct identity){1,(uint64_t)(100+fd),fd==5?S_IFCHR:S_IFIFO};
    for(int fd=0;fd<(role?6:10);fd++)if(fd!=3)fds[count++]=(struct mock_fd){fd,c->known[fd],"fixed"};
    if(role){fds[count++]=(struct mock_fd){6,c->known[6],"fixed"};fds[count++]=(struct mock_fd){7,c->known[8],"fixed"};}
}
static void fd_case(struct child*c,int role,int expected,int code,int error){
    struct pf_gate g={0};bool a=old_post_fds(c,role,c->known,S_IFCHR),b=new_post_fds(c,role,c->known,S_IFCHR,&g);
    assert(a==b&&b==expected&&g.code==code&&g.error==error);
}
int main(void){
    map_case("1000-2000 rw-s 00000000 00:01 1 /fixture\n",1,0);
    map_case("bad\n",0,112);
    map_case("1000-2000 rwxp 00000000 00:00 0\n",0,113);
    map_case("1000-2000 r--p 00000000 00:01 1 /base.apk\n",0,114);
    map_case("1000-2000 r--p 00000000 00:01 1 /fixed-pack.data\n",0,114);
    map_case("",0,117);
    maps_open_errno=EACCES;map_case("",0,110);maps_open_errno=0;
    char many[64000];many[0]=0;for(int i=0;i<513;i++)strcat(many,"1000-2000 r--p 00000000 00:00 0\n");map_case(many,0,111);
    maps_fixture="1000-2000 rw-s 00000000 00:01 1 /fixture\n3000-4000 rw-s 00001000 00:01 1 /fixture\n5000-6000 r-xs 00000000 00:01 2 /memfd:tcg-jit (deleted)\n7000-8000 rw-s 00000000 00:01 2 /memfd:tcg-jit (deleted)\n9000-a000 r--p 00000000 00:00 0 [anon:guest]\n";
    struct old_maps a={0};struct new_maps b={0};assert(old_getmaps(1,&a)&&new_getmaps(1,&b));
    rw_case(&a,&b,0x1000,4096,0,1,0);rw_case(&a,&b,0x3000,4096,4096,1,0);
    rw_case(&a,&b,1,4096,0,0,130);rw_case(&a,&b,0x1000,8192,0,0,131);
    rw_case(&a,&b,0x1000,4096,4096,0,132);rw_case(&a,&b,0x5000,4096,0,0,133);rw_case(&a,&b,0xb000,4096,0,0,134);
    assert(old_data_range(&a,0x9000,0x9fff)==new_data_range(&b,0x9000,0x9fff)&&new_data_range(&b,0x9000,0x9fff));
    assert(!old_data_range(&a,0x5000,0x5fff)&&!new_data_range(&b,0x5000,0x5fff));
    assert(old_split_wx(&a)&&new_split_wx(&b));a.rows[3].ino++;b.rows[3].ino++;assert(!old_split_wx(&a)&&!new_split_wx(&b));
    struct child c={.pid=1};
    fd_base(&c,0);fd_case(&c,0,1,0,0);fd_base(&c,1);fd_case(&c,1,1,0,0);
    fd_base(&c,0);open_errno=EACCES;fd_case(&c,0,0,150,EACCES);
    fd_base(&c,0);fds[count++]=(struct mock_fd){256,{1,999,S_IFIFO},"unknown"};fd_case(&c,0,0,151,0);
    fd_base(&c,0);readlink_error_fd=4;fd_case(&c,0,0,152,EACCES);
    fd_base(&c,0);stat_error_fd=4;fd_case(&c,0,0,153,ENOENT);
    fd_base(&c,0);fds[count++]=(struct mock_fd){3,c.known[3],"source"};fd_case(&c,0,0,154,0);
    fd_base(&c,0);fds[0].id.ino++;fd_case(&c,0,0,155,0);
    fd_base(&c,0);fds[4].id.type=S_IFREG;fd_case(&c,0,0,156,0);
    fd_base(&c,0);fds[count++]=(struct mock_fd){10,{1,999,S_IFSOCK},"unknown"};fd_case(&c,0,0,157,0);
    fd_base(&c,0);readdir_errno=EIO;fd_case(&c,0,0,158,EIO);
    fd_base(&c,0);close_errno=EIO;fd_case(&c,0,0,159,EIO);
    fd_base(&c,0);count--;fd_case(&c,0,0,160,0);
    fd_base(&c,1);count--;fd_case(&c,1,0,161,0);
    fd_base(&c,0);fds[count++]=(struct mock_fd){10,{1,999,S_IFIFO},"anon_inode:[eventfd]"};fds[count++]=(struct mock_fd){11,{1,998,S_IFIFO},"anon_inode:[eventpoll]"};fd_case(&c,0,1,0,0);
    fds[count++]=(struct mock_fd){12,{1,997,S_IFIFO},"anon_inode:[eventfd]"};fd_case(&c,0,0,157,0);
    struct pf_gate g={0};int calls=0;bool ok=GATE_CHECK(&g,(++calls,false),101)&&GATE_CHECK(&g,(++calls,true),102);assert(!ok&&calls==1&&g.code==101);
    puts("PF450_TELEMETRY_PAIRED_MAP_FD_EQUIVALENCE_AND_FIRST_FAILURE_NEGATIVES_OK");
    return 0;
}
