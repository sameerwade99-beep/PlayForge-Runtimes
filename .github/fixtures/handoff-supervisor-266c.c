/* Fixed diagnostic supervisor, no arbitrary arguments or full Wine initialization. */
#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <poll.h>
#include <fcntl.h>
#include <stdint.h>
#include <sys/syscall.h>
#include <signal.h>
#include <time.h>
#include <errno.h>
#include <limits.h>

/* Fixed Wine 11 protocol 930 init_first_thread transaction in a private child.
 * No Windows image, arbitrary request, or executable memory mapping. */
static int send_pipe_fd(int sock,int fd) {
    struct { uint32_t tid; int32_t fd; } data={0,fd};
    struct iovec vec={&data,sizeof(data)};
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } control;
    memset(&control,0,sizeof(control));
    struct msghdr msg={0};
    msg.msg_iov=&vec;
    msg.msg_iovlen=1;
    msg.msg_control=control.bytes;
    msg.msg_controllen=sizeof(control.bytes);
    struct cmsghdr *c=CMSG_FIRSTHDR(&msg);
    c->cmsg_level=SOL_SOCKET;
    c->cmsg_type=SCM_RIGHTS;
    c->cmsg_len=CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c),&fd,sizeof(fd));
    return sendmsg(sock,&msg,MSG_NOSIGNAL)==(ssize_t)sizeof(data);
}

static int read_exact(int fd,void *buf,size_t size) {
    unsigned char *p=buf;
    while(size) {
        struct pollfd poll_fd={fd,POLLIN,0};
        if(poll(&poll_fd,1,2000)<=0 || !(poll_fd.revents&POLLIN)) return 0;
        ssize_t n=read(fd,p,size);
        if(n<=0) return 0;
        p+=n; size-=(size_t)n;
    }
    return 1;
}

static int first_thread(int sock,int request_fd) {
    int reply[2]={-1,-1},wake[2]={-1,-1},ok=0;
    uint32_t req[16]={0},res[16]={0};
    uint16_t machines[16]={0};
    if(pipe2(reply,O_CLOEXEC) || pipe2(wake,O_CLOEXEC)) goto done;
    if(!send_pipe_fd(sock,reply[1]) || !send_pipe_fd(sock,wake[1])) goto done;
    puts("PF271A_REPLY_WAIT_PIPES_SENT");
    /* Wine 11 protocol: generic request 64 bytes, init_first_thread opcode 5. */
    req[0]=5;
    req[2]=sizeof(machines);
    req[3]=(uint32_t)getpid();
    req[4]=(uint32_t)syscall(SYS_gettid);
    req[5]=0;
    req[6]=(uint32_t)reply[1];
    req[7]=(uint32_t)wake[1];
    if(write(request_fd,req,sizeof(req))!=(ssize_t)sizeof(req)) goto done;
    puts("PF271A_INIT_FIRST_THREAD_SENT");
    if(!read_exact(reply[0],res,sizeof(res))) { puts("PF271A_REPLY_READ_FAILED"); goto done; }
    printf("PF271A_REPLY_STATUS=%08x PID=%u TID=%u DATA_BYTES=%u\n",res[0],res[2],res[3],res[1]);
    if(res[0] || !res[2] || !res[3] || !res[1] || res[1]>sizeof(machines) || res[1]%2) goto done;
    if(!read_exact(reply[0],machines,res[1])) goto done;
    for(size_t i=0;i<res[1]/2;i++) printf("PF271A_MACHINE=%04x\n",(unsigned)machines[i]);
    if(machines[0]!=0xaa64) goto done;
    puts("PF271A_ARM64_MACHINE_CONFIRMED");
    puts("PF271A_INIT_FIRST_THREAD_REPLY_OK");
    ok=1;
done:
    for(int i=0;i<2;i++) {
        if(reply[i]>=0) close(reply[i]);
        if(wake[i]>=0) close(wake[i]);
    }
    return ok;
}
static int protocol_greeting(const char *path,pid_t child) {
    char dir[4096];
    if(strlen(path)>=sizeof(dir)) return 0;
    strcpy(dir,path);
    char *slash=strrchr(dir,'/');
    if(!slash) return 0;
    *slash=0;
    int cwd=open(".",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if(cwd<0) return 0;
    int sock=-1,ok=0,received=0,request_fd=-1;
    if(chdir(dir)) goto done;
    struct sockaddr_un addr={0};
    addr.sun_family=AF_UNIX;
    strcpy(addr.sun_path,"socket");
    sock=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
    if(sock<0 || connect(sock,(struct sockaddr *)&addr,sizeof(addr))) { perror("PF270A_CONNECT"); goto done; }
    struct ucred cred;
    socklen_t len=sizeof(cred);
    if(getsockopt(sock,SOL_SOCKET,SO_PEERCRED,&cred,&len) || len!=sizeof(cred) ||
       cred.uid!=getuid() || cred.pid!=child) { puts("PF270A_PEER_MISMATCH"); goto done; }
    puts("PF270A_OWNED_SERVER_CONNECTED");
    struct pollfd pfd={sock,POLLIN,0};
    if(poll(&pfd,1,2500)<=0 || !(pfd.revents&POLLIN)) { puts("PF270A_GREETING_TIMEOUT"); goto done; }
    uint32_t version=0;
    struct iovec vec={&version,sizeof(version)};
    union { struct cmsghdr align; char bytes[CMSG_SPACE(8*sizeof(int))]; } control;
    memset(&control,0,sizeof(control));
    struct msghdr msg={0};
    msg.msg_iov=&vec;
    msg.msg_iovlen=1;
    msg.msg_control=control.bytes;
    msg.msg_controllen=sizeof(control.bytes);
    ssize_t n=recvmsg(sock,&msg,MSG_CMSG_CLOEXEC);
    if(n<0) { perror("PF270A_RECV"); goto done; }
    int valid=1;
    for(struct cmsghdr *c=CMSG_FIRSTHDR(&msg);c;c=CMSG_NXTHDR(&msg,c)) {
        if(c->cmsg_level!=SOL_SOCKET || c->cmsg_type!=SCM_RIGHTS) continue;
        if(c->cmsg_len<CMSG_LEN(0)) { valid=0; continue; }
        size_t bytes=c->cmsg_len-CMSG_LEN(0);
        if(bytes%sizeof(int)) valid=0;
        for(size_t i=0;i<bytes/sizeof(int);i++) {
            int fd;
            memcpy(&fd,(char *)CMSG_DATA(c)+i*sizeof(int),sizeof(fd));
            struct stat st;
            if(fstat(fd,&st) || !S_ISFIFO(st.st_mode) || (fcntl(fd,F_GETFL)&O_ACCMODE)!=O_WRONLY) valid=0;
            if(request_fd<0) request_fd=fd; else close(fd);
            received++;
        }
    }
    printf("PF270A_PROTOCOL_VERSION=%u EXPECTED=930\n",version);
    if(n==(ssize_t)sizeof(version) && !(msg.msg_flags&(MSG_CTRUNC|MSG_TRUNC)) && valid && received==1 && version==930) {
        puts("PF270A_REQUEST_PIPE_RECEIVED");
        puts("PF271A_GREETING_OK");
        ok=first_thread(sock,request_fd);
    } else puts("PF270A_GREETING_INVALID");
done:
    if(request_fd>=0) close(request_fd);
    if(sock>=0) close(sock);
    if(fchdir(cwd)) ok=0;
    close(cwd);
    return ok;
}

int main(int argc,char **argv) {
    setvbuf(stdout,NULL,_IONBF,0);
    if(argc!=2 || (strcmp(argv[1],"direct") && strcmp(argv[1],"handoff") && strcmp(argv[1],"ntdll") && strcmp(argv[1],"wine-version") && strcmp(argv[1],"wine-handoff") && strcmp(argv[1],"server-version") && strcmp(argv[1],"server-foreground") && strcmp(argv[1],"wine-map") && strcmp(argv[1],"wine-startup"))) return 2;
    char dir[4096], fixture[4096], pre[4096], probe[4096], loader[4096], server[4096], socket_path[4096], map_loader[4096];
    ssize_t n=readlink("/proc/self/exe",dir,sizeof(dir)-1);
    if(n<=0 || n>=(ssize_t)sizeof(dir)-1) return 3;
    dir[n]=0;
    char *slash=strrchr(dir,'/');
    if(!slash) return 3;
    *slash=0;
    if(snprintf(fixture,sizeof(fixture),"%s/libpf266b_fixture.so",dir)>=(int)sizeof(fixture) ||
       snprintf(pre,sizeof(pre),"%s/libpf266b_preloader.so",dir)>=(int)sizeof(pre)) return 3;
    if(snprintf(probe,sizeof(probe),"%s/libpf267a_probe.so",dir)>=(int)sizeof(probe)) return 3;
    int direct=!strcmp(argv[1],"direct"), ntdll=!strcmp(argv[1],"ntdll");
    if(snprintf(loader,sizeof(loader),"%s/libplayforge_wine260.so",dir)>=(int)sizeof(loader)) return 3;
    int version=!strcmp(argv[1],"wine-version"), wine_handoff=!strcmp(argv[1],"wine-handoff");
    int startup_mode=!strcmp(argv[1],"wine-startup");
    int map_mode=startup_mode || !strcmp(argv[1],"wine-map");
    int server_version=!strcmp(argv[1],"server-version"), server_foreground=map_mode || !strcmp(argv[1],"server-foreground");
    if(snprintf(map_loader,sizeof(map_loader),"%s/libpf273a_wine.so",dir)>=(int)sizeof(map_loader)) return 3;
    if(snprintf(server,sizeof(server),"%s/libplayforge_native_wineserver.so",dir)>=(int)sizeof(server)) return 3;
    if(server_foreground) {
        const char *prefix=getenv("WINEPREFIX");
        struct stat st;
        if(!prefix || prefix[0]!='/' || lstat(prefix,&st) || !S_ISDIR(st.st_mode) || st.st_uid!=getuid() || (st.st_mode&077)) {
            puts("PF269A_PRIVATE_PREFIX_INVALID"); return 3;
        }
        if(snprintf(socket_path,sizeof(socket_path),"%s/.wineserver/server-%llx-%llx/socket",prefix,(unsigned long long)st.st_dev,(unsigned long long)st.st_ino)>=(int)sizeof(socket_path)) return 3;
        if(!lstat(socket_path,&st) || errno!=ENOENT) return 3;
    }
    int expected=(version || wine_handoff || server_version || server_foreground)?0:direct?42:ntdll?44:43;
    printf("PF266C_CHILD_START=%s\n",argv[1]);
    pid_t pid=fork();
    if(pid<0) { perror("fork"); return 4; }
    if(!pid) {
        if(server_version || server_foreground) {
            puts("PF269A_SERVER_CHILD_START");
            if(server_version) execl(server,server,"--version",(char *)NULL);
            else execl(server,server,"-f","-p2","-d1",(char *)NULL);
        }
        else if(version || wine_handoff) {
            puts("PF268A_VERSION_CHILD_START");
            if(version) execl(loader,loader,"--version",(char *)NULL);
            else execl(pre,pre,loader,"--version",(char *)NULL);
        }
        else if(direct) execl(fixture,fixture,"direct",(char *)NULL);
        else if(ntdll) execl(probe,probe,(char *)NULL);
        else execl(pre,pre,fixture,"handoff",(char *)NULL);
        int e=errno;
        fprintf(stderr,"PF266C_EXEC_FAILED errno=%d %s\n",e,strerror(e));
        _exit(125);
    }
    int status=0, timed_out=0, socket_seen=0, observed_tick=-1, stop_requested=0, greeting_attempted=0, greeting_ok=0;
    const struct timespec tick={0,100000000};
    pid_t got=0;
    for(int i=0;i<120;i++) {
        if(server_foreground && !socket_seen) {
            struct stat st;
            if(!lstat(socket_path,&st) && S_ISSOCK(st.st_mode) && st.st_uid==getuid() && !(st.st_mode&077)) {
                socket_seen=1;
                observed_tick=i;
                puts("PF269A_SERVER_SOCKET_OBSERVED");
            }
        }
        got=waitpid(pid,&status,WNOHANG);
        if(got==pid) break;
        if(got<0 && errno!=EINTR) { perror("waitpid"); return 5; }
        if(server_foreground && got==0 && socket_seen && !greeting_attempted && i-observed_tick>=15) {
            greeting_attempted=1;
            pid_t client=fork();
            if(client==0) {
                if(map_mode) {
                    puts("PF273A_REAL_WINE_CHILD_START");
                    execl(map_loader,map_loader,startup_mode?"--pf289a-startup-check":"--pf273a-map-check",(char *)NULL);
                    perror("PF273A_EXEC_FAILED"); _exit(125);
                }
                signal(SIGPIPE,SIG_IGN);
                alarm(5);
                _exit(protocol_greeting(socket_path,pid)?0:1);
            }
            if(client>0) {
                int cs=0;
                pid_t reaped;
                if(map_mode) {
                    reaped=0;
                    for(int j=0;j<100;j++) {
                        reaped=waitpid(client,&cs,WNOHANG);
                        if(reaped==client || (reaped<0 && errno!=EINTR)) break;
                        nanosleep(&tick,NULL);
                    }
                    if(reaped!=client) {
                        puts("PF273A_WINE_CHILD_TIMEOUT");
                        kill(client,SIGKILL);
                        do { reaped=waitpid(client,&cs,0); } while(reaped<0 && errno==EINTR);
                    }
                    if(reaped==client && WIFSIGNALED(cs)) printf("PF273A_WINE_CHILD_SIGNAL=%d\n",WTERMSIG(cs));
                    if(reaped==client && WIFEXITED(cs)) printf("PF273A_WINE_CHILD_EXIT=%d\n",WEXITSTATUS(cs));
                } else do { reaped=waitpid(client,&cs,0); } while(reaped<0 && errno==EINTR);
                greeting_ok=reaped==client && WIFEXITED(cs) && WEXITSTATUS(cs)==0;
                if(map_mode) puts(greeting_ok?"PF273A_WINE_CHILD_EXIT_OK":"PF273A_WINE_CHILD_FAILED");
                else puts(greeting_ok?"PF271A_CLIENT_EXIT_OK":"PF271A_CLIENT_FAILED");
            }
        }
        if(server_foreground && got==0 && greeting_attempted && !stop_requested && (map_mode || i-observed_tick>=25)) {
            struct stat st;
            if(!lstat(socket_path,&st) && S_ISSOCK(st.st_mode) && st.st_uid==getuid() && !(st.st_mode&077)) {
                puts("PF269C_SERVER_STABLE");
                if(kill(pid,SIGTERM)==0) {
                    stop_requested=1;
                    puts("PF269C_SERVER_STOP_REQUESTED");
                } else perror("SIGTERM");
            }
        }
        nanosleep(&tick,NULL);
    }
    if(got!=pid) {
        timed_out=1;
        kill(pid,SIGKILL);
        do { got=waitpid(pid,&status,0); } while(got<0 && errno==EINTR);
        if(got!=pid) return 5;
    }
    printf("PF266C_TIMEOUT=%d\n",timed_out);
    if(WIFSIGNALED(status)) {
        printf("PF266C_SIGNAL=%d\n",WTERMSIG(status));
        return 6;
    }
    if(!WIFEXITED(status)) return 7;
    if(server_foreground) printf("PF269C_SERVER_EXIT=%d\n",WEXITSTATUS(status));
    else printf("PF266C_EXIT=%d EXPECTED=%d\n",WEXITSTATUS(status),expected);
    if(server_foreground) {
        struct stat st;
        int code=WEXITSTATUS(status);
        if(timed_out || !greeting_ok || !socket_seen || (code!=0 && !(stop_requested && code==1)) ||
           !lstat(socket_path,&st) || errno!=ENOENT) {
            puts("PF269A_SERVER_LIFECYCLE_PROOF_FAILED"); return 9;
        }
        printf("PF270A_SERVER_EXIT_AFTER_GREETING=%d\n",code);
        puts("PF269A_SERVER_SOCKET_CLEANED");
        puts("PF270A_SERVER_CLEAN_EXIT_OK");
        return 0;
    }
    return !timed_out && WEXITSTATUS(status)==(expected)?0:8;
}
