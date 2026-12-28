#include "platform.c"
static int ctl;
static bool test_obs(void *ctx,int a,pid_t p,int b,pid_t q){
    if(a<0||b<0||p<=1||q<=1||p==q)return false;
    struct pollfd f[2]={{a,POLLIN,0},{b,POLLIN,0}};if(poll(f,2,0)!=0)return false;
    int mode=*(int*)ctx;
    if(mode==2)return wr(ctl,"c",1);
    if(mode==3){cf(&ctl);return true;}
    return true;
}
int main(int argc,char **argv){
    if(argc!=2)return 64;
    int mode=atoi(argv[1]),c[2];if(pipe2(c,O_CLOEXEC))return 65;ctl=c[1];
    struct result r=platform_run(PF_HOST_NATIVE_DIR,c[0],mode!=0,mode==4?1200:5000,test_obs,&mode);
    cf(&ctl);cf(&c[0]);printf("HOST_RESULT outcome=%d stage=%d errno=%d pids=%d,%d status=%d,%d reap=%d,%d eof=%d,%d maps=%d,%d closed=%d\n",r.outcome,r.stage,r.error,r.pid[0],r.pid[1],r.status[0],r.status[1],r.reaped[0],r.reaped[1],r.eof[0],r.eof[1],r.maps[0],r.maps[1],r.closed);
    printf("HOST_SHARED type=%d size=%d protect_errno=%d rx_errno=%d\n",r.shm_type,r.shm_size,r.protect_error,r.rx_error);
    for(int i=0;i<2;i++)printf("HOST_FD role=%d magic=%d kind=%d fd=%d errno=%d flags=%d type=%d stat_errno=%d\n",i,r.tel[i].magic,r.tel[i].kind,r.tel[i].fd,r.tel[i].error,r.tel[i].flags,r.tel[i].type,r.tel[i].stat_error);
    printf("HOST_ALIAS alias=%d child_rx=%d,%d api_before=%d api_after=%d\n",r.alias,r.child_rx[0],r.child_rx[1],r.api_before,r.api_after);
    if(mode>=9&&mode<=12)return !(r.outcome==BLOCKED&&r.closed&&r.reaped[0]&&r.reaped[1]&&!r.alias&&!r.maps[0]&&!r.maps[1]);
    if(mode==7||mode==8){int kind=mode==7?1:2;return !(r.outcome==BLOCKED&&r.closed&&r.reaped[0]&&r.reaped[1]&&r.tel[0].magic==TEL_MAGIC&&r.tel[1].magic==TEL_MAGIC&&r.tel[0].kind==kind&&r.tel[1].kind==kind&&r.tel[0].fd==(mode==7?6:7)&&r.tel[1].fd==(mode==7?4:5));}
    if(mode==6)return !(r.outcome==6&&r.stage==ST_RX&&r.error==0&&r.pid[0]==-1&&r.pid[1]==-1&&r.closed);
    if(mode==5)return !(r.outcome==BLOCKED&&r.reaped[0]&&r.reaped[1]&&!r.maps[0]&&!r.maps[1]&&r.closed);
    return r.outcome==mode&&r.alias&&r.child_rx[0]>0&&r.child_rx[1]>0&&r.api_before==8192&&r.api_after==8192&&r.closed&&r.reaped[0]&&r.reaped[1]&&r.maps[0]&&r.maps[1]&&(mode==0?(r.status[0]==0&&r.status[1]==0&&r.eof[0]&&r.eof[1]):(r.status[0]==9&&r.status[1]==9&&!r.eof[0]&&!r.eof[1]))?0:1;
}
