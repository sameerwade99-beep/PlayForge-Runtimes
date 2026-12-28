package com.playforge.pf450.research;
import android.app.Service;
import android.content.Intent;
import android.os.*;
import android.os.Process;
import android.system.OsConstants;
import java.io.IOException;

public final class ProbeService extends Service {
    private final Object lock=new Object();
    private State active;
    private final java.util.HashSet<Long> consumed=new java.util.HashSet<>();
    private final class State {
        final long token;final int phase;final ParcelFileDescriptor guest,data,controlRead;
        final IBinder owner,cb;ParcelFileDescriptor controlWrite;IBinder.DeathRecipient death;
        boolean paused,closeOk=true;
        State(long token,int phase,ParcelFileDescriptor guest,ParcelFileDescriptor data,IBinder owner,IBinder cb,ParcelFileDescriptor[] pipe){
            this.token=token;this.phase=phase;this.guest=guest;this.data=data;this.owner=owner;this.cb=cb;
            controlRead=pipe[0];controlWrite=pipe[1];
        }
    }
    private boolean closeOne(ParcelFileDescriptor p){
        if(p==null)return true;try{p.close();return true;}catch(IOException e){return false;}
    }
    private boolean allowed(){int owner=getApplicationInfo().uid;return Process.isIsolated()&&Process.myUid()!=owner&&Binder.getCallingUid()==owner;}
    private void endControl(State s,boolean cancel){
        synchronized(lock){
            if(active!=s||s.controlWrite==null)return;
            ParcelFileDescriptor p=s.controlWrite;s.controlWrite=null;
            if(cancel){
                try(ParcelFileDescriptor.AutoCloseOutputStream out=new ParcelFileDescriptor.AutoCloseOutputStream(p)){out.write('c');out.flush();}
                catch(IOException e){s.closeOk=false;}
            }else s.closeOk&=closeOne(p);
        }
    }
    private void start(long token,int phase,ParcelFileDescriptor g,ParcelFileDescriptor d,IBinder owner,IBinder cb)throws IOException,RemoteException{
        State s;
        synchronized(lock){
            Protocol.require(active==null&&token>0&&!consumed.contains(token)&&consumed.size()<7&&phase>=Protocol.VERSION&&phase<=Protocol.SERVICE_DEATH);
            Protocol.require(owner!=null&&cb!=null&&((phase==Protocol.VERSION&&g==null&&d==null)||(phase!=Protocol.VERSION&&g!=null&&d!=null)));
            ParcelFileDescriptor[] pipe=ParcelFileDescriptor.createPipe();
            s=new State(token,phase,g,d,owner,cb,pipe);active=s;consumed.add(token);
            s.death=()->endControl(s,false);
            try{s.owner.linkToDeath(s.death,0);}
            catch(RemoteException e){active=null;closeOne(pipe[0]);closeOne(pipe[1]);throw e;}
        }
        new Thread(()->work(s),"PF450-fixed-supervisor").start();
    }
    private boolean isolatedErr(int v){return v==OsConstants.EACCES||v==OsConstants.EPERM;}
    private void started(State s,int[] controls)throws RemoteException{
        Protocol.call(s.cb,Protocol.CALLBACK,Protocol.STARTED,p->{p.writeLong(s.token);p.writeInt(Process.myUid());p.writeInt(getApplicationInfo().uid);p.writeIntArray(controls);});
    }
    private boolean observe(State s,int fd,int pid){
        if(s.phase==Protocol.POSITIVE)return true;
        if(s.phase<Protocol.CANCEL_PHASE)return false;
        synchronized(lock){if(active!=s||s.paused)return false;s.paused=true;}
        ParcelFileDescriptor duplicate=null;
        try{
            if(s.phase==Protocol.SERVICE_DEATH)duplicate=ParcelFileDescriptor.fromFd(fd);
            final ParcelFileDescriptor send=duplicate;
            Protocol.call(s.cb,Protocol.CALLBACK,Protocol.PAUSED,p->{p.writeLong(s.token);p.writeInt(pid);p.writeTypedObject(send,0);});
            return true;
        }catch(IOException|RemoteException|RuntimeException e){return false;}
        finally{synchronized(lock){if(!closeOne(duplicate))s.closeOk=false;}}
    }
    private void work(State s){
        int[] result={5,-1,0,0,0,-1,0};
        try{
            String sentinel=getApplicationInfo().dataDir+"/cache/pf450-sentinel";
            int[] checks=NativeBridge.controls(sentinel);
            started(s,checks);
            if(checks!=null&&checks.length==2&&(isolatedErr(checks[0])||checks[0]==OsConstants.ENOENT)&&isolatedErr(checks[1])){
                int mode=s.phase<Protocol.CANCEL_PHASE?s.phase:3;
                int timeout=s.phase==Protocol.TIMEOUT?3500:(s.phase>=Protocol.CANCEL_PHASE?10000:15000);
                result=NativeBridge.run(getApplicationInfo().nativeLibraryDir,mode,s.guest==null?-1:s.guest.getFd(),
                    s.data==null?-1:s.data.getFd(),s.controlRead.getFd(),timeout,(fd,pid)->observe(s,fd,pid));
            }
        }catch(RemoteException|RuntimeException|LinkageError e){result=new int[]{5,-1,0,0,0,-1,0};}
        finally{
            synchronized(lock){
                s.closeOk&=closeOne(s.controlWrite);s.controlWrite=null;
                s.closeOk&=closeOne(s.controlRead);s.closeOk&=closeOne(s.guest);s.closeOk&=closeOne(s.data);
                try{s.owner.unlinkToDeath(s.death,0);}catch(RuntimeException ignored){}
                if(active==s)active=null;
            }
            final int[] send=result;
            try{Protocol.call(s.cb,Protocol.CALLBACK,Protocol.RESULT,p->{p.writeLong(s.token);p.writeIntArray(send);p.writeInt(s.closeOk?1:0);});}
            catch(RemoteException|RuntimeException ignored){}
            // A spawned child without exact reap is never a releasable service.
            if(send==null||send.length!=7||(send[5]>0&&send[2]!=1))Process.killProcess(Process.myPid());
        }
    }
    private final Binder binder=new Binder(){
        @Override protected boolean onTransact(int code,Parcel data,Parcel reply,int flags)throws RemoteException{
            if(code==INTERFACE_TRANSACTION){reply.writeString(Protocol.SERVICE);return true;}
            if(code<Protocol.RUN||code>Protocol.DIE)return super.onTransact(code,data,reply,flags);
            data.enforceInterface(Protocol.SERVICE);Protocol.require(allowed());
            long token=data.readLong();
            if(code==Protocol.RUN){
                int phase=data.readInt();ParcelFileDescriptor g=null,d=null;boolean accepted=false;
                try{
                    g=data.readTypedObject(ParcelFileDescriptor.CREATOR);d=data.readTypedObject(ParcelFileDescriptor.CREATOR);
                    IBinder owner=data.readStrongBinder(),cb=data.readStrongBinder();data.enforceNoDataAvail();
                    start(token,phase,g,d,owner,cb);accepted=true;
                }catch(IOException e){throw new IllegalStateException("control pipe failed",e);}
                finally{if(!accepted){closeOne(g);closeOne(d);}}
            }else{
                data.enforceNoDataAvail();State s;
                synchronized(lock){s=active;Protocol.require(s!=null&&s.token==token);}
                if(code==Protocol.CANCEL)endControl(s,true);
                else{
                    synchronized(lock){Protocol.require(s.phase==Protocol.SERVICE_DEATH&&s.paused);}
                    new Handler(Looper.getMainLooper()).post(()->Process.killProcess(Process.myPid()));
                }
            }
            reply.writeNoException();return true;
        }
    };
    @Override public IBinder onBind(Intent ignored){return binder;}
    @Override public boolean onUnbind(Intent ignored){State s;synchronized(lock){s=active;}if(s!=null)endControl(s,true);return false;}
    @Override public void onDestroy(){State s;synchronized(lock){s=active;}if(s!=null)endControl(s,true);super.onDestroy();}
}
