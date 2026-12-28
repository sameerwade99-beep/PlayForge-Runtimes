package com.playforge.pf450.dynamicresearch;
import android.app.Service;
import android.content.Intent;
import android.os.*;
import android.os.Process;
import android.system.OsConstants;
import java.io.IOException;
import java.util.Arrays;
import android.content.pm.*;
import android.content.res.AssetFileDescriptor;
import java.security.MessageDigest;

public final class ProbeService extends Service {
    private final Object lock=new Object();
    private State active;
    private final java.util.HashSet<Long> consumed=new java.util.HashSet<>();
    private final class State {
        final long token;final int phase;final ParcelFileDescriptor controlRead;
        final IBinder owner,cb;ParcelFileDescriptor controlWrite;IBinder.DeathRecipient death;
        boolean paused,closeOk=true;
        State(long token,int phase,IBinder owner,IBinder cb,ParcelFileDescriptor[] pipe){
            this.token=token;this.phase=phase;this.owner=owner;this.cb=cb;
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
    private void start(long token,int phase,IBinder owner,IBinder cb)throws IOException,RemoteException{
        State s;
        synchronized(lock){
            Protocol.require(active==null&&token>0&&!consumed.contains(token)&&consumed.size()<7&&phase>=Protocol.POSITIVE&&phase<=Protocol.SERVICE_DEATH);
            Protocol.require(owner!=null&&cb!=null);
            ParcelFileDescriptor[] pipe=ParcelFileDescriptor.createPipe();
            s=new State(token,phase,owner,cb,pipe);active=s;consumed.add(token);
            s.death=()->endControl(s,false);
            try{s.owner.linkToDeath(s.death,0);}
            catch(RemoteException e){active=null;closeOne(pipe[0]);closeOne(pipe[1]);throw e;}
        }
        new Thread(()->work(s),"PF450-fixed-supervisor").start();
    }
    private boolean isolatedErr(int v){return v==OsConstants.EACCES||v==OsConstants.EPERM;}
    private void started(State s,int[] controls,String stage,int errno)throws RemoteException{
        Protocol.call(s.cb,Protocol.CALLBACK,Protocol.STARTED,p->{p.writeLong(s.token);p.writeInt(Process.myUid());p.writeInt(getApplicationInfo().uid);p.writeIntArray(controls);p.writeString(stage);p.writeInt(errno);});
    }
    private boolean observe(State s,int fd,int pid,int fd2,int pid2){
        if(s.phase==Protocol.POSITIVE||s.phase==Protocol.NX)return true;
        if(s.phase<Protocol.CANCEL_PHASE)return false;
        synchronized(lock){if(active!=s||s.paused)return false;s.paused=true;}
        ParcelFileDescriptor duplicate=null,duplicate2=null;
        try{
            if(s.phase==Protocol.SERVICE_DEATH){duplicate=ParcelFileDescriptor.fromFd(fd);duplicate2=ParcelFileDescriptor.fromFd(fd2);}
            final ParcelFileDescriptor send=duplicate,send2=duplicate2;
            Protocol.call(s.cb,Protocol.CALLBACK,Protocol.PAUSED,p->{p.writeLong(s.token);p.writeInt(pid);p.writeInt(pid2);p.writeTypedObject(send,0);p.writeTypedObject(send2,0);});
            return true;
        }catch(IOException|RemoteException|RuntimeException e){return false;}
        finally{synchronized(lock){boolean c1=closeOne(duplicate),c2=closeOne(duplicate2);if(!c1||!c2)s.closeOk=false;}}
    }
    private static final int ASSET_SIZE=278824;
    private static final String PKG="com.playforge.pf450.dynamicresearch";
    private static String hex(byte[] bytes){
        StringBuilder x=new StringBuilder();for(byte b:bytes)x.append(String.format(java.util.Locale.US,"%02x",b&255));return x.toString();
    }
    private static final class SourceRead {
        String stage="SIGNER";int errno=-1;byte[] data;
    }
    private SourceRead source(){
        SourceRead r=new SourceRead();byte[] b=null;
        try{
            ApplicationInfo ai=getApplicationInfo();
            PackageInfo pi=getPackageManager().getPackageInfo(PKG,PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES));
            SigningInfo signing=pi.signingInfo;
            if(!PKG.equals(getPackageName())||!PKG.equals(pi.packageName)||!Process.isIsolated()||ai.targetSdkVersion!=36||pi.applicationInfo==null||
               pi.applicationInfo.targetSdkVersion!=36||ai.uid!=pi.applicationInfo.uid||!ai.sourceDir.equals(pi.applicationInfo.sourceDir)||
               !ai.sourceDir.equals(ai.publicSourceDir)||ai.splitSourceDirs!=null||ai.splitPublicSourceDirs!=null||
               pi.applicationInfo.splitSourceDirs!=null||pi.applicationInfo.splitPublicSourceDirs!=null||
               signing==null||signing.hasMultipleSigners()||signing.getApkContentsSigners()==null||signing.getApkContentsSigners().length!=1||
               !hex(MessageDigest.getInstance("SHA-256").digest(signing.getApkContentsSigners()[0].toByteArray())).equals(SignerPin.SHA))return r;
            r.stage="ASSET_OPEN";b=new byte[ASSET_SIZE];
            try(AssetFileDescriptor f=getAssets().openFd("fixed-pack.data")){
                r.stage="SLICE";
                if(f.getDeclaredLength()!=ASSET_SIZE||f.getLength()!=ASSET_SIZE||f.getStartOffset()<=0)return r;
                r.stage="SOURCE_READ";
                int rc=NativeBridge.readAsset(ai.sourceDir,f.getParcelFileDescriptor().getFd(),f.getStartOffset(),f.getDeclaredLength(),b);
                if(rc!=0){r.errno=-rc;return r;}
                r.stage="SOURCE_CLOSE";
            }
            r.stage="SIGNED_FIXED_PACK_CLOSED";r.errno=0;r.data=b;b=null;return r;
        }catch(Exception|LinkageError e){return r;}
        finally{if(b!=null)Arrays.fill(b,(byte)0);}
    }
    private void work(State s){
        int[] result=new int[21];result[0]=5;result[3]=result[4]=result[5]=result[6]=-1;
        SourceRead read=null;
        try{
            String sentinel=getApplicationInfo().dataDir+"/cache/pf450-sentinel";
            int[] checks=NativeBridge.controls(sentinel);
            if(PhaseGate.controls(checks))read=source();
            started(s,checks,read==null?"ISOLATION_BLOCKED":read.stage,read==null?-1:read.errno);
            if(PhaseGate.controls(checks)&&read!=null&&read.data!=null){
                int mode=s.phase==Protocol.POSITIVE?0:s.phase==Protocol.NX?1:2;
                int timeout=s.phase==Protocol.TIMEOUT?16000:30000;
                result=NativeBridge.run(getApplicationInfo().nativeLibraryDir,mode,read.data,s.controlRead.getFd(),timeout,(fd,pid,fd2,pid2)->observe(s,fd,pid,fd2,pid2));
            }
        }catch(RemoteException|RuntimeException|LinkageError e){result=new int[21];result[0]=5;result[3]=result[4]=result[5]=result[6]=-1;}
        finally{
            if(read!=null&&read.data!=null)Arrays.fill(read.data,(byte)0);
            synchronized(lock){
                s.closeOk&=closeOne(s.controlWrite);s.controlWrite=null;
                s.closeOk&=closeOne(s.controlRead);
                try{s.owner.unlinkToDeath(s.death,0);}catch(RuntimeException ignored){}
                if(active==s)active=null;
            }
            final int[] send=result;
            try{Protocol.call(s.cb,Protocol.CALLBACK,Protocol.RESULT,p->{p.writeLong(s.token);p.writeIntArray(send);p.writeInt(s.closeOk?1:0);});}
            catch(RemoteException|RuntimeException ignored){}
            // A spawned child without exact reap is never a releasable service.
            if(send==null||send.length!=21||(send[3]>0&&send[7]!=1)||(send[4]>0&&send[8]!=1))Process.killProcess(Process.myPid());
        }
    }
    private final Binder binder=new Binder(){
        @Override protected boolean onTransact(int code,Parcel data,Parcel reply,int flags)throws RemoteException{
            if(code==INTERFACE_TRANSACTION){reply.writeString(Protocol.SERVICE);return true;}
            if(code<Protocol.RUN||code>Protocol.DIE)return super.onTransact(code,data,reply,flags);
            data.enforceInterface(Protocol.SERVICE);Protocol.require(allowed());
            long token=data.readLong();
            if(code==Protocol.RUN){
                int phase=data.readInt();
                try{
                    IBinder owner=data.readStrongBinder(),cb=data.readStrongBinder();data.enforceNoDataAvail();
                    start(token,phase,owner,cb);
                }catch(IOException e){throw new IllegalStateException("control pipe failed",e);}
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
