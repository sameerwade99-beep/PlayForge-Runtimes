package com.playforge.pf450.dynamicresearch;
import android.app.Activity;
import android.content.*;
import android.os.*;
import android.os.Process;
import android.system.*;
import android.view.WindowManager;
import android.widget.*;
import java.io.*;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;

public final class MainActivity extends Activity {
    private final AtomicBoolean running=new AtomicBoolean(),stop=new AtomicBoolean();
    private final StringBuilder report=new StringBuilder();
    private final SecureRandom random=new SecureRandom();
    private TextView text;private Button start,halt;
    private volatile IBinder activeBinder;private volatile long activeToken;
    private static final byte[] SENTINEL="PF450_SYNTHETIC_PRIVATE_SENTINEL_V1".getBytes(java.nio.charset.StandardCharsets.US_ASCII);

    @Override public void onCreate(Bundle state){
        super.onCreate(state);getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        LinearLayout box=new LinearLayout(this);box.setOrientation(LinearLayout.VERTICAL);box.setPadding(24,24,24,24);
        TextView title=new TextView(this);title.setText("PF450 Dynamic Research — فحص بحثي مستقل\nلا يشغّل الألعاب أو Wine");title.setTextSize(22);box.addView(title);
        start=new Button(this);start.setText("بدء الفحص");box.addView(start);
        halt=new Button(this);halt.setText("إيقاف");halt.setEnabled(false);box.addView(halt);
        Button copy=new Button(this);copy.setText("نسخ التقرير");box.addView(copy);
        ScrollView scroll=new ScrollView(this);text=new TextView(this);text.setTextIsSelectable(true);scroll.addView(text);box.addView(scroll,new LinearLayout.LayoutParams(-1,0,1));setContentView(box);
        start.setOnClickListener(v->{if(running.compareAndSet(false,true)){stop.set(false);synchronized(report){report.setLength(0);}start.setEnabled(false);halt.setEnabled(true);new Thread(this::sequence,"PF450-parent").start();}});
        halt.setOnClickListener(v->cancel());
        copy.setOnClickListener(v->{String s;synchronized(report){s=report.toString();}((android.content.ClipboardManager)getSystemService(CLIPBOARD_SERVICE)).setPrimaryClip(ClipData.newPlainText("PF450 research",s));});
    }
    @Override public void onStop(){super.onStop();if(running.get())cancel();}
    private void log(String s){String view;synchronized(report){if(report.length()>50000)return;report.append(s).append('\n');view=report.toString();}runOnUiThread(()->text.setText(view));}
    private void cancel(){
        stop.set(true);IBinder b=activeBinder;long t=activeToken;
        if(b!=null&&t>0)new Thread(()->{try{Protocol.call(b,Protocol.SERVICE,Protocol.CANCEL,p->p.writeLong(t));}catch(Exception ignored){}},"PF450-cancel").start();
    }
    private void require(boolean ok,String why)throws IOException{if(!ok)throw new IOException(why);}
    private final class Binding implements ServiceConnection,AutoCloseable {
        final CountDownLatch ready=new CountDownLatch(1),dead=new CountDownLatch(1);
        volatile IBinder binder;boolean bound,closed;
        Binding(Class<?> type)throws Exception{
            bound=bindService(new Intent(MainActivity.this,type),this,Context.BIND_AUTO_CREATE);
            if(!bound||!ready.await(5,TimeUnit.SECONDS)||binder==null){close();throw new IOException("bind failed");}
        }
        @Override public void onServiceConnected(ComponentName n,IBinder b){
            synchronized(this){if(closed||binder!=null){dead.countDown();return;}binder=b;}
            ready.countDown();
        }
        @Override public void onServiceDisconnected(ComponentName n){dead.countDown();close();}
        @Override public void onBindingDied(ComponentName n){dead.countDown();close();}
        @Override public void onNullBinding(ComponentName n){ready.countDown();dead.countDown();close();}
        @Override public synchronized void close(){if(!closed){closed=true;if(bound){bound=false;try{unbindService(this);}catch(IllegalArgumentException ignored){}}}}
    }
    private static final class Event {
        final int type;int uid,owner,pid,pid2,closed,sourceErrno;String sourceStage;int[] values;ParcelFileDescriptor fd,fd2;
        Event(int type){this.type=type;}
    }
    private final class Callback extends Binder implements AutoCloseable {
        final long token;final int phase;final ArrayBlockingQueue<Event> queue=new ArrayBlockingQueue<>(4);
        int isolated=-1;boolean closed;
        Callback(long token,int phase){this.token=token;this.phase=phase;}
        @Override protected synchronized boolean onTransact(int code,Parcel data,Parcel reply,int flags)throws RemoteException{
            if(code==INTERFACE_TRANSACTION){reply.writeString(Protocol.CALLBACK);return true;}
            if(code<Protocol.STARTED||code>Protocol.RESULT)return super.onTransact(code,data,reply,flags);
            data.enforceInterface(Protocol.CALLBACK);
            Protocol.require(!closed&&data.readLong()==token);
            int caller=Binder.getCallingUid();Protocol.require(caller!=Process.myUid()&&Process.isIsolatedUid(caller));
            Event v=new Event(code);
            if(code==Protocol.STARTED){
                v.uid=data.readInt();v.owner=data.readInt();v.values=data.createIntArray();v.sourceStage=data.readString();v.sourceErrno=data.readInt();
                Protocol.require(v.sourceStage!=null&&v.sourceStage.matches("ISOLATION_BLOCKED|SIGNER|ASSET_OPEN|SLICE|SOURCE_READ|SOURCE_CLOSE|SIGNED_FIXED_PACK_CLOSED"));
                Protocol.require(isolated==-1&&v.uid==caller&&v.owner==Process.myUid()&&v.values!=null&&v.values.length==2);
                isolated=caller;
            }else{
                Protocol.require(isolated==caller);
                if(code==Protocol.PAUSED){v.pid=data.readInt();v.pid2=data.readInt();v.fd=data.readTypedObject(ParcelFileDescriptor.CREATOR);v.fd2=data.readTypedObject(ParcelFileDescriptor.CREATOR);}
                else{v.values=data.createIntArray();v.closed=data.readInt();}
            }
            boolean accepted=false;
            try{
                data.enforceNoDataAvail();
                if(code==Protocol.PAUSED)Protocol.require(v.pid>1&&v.pid2>1&&v.pid!=v.pid2&&(phase==Protocol.SERVICE_DEATH?v.fd!=null&&v.fd2!=null:v.fd==null&&v.fd2==null));
                if(code==Protocol.RESULT)Protocol.require(v.values!=null&&v.values.length==21);
                Protocol.require(queue.offer(v));accepted=true;reply.writeNoException();return true;
            }finally{if(!accepted){Protocol.close(v.fd);Protocol.close(v.fd2);}}
        }
        Event take(int type,int seconds)throws Exception{
            Event e=queue.poll(seconds,TimeUnit.SECONDS);
            if(e==null||e.type!=type){if(e!=null){Protocol.close(e.fd);Protocol.close(e.fd2);}throw new IOException("unexpected phase event "+type);}
            return e;
        }
        @Override public synchronized void close(){closed=true;Event e;while((e=queue.poll())!=null){Protocol.close(e.fd);Protocol.close(e.fd2);}}
    }
    private String name(int phase){return new String[]{"UNUSED","DYNAMIC_TYPED_IPC","GUEST_NX","CANCEL","BINDER_OWNER_DEATH","TIMEOUT","SERVICE_DEATH"}[phase];}
    private long token(){long t;do{t=random.nextLong()&Long.MAX_VALUE;}while(t==0);return t;}
    private void phase(Binding binding,int phase)throws Exception{
        require(!stop.get(),"user cancelled");
        long t=token();activeBinder=binding.binder;activeToken=t;
        Binding owner=null;Callback cb=new Callback(t,phase);ParcelFileDescriptor observed=null,observed2=null;
        boolean launched=false,finished=false;
        try{
            IBinder ownerToken;
            if(phase==Protocol.OWNER_DEATH){owner=new Binding(OwnerTokenService.class);ownerToken=owner.binder;}else ownerToken=new Binder();
            final IBinder token=ownerToken;
            Protocol.call(binding.binder,Protocol.SERVICE,Protocol.RUN,p->{p.writeLong(t);p.writeInt(phase);p.writeStrongBinder(token);p.writeStrongBinder(cb);});launched=true;
            Event begun=cb.take(Protocol.STARTED,10);
            boolean privateDenied=begun.values[0]==OsConstants.EACCES||begun.values[0]==OsConstants.EPERM||begun.values[0]==OsConstants.ENOENT;
            boolean networkDenied=begun.values[1]==OsConstants.EACCES||begun.values[1]==OsConstants.EPERM;
            log("PF450_ANDROID_ISOLATION phase="+name(phase)+" distinct_uid="+(begun.uid!=begun.owner)+" private_errno="+begun.values[0]+" socket_errno="+begun.values[1]);
            require(PhaseGate.controls(begun.values)&&privateDenied&&networkDenied,"isolated negative policy");
            log("PF450_DYN_ANDROID_SOURCE stage="+begun.sourceStage+" errno="+begun.sourceErrno);require("SIGNED_FIXED_PACK_CLOSED".equals(begun.sourceStage)&&begun.sourceErrno==0,"signed exact fixed pack gate");
            if(phase>=Protocol.CANCEL_PHASE){
                Event pause=cb.take(Protocol.PAUSED,32);observed=pause.fd;observed2=pause.fd2;
                if(phase==Protocol.CANCEL_PHASE)Protocol.call(binding.binder,Protocol.SERVICE,Protocol.CANCEL,p->p.writeLong(t));
                if(phase==Protocol.OWNER_DEATH){
                    try{Protocol.call(ownerToken,Protocol.TOKEN,Protocol.RUN,p->{});}catch(RemoteException expected){}
                    require(owner.dead.await(5,TimeUnit.SECONDS),"owner Binder death not observed");
                }
                if(phase==Protocol.SERVICE_DEATH){
                    require(observed!=null&&observed2!=null&&NativeBridge.pidfdState(observed.getFd(),pause.pid,0)==1&&NativeBridge.pidfdState(observed2.getFd(),pause.pid2,0)==1,"exact live child pidfd not confirmed");
                    try{Protocol.call(binding.binder,Protocol.SERVICE,Protocol.DIE,p->p.writeLong(t));}catch(RemoteException expected){}
                    require(binding.dead.await(5,TimeUnit.SECONDS),"isolated service death not observed");
                    require(NativeBridge.pidfdState(observed.getFd(),pause.pid,10000)==2&&NativeBridge.pidfdState(observed2.getFd(),pause.pid2,10000)==2,"exact child termination/reap unverified");
                    observed.close();observed=null;observed2.close();observed2=null;finished=true;
                    log("PF450_DYNAMIC_ANDROID_SERVICE_DEATH_TWO_EXACT_PIDFDS_REAPED");return;
                }
            }
            Event end=cb.take(Protocol.RESULT,35);int[] r=end.values;
            log("PF450_DYN_ANDROID_RESULT phase="+name(phase)+" outcome="+r[0]+" stage="+r[1]+" errno="+r[2]+" pids="+r[3]+","+r[4]+" statuses="+r[5]+","+r[6]+" reaped="+r[7]+","+r[8]+" eof="+r[9]+","+r[10]+" maps="+r[11]+","+r[12]+" closed="+r[13]+" control_closed="+end.closed);
            log("PF450_DYN_ANDROID_ALIAS alias="+r[14]+" child_rx="+r[15]+","+r[16]+" api_before="+r[17]+" api_after="+r[18]+" typed="+r[19]+" source_closed="+r[20]);
            require(PhaseGate.result(phase,r,end.closed),"platform capability gate");finished=true;
        }finally{
            if(launched&&!finished){try{Protocol.call(binding.binder,Protocol.SERVICE,Protocol.CANCEL,p->p.writeLong(t));}catch(Exception ignored){}}
            cb.close();Protocol.close(observed);Protocol.close(observed2);if(owner!=null)owner.close();activeBinder=null;activeToken=0;
        }
    }
    private boolean sentinelSame(File f,StructStat before)throws Exception{
        StructStat s=Os.lstat(f.getAbsolutePath());
        if(s.st_dev!=before.st_dev||s.st_ino!=before.st_ino||s.st_uid!=Process.myUid()||s.st_size!=SENTINEL.length||(s.st_mode&07777)!=0600)return false;
        try(FileInputStream in=new FileInputStream(f)){byte[] b=new byte[SENTINEL.length];int n=in.read(b);return n==b.length&&in.read()==-1&&MessageDigest.isEqual(b,SENTINEL);}
    }
    private void sequence(){
        log("PF450 DYNAMIC SDK36 — two fixed x86 images only; no Wine/PE/game/FPS");
        File sentinel=new File(getCacheDir(),"pf450-sentinel");StructStat initial=null,createdIdentity=null;boolean created=false,ok=false;
        try{
            require(getApplicationInfo().targetSdkVersion==36&&!Process.isIsolated(),"parent identity");android.app.ActivityManager.MemoryInfo mi=new android.app.ActivityManager.MemoryInfo();((android.app.ActivityManager)getSystemService(ACTIVITY_SERVICE)).getMemoryInfo(mi);require(!mi.lowMemory&&mi.availMem>=512L*1024*1024,"memory guard");require(((PowerManager)getSystemService(POWER_SERVICE)).getCurrentThermalStatus()<PowerManager.THERMAL_STATUS_SEVERE,"thermal guard");
            require(sentinel.createNewFile(),"sentinel exists; no overwrite");created=true;createdIdentity=Os.lstat(sentinel.getAbsolutePath());
            Os.chmod(sentinel.getAbsolutePath(),0600);
            try(FileOutputStream out=new FileOutputStream(sentinel)){out.write(SENTINEL);out.getFD().sync();}
            initial=Os.lstat(sentinel.getAbsolutePath());require(sentinelSame(sentinel,initial),"sentinel identity");
            try(Binding b=new Binding(ProbeService.class)){
                for(int i:new int[]{Protocol.POSITIVE,Protocol.NX,Protocol.CANCEL_PHASE,Protocol.OWNER_DEATH,Protocol.TIMEOUT,Protocol.SERVICE_DEATH}){phase(b,i);require(sentinelSame(sentinel,initial),"sentinel changed");}
            }
            ok=!stop.get();
        }catch(Exception|LinkageError e){log("PF450_ANDROID_INCOMPLETE "+e.getClass().getSimpleName()+": "+String.valueOf(e.getMessage()));}
        finally{
            boolean clean=false;
            if(created)try{StructStat now=Os.lstat(sentinel.getAbsolutePath());clean=createdIdentity!=null&&now.st_dev==createdIdentity.st_dev&&now.st_ino==createdIdentity.st_ino&&now.st_uid==Process.myUid()&&sentinel.delete()&&!sentinel.exists();}catch(Exception ignored){}
            log("PF450_ANDROID_PRIVATE_SENTINEL_CLEANUP="+clean);
            if(ok&&clean)log("PF450_DYNAMIC_ANDROID_FIXED_TWO_IMAGE_COMPLETE_NO_WINE_NO_PE_NO_FPS");
            else log("PF450_DYNAMIC_ANDROID_FIXED_TWO_IMAGE_BLOCKED_OR_CANCELLED");
            activeBinder=null;activeToken=0;running.set(false);runOnUiThread(()->{start.setEnabled(true);halt.setEnabled(false);});
        }
    }
}
