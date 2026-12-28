package com.playforge.pf450.research;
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
    private static final String GUEST_SHA="e3649073b017bb8d2f525417a55ee1b0882b9f1df0040732264142fc3d390485";
    private static final String DATA_SHA="a96347fefd2c52fb6a54bca5690018d87835382ce7c220a79c55e179976c792c";
    private static final byte[] SENTINEL="PF450_SYNTHETIC_PRIVATE_SENTINEL_V1".getBytes(java.nio.charset.StandardCharsets.US_ASCII);

    @Override public void onCreate(Bundle state){
        super.onCreate(state);getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        LinearLayout box=new LinearLayout(this);box.setOrientation(LinearLayout.VERTICAL);box.setPadding(24,24,24,24);
        TextView title=new TextView(this);title.setText("PF450 — فحص بحثي مستقل\nلا يشغّل الألعاب أو Wine");title.setTextSize(22);box.addView(title);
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
    private byte[] asset(String name,int size,String sha)throws Exception{
        try(InputStream in=getAssets().open(name);ByteArrayOutputStream out=new ByteArrayOutputStream(size)){
            byte[] b=new byte[4096];int n;while((n=in.read(b))!=-1){if(out.size()+n>size)throw new IOException("asset size");out.write(b,0,n);}
            byte[] data=out.toByteArray();require(data.length==size&&hex(MessageDigest.getInstance("SHA-256").digest(data)).equals(sha),"asset pin");
            return data;
        }
    }
    private static String hex(byte[] b){StringBuilder s=new StringBuilder();for(byte x:b)s.append(String.format(java.util.Locale.US,"%02x",x&255));return s.toString();}
    private ParcelFileDescriptor produce(int kind,byte[] bytes)throws IOException{
        int fd=NativeBridge.produce(kind,bytes);if(fd<0)throw new IOException("MEMFD_POLICY errno="+(-fd));
        return ParcelFileDescriptor.adoptFd(fd);
    }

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
        final int type;int uid,owner,pid,closed;int[] values;ParcelFileDescriptor fd;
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
                v.uid=data.readInt();v.owner=data.readInt();v.values=data.createIntArray();
                Protocol.require(isolated==-1&&v.uid==caller&&v.owner==Process.myUid()&&v.values!=null&&v.values.length==2);
                isolated=caller;
            }else{
                Protocol.require(isolated==caller);
                if(code==Protocol.PAUSED){v.pid=data.readInt();v.fd=data.readTypedObject(ParcelFileDescriptor.CREATOR);}
                else{v.values=data.createIntArray();v.closed=data.readInt();}
            }
            boolean accepted=false;
            try{
                data.enforceNoDataAvail();
                if(code==Protocol.PAUSED)Protocol.require(v.pid>1&&((phase==Protocol.SERVICE_DEATH)==(v.fd!=null)));
                if(code==Protocol.RESULT)Protocol.require(v.values!=null&&v.values.length==7);
                Protocol.require(queue.offer(v));accepted=true;reply.writeNoException();return true;
            }finally{if(!accepted)Protocol.close(v.fd);}
        }
        Event take(int type,int seconds)throws Exception{
            Event e=queue.poll(seconds,TimeUnit.SECONDS);
            if(e==null||e.type!=type){if(e!=null)Protocol.close(e.fd);throw new IOException("unexpected phase event "+type);}
            return e;
        }
        @Override public synchronized void close(){closed=true;Event e;while((e=queue.poll())!=null)Protocol.close(e.fd);}
    }
    private String name(int phase){return new String[]{"VERSION","RX_SMC","NX","CANCEL","BINDER_OWNER_DEATH","TIMEOUT","SERVICE_DEATH"}[phase];}
    private long token(){long t;do{t=random.nextLong()&Long.MAX_VALUE;}while(t==0);return t;}
    private void phase(Binding binding,int phase,byte[] guest,byte[] data)throws Exception{
        require(!stop.get(),"user cancelled");
        long t=token();activeBinder=binding.binder;activeToken=t;
        Binding owner=null;Callback cb=new Callback(t,phase);ParcelFileDescriptor g=null,d=null,observed=null;
        boolean launched=false,finished=false;
        try{
            IBinder ownerToken;
            if(phase==Protocol.OWNER_DEATH){owner=new Binding(OwnerTokenService.class);ownerToken=owner.binder;}else ownerToken=new Binder();
            if(phase!=Protocol.VERSION){g=produce(0,guest);d=produce(1,data);}
            final ParcelFileDescriptor gg=g,dd=d;final IBinder token=ownerToken;
            Protocol.call(binding.binder,Protocol.SERVICE,Protocol.RUN,p->{p.writeLong(t);p.writeInt(phase);p.writeTypedObject(gg,0);p.writeTypedObject(dd,0);p.writeStrongBinder(token);p.writeStrongBinder(cb);});launched=true;
            if(g!=null){g.close();g=null;}if(d!=null){d.close();d=null;}
            Event begun=cb.take(Protocol.STARTED,5);
            boolean privateDenied=begun.values[0]==OsConstants.EACCES||begun.values[0]==OsConstants.EPERM||begun.values[0]==OsConstants.ENOENT;
            boolean networkDenied=begun.values[1]==OsConstants.EACCES||begun.values[1]==OsConstants.EPERM;
            log("PF450_ANDROID_ISOLATION phase="+name(phase)+" distinct_uid="+(begun.uid!=begun.owner)+" private_errno="+begun.values[0]+" socket_errno="+begun.values[1]);
            require(PhaseGate.controls(begun.values)&&privateDenied&&networkDenied,"isolated negative policy");
            if(phase>=Protocol.CANCEL_PHASE){
                Event pause=cb.take(Protocol.PAUSED,12);observed=pause.fd;
                if(phase==Protocol.CANCEL_PHASE)Protocol.call(binding.binder,Protocol.SERVICE,Protocol.CANCEL,p->p.writeLong(t));
                if(phase==Protocol.OWNER_DEATH){
                    try{Protocol.call(ownerToken,Protocol.TOKEN,Protocol.RUN,p->{});}catch(RemoteException expected){}
                    require(owner.dead.await(5,TimeUnit.SECONDS),"owner Binder death not observed");
                }
                if(phase==Protocol.SERVICE_DEATH){
                    require(observed!=null&&NativeBridge.pidfdState(observed.getFd(),pause.pid,0)==1,"exact live child pidfd not confirmed");
                    try{Protocol.call(binding.binder,Protocol.SERVICE,Protocol.DIE,p->p.writeLong(t));}catch(RemoteException expected){}
                    require(binding.dead.await(5,TimeUnit.SECONDS),"isolated service death not observed");
                    require(NativeBridge.pidfdState(observed.getFd(),pause.pid,10000)==2,"exact child termination/reap unverified");
                    observed.close();observed=null;finished=true;
                    log("PF450_ANDROID_SERVICE_DEATH_EXACT_PIDFD_REAPED");return;
                }
            }
            Event end=cb.take(Protocol.RESULT,18);int[] r=end.values;
            int expected=phase==Protocol.NX?1:phase==Protocol.CANCEL_PHASE?2:phase==Protocol.OWNER_DEATH?3:phase==Protocol.TIMEOUT?4:0;
            boolean clean=phase<=Protocol.NX;
            require(PhaseGate.result(phase,r,end.closed)&&r[0]==expected&&r[3]==(clean?1:0),"phase gate "+name(phase)+" outcome="+r[0]+" status="+r[1]+" reaped="+r[2]+" eof="+r[3]+" maps="+r[4]+" errno="+r[6]);
            finished=true;
            log("PF450_ANDROID_PHASE_OK "+name(phase)+" outcome="+r[0]+" status="+r[1]+" reaped="+r[2]+" eof="+r[3]+" maps="+r[4]+" descriptors_closed="+end.closed);
        }finally{
            if(launched&&!finished){try{Protocol.call(binding.binder,Protocol.SERVICE,Protocol.CANCEL,p->p.writeLong(t));}catch(Exception ignored){}}
            cb.close();Protocol.close(g);Protocol.close(d);Protocol.close(observed);if(owner!=null)owner.close();activeBinder=null;activeToken=0;
        }
    }
    private boolean sentinelSame(File f,StructStat before)throws Exception{
        StructStat s=Os.lstat(f.getAbsolutePath());
        if(s.st_dev!=before.st_dev||s.st_ino!=before.st_ino||s.st_uid!=Process.myUid()||s.st_size!=SENTINEL.length||(s.st_mode&07777)!=0600)return false;
        try(FileInputStream in=new FileInputStream(f)){byte[] b=new byte[SENTINEL.length];int n=in.read(b);return n==b.length&&in.read()==-1&&MessageDigest.isEqual(b,SENTINEL);}
    }
    private void sequence(){
        log("PF450 SDK36 — fixed research only, no Wine/game/FPS certification");
        File sentinel=new File(getCacheDir(),"pf450-sentinel");StructStat initial=null,createdIdentity=null;boolean created=false,ok=false;
        try{
            require(getApplicationInfo().targetSdkVersion==36&&!Process.isIsolated(),"parent identity");
            require(sentinel.createNewFile(),"sentinel exists; no overwrite");created=true;createdIdentity=Os.lstat(sentinel.getAbsolutePath());
            Os.chmod(sentinel.getAbsolutePath(),0600);
            try(FileOutputStream out=new FileOutputStream(sentinel)){out.write(SENTINEL);out.getFD().sync();}
            initial=Os.lstat(sentinel.getAbsolutePath());require(sentinelSame(sentinel,initial),"sentinel identity");
            byte[] guest=asset("guest.data",9392,GUEST_SHA),data=asset("fixture.data",4096,DATA_SHA);
            try(Binding b=new Binding(ProbeService.class)){
                for(int i=0;i<=Protocol.SERVICE_DEATH;i++){phase(b,i,guest,data);require(sentinelSame(sentinel,initial),"sentinel changed");}
            }
            ok=!stop.get();
        }catch(Exception|LinkageError e){log("PF450_ANDROID_INCOMPLETE "+e.getClass().getSimpleName()+": "+String.valueOf(e.getMessage()));}
        finally{
            boolean clean=false;
            if(created)try{StructStat now=Os.lstat(sentinel.getAbsolutePath());clean=createdIdentity!=null&&now.st_dev==createdIdentity.st_dev&&now.st_ino==createdIdentity.st_ino&&now.st_uid==Process.myUid()&&sentinel.delete()&&!sentinel.exists();}catch(Exception ignored){}
            log("PF450_ANDROID_PRIVATE_SENTINEL_CLEANUP="+clean);
            if(ok&&clean)log("PF450_ANDROID_RESTRICTED_FIXED_RESEARCH_COMPLETE_NO_WINE_NO_GAME_NO_FPS");
            else log("PF450_ANDROID_RESTRICTED_FIXED_RESEARCH_BLOCKED_OR_CANCELLED");
            activeBinder=null;activeToken=0;running.set(false);runOnUiThread(()->{start.setEnabled(true);halt.setEnabled(false);});
        }
    }
}
