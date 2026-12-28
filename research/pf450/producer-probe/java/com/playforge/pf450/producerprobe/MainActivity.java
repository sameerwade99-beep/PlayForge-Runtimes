package com.playforge.pf450.producerprobe;
import android.app.Activity;
import android.content.*;
import android.os.Bundle;
import android.os.Process;
import android.widget.*;
import java.io.*;
import java.security.MessageDigest;
import java.util.concurrent.atomic.AtomicBoolean;

public final class MainActivity extends Activity {
    static {System.loadLibrary("pf450_producer_probe");}
    private static native String[] runProbe(int kind,byte[] bytes);
    private final AtomicBoolean running=new AtomicBoolean(),stop=new AtomicBoolean();
    private final StringBuilder report=new StringBuilder();
    private TextView output;private Button start;
    private static final String[] names={"guest.data","fixture.data"};
    private static final int[] sizes={9392,4096};
    private static final String[] hashes={"e3649073b017bb8d2f525417a55ee1b0882b9f1df0040732264142fc3d390485","a96347fefd2c52fb6a54bca5690018d87835382ce7c220a79c55e179976c792c"};
    @Override public void onCreate(Bundle state){
        super.onCreate(state);
        LinearLayout box=new LinearLayout(this);box.setOrientation(LinearLayout.VERTICAL);box.setPadding(24,24,24,24);
        TextView title=new TextView(this);title.setText("PF450 — تشخيص ملف الذاكرة فقط\nلا محرك، لا Wine، لا تشغيل ملفات");title.setTextSize(22);box.addView(title);
        start=new Button(this);start.setText("بدء التشخيص");box.addView(start);
        Button copy=new Button(this);copy.setText("نسخ التقرير");box.addView(copy);
        ScrollView scroll=new ScrollView(this);output=new TextView(this);output.setTextIsSelectable(true);scroll.addView(output);box.addView(scroll,new LinearLayout.LayoutParams(-1,0,1));setContentView(box);
        start.setOnClickListener(v->{if(running.compareAndSet(false,true)){stop.set(false);synchronized(report){report.setLength(0);}start.setEnabled(false);new Thread(this::probe,"PF450-inert-producer").start();}});
        copy.setOnClickListener(v->{String s;synchronized(report){s=report.toString();}((android.content.ClipboardManager)getSystemService(CLIPBOARD_SERVICE)).setPrimaryClip(ClipData.newPlainText("PF450 producer probe",s));});
    }
    @Override public void onStop(){super.onStop();stop.set(true);}
    private void log(String s){String view;synchronized(report){report.append(s).append('\n');view=report.toString();}runOnUiThread(()->output.setText(view));}
    private byte[] asset(int kind)throws Exception{
        try(InputStream in=getAssets().open(names[kind]);ByteArrayOutputStream out=new ByteArrayOutputStream(sizes[kind])){
            byte[] b=new byte[4096];int n;while((n=in.read(b))!=-1){if(out.size()+n>sizes[kind])throw new IOException("asset size");out.write(b,0,n);}
            byte[] v=out.toByteArray();StringBuilder h=new StringBuilder();
            for(byte q:MessageDigest.getInstance("SHA-256").digest(v))h.append(String.format(java.util.Locale.US,"%02x",q&255));
            if(v.length!=sizes[kind]||!h.toString().equals(hashes[kind]))throw new IOException("asset identity");
            return v;
        }
    }
    private void probe(){
        log("PF450_PRODUCER_POLICY_RESEARCH_ONLY targetSdk="+getApplicationInfo().targetSdkVersion+" distinct_package=true isolated=false no_payload_mmap=true no_guest_exec=true no_qemu=true no_binder_transfer=true");
        boolean ok=false;
        try{
            if(getApplicationInfo().targetSdkVersion!=36||Process.isIsolated())throw new IOException("producer identity");
            for(int kind=0;kind<2;kind++){
                if(stop.get())throw new IOException("cancelled");
                String[] result=runProbe(kind,asset(kind));
                if(result==null||result.length!=2||result[1]==null||(!"OK".equals(result[0])&&!"BLOCKED".equals(result[0])))throw new IOException("native report");
                log(result[1]);
                if("BLOCKED".equals(result[0])){log("PF450_PRODUCER_STOPPED_AT_FIRST_DENIAL_NO_FALLBACK");return;}
            }
            ok=!stop.get();
            if(ok)log("PF450_PRODUCER_BOTH_FIXED_DATA_CASES_OK_NO_EXECUTION");
        }catch(Exception|LinkageError e){log("PF450_PRODUCER_INCOMPLETE "+e.getClass().getSimpleName()+": "+String.valueOf(e.getMessage()));}
        finally{if(!ok)log("PF450_PRODUCER_BLOCKED_OR_CANCELLED_NO_FALLBACK");running.set(false);runOnUiThread(()->start.setEnabled(true));}
    }
}
