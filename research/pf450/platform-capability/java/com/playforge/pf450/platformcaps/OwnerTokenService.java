package com.playforge.pf450.platformtelemetry;
import android.app.Service;
import android.content.Intent;
import android.os.*;
import android.os.Process;
public final class OwnerTokenService extends Service {
    private final Binder token=new Binder(){
        @Override protected boolean onTransact(int code,Parcel data,Parcel reply,int flags)throws RemoteException{
            if(code==INTERFACE_TRANSACTION){reply.writeString(Protocol.TOKEN);return true;}
            if(code!=Protocol.RUN)return super.onTransact(code,data,reply,flags);
            data.enforceInterface(Protocol.TOKEN);data.enforceNoDataAvail();
            Protocol.require(Binder.getCallingUid()==getApplicationInfo().uid&&!Process.isIsolated());
            reply.writeNoException();
            new Handler(Looper.getMainLooper()).post(()->Process.killProcess(Process.myPid()));
            return true;
        }
    };
    @Override public IBinder onBind(Intent ignored){return token;}
}
