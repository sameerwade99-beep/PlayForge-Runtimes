package com.playforge.pf450.platformtelemetry;
import android.os.*;
final class Protocol {
    static final String SERVICE="com.playforge.pf450.platformtelemetry.PROBE";
    static final String CALLBACK="com.playforge.pf450.platformtelemetry.RESULT";
    static final String TOKEN="com.playforge.pf450.platformtelemetry.TOKEN";
    static final int RUN=IBinder.FIRST_CALL_TRANSACTION, CANCEL=RUN+1, DIE=RUN+2;
    static final int STARTED=RUN, PAUSED=RUN+1, RESULT=RUN+2;
    static final int VERSION=0, POSITIVE=1, NX=2, CANCEL_PHASE=3, OWNER_DEATH=4, TIMEOUT=5, SERVICE_DEATH=6;
    interface Writer{void write(Parcel p);}
    static void call(IBinder b,String descriptor,int op,Writer writer)throws RemoteException{
        Parcel data=Parcel.obtain(),reply=Parcel.obtain();
        try{data.writeInterfaceToken(descriptor);writer.write(data);
            if(!b.transact(op,data,reply,0))throw new RemoteException("transaction refused");
            reply.readException();
        }finally{reply.recycle();data.recycle();}
    }
    static void close(ParcelFileDescriptor fd){if(fd!=null)try{fd.close();}catch(java.io.IOException ignored){}}
    static void require(boolean value){if(!value)throw new SecurityException("PF450 invariant");}
    private Protocol(){}
}
