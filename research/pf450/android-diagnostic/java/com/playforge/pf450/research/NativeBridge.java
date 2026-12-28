package com.playforge.pf450.research;
final class NativeBridge {
    static { System.loadLibrary("playforge_pf450_jni"); }
    interface Observer { boolean observed(int borrowedPidfd,int childPid); }
    static native int produce(int type,byte[] bytes);
    static native int[] controls(String sentinel);
    static native int[] run(String nativeDir,int mode,int guest,int data,int control,int timeout,Observer observer);
    static native int pidfdState(int fd,int expectedPid,int timeoutMs);
    private NativeBridge(){}
}
