package com.playforge.pf450.assetresearch;
final class NativeBridge {
    static { System.loadLibrary("playforge_pf450_jni"); }
    interface Observer { boolean observed(int borrowedPidfd,int childPid); }
    static native int readAsset(String source,int fd,long offset,long length,byte[] bytes);
    static native int[] controls(String sentinel);
    static native int[] run(String nativeDir,int mode,byte[] asset,int control,int timeout,Observer observer);
    static native int pidfdState(int fd,int expectedPid,int timeoutMs);
    private NativeBridge(){}
}
