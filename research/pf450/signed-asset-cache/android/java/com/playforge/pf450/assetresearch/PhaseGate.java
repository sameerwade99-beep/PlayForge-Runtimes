package com.playforge.pf450.assetresearch;
/* Pure fixed phase policy; JVM-tested independently and used by installed UI/service. */
final class PhaseGate {
    static boolean controls(int[] c){
        return c!=null&&c.length==2&&(c[0]==1||c[0]==13||c[0]==2)&&(c[1]==1||c[1]==13);
    }
    static boolean result(int phase,int[] r,int closed){
        if(phase<0||phase>5||r==null||r.length!=7||closed!=1||r[2]!=1||r[5]<=1||r[6]!=0)return false;
        int expected=phase==2?1:phase==3?2:phase==4?3:phase==5?4:0;
        boolean clean=phase<=2, maps=phase==1||phase>=3;
        if(r[0]!=expected||r[3]!=(clean?1:0)||r[4]!=(maps?1:0))return false;
        if(phase==0||phase==1)return r[1]==0;
        if(phase==2)return (r[1]&127)==11;
        return (r[1]&127)==9;
    }
    private PhaseGate(){}
}
