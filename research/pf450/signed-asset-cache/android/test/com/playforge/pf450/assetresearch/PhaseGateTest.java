package com.playforge.pf450.assetresearch;
public final class PhaseGateTest {
    static int checks;
    static void verify(boolean value){if(!value)throw new AssertionError("case "+checks);checks++;}
    public static void main(String[] a){
        verify(PhaseGate.controls(new int[]{13,13}));
        verify(PhaseGate.controls(new int[]{1,1}));
        verify(PhaseGate.controls(new int[]{2,13}));
        verify(!PhaseGate.controls(new int[]{0,13}));
        verify(!PhaseGate.controls(new int[]{13,0}));
        verify(!PhaseGate.controls(new int[]{13,2}));
        verify(!PhaseGate.controls(null));
        verify(!PhaseGate.controls(new int[]{13}));
        for(int phase=0;phase<6;phase++){
            int[] r={phase<=1?0:phase-1,phase<=1?0:phase==2?139:9,1,phase<=2?1:0,phase==1||phase>=3?1:0,1234,0};
            verify(PhaseGate.result(phase,r,1));
            verify(!PhaseGate.result(phase,r,0));
            for(int i=0;i<7;i++){
                int[] bad=r.clone();bad[i]=i==5?-1:i==1?256:99;
                verify(!PhaseGate.result(phase,bad,1));
            }
        }
        verify(!PhaseGate.result(6,new int[7],1));
        verify(!PhaseGate.result(-1,new int[7],1));
        verify(!PhaseGate.result(0,null,1));
        verify(!PhaseGate.result(0,new int[6],1));
        System.out.println("PF450_PHASE_GATE_JVM_TESTS_OK count="+checks);
    }
}
