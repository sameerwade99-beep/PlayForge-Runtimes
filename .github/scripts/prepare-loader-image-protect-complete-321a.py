#!/usr/bin/env python3
"""Finish the twelve-section kernel32 writable pass, preserving the original protection ledger."""
from pathlib import Path
import sys
root=Path(sys.argv[1])
p=root/"dlls/ntdll/unix/signal_arm64.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
one("static unsigned int pf320a_count,pf320a_total;",r'''static unsigned int pf320a_count,pf320a_total,pf321a_count;
static ULONG pf321a_old[12];
static ULONG_PTR pf321a_begin[12],pf321a_end[12];''')
# Record the first five sections without changing their checked native calls.
one("    if(nt.FileHeader.NumberOfSections>32) _exit(1);",r'''    if(nt.FileHeader.NumberOfSections!=12) _exit(1);
    pf321a_old[0]=old;
    pf321a_begin[0]=begin;
    pf321a_end[0]=end;''')
one("    pf320a_count++;",r'''    if(index>=12 || begin<pf321a_end[index-1]) _exit(1);
    pf321a_old[index]=old;
    pf321a_begin[index]=begin;
    pf321a_end[index]=end;
    pf320a_count++;''')
start=s.index("static NTSTATUS pf320a_protect_next(")
end=s.index("static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(",start)
fn=s[start:end]
def change(a,b):
    global fn
    assert fn.count(a)==1,(a,fn.count(a))
    fn=fn.replace(a,b)
fn=fn.replace("pf320a_protect_next","pf321a_protect_remaining").replace("PF320A_","PF321A_").replace("PF320A rejected","PF321A rejected").replace("PF320A unexpected","PF321A unexpected")
change("index=pf320a_count+1;","index=pf320a_count+pf321a_count+1;")
change("index>4 || index>=pf320a_total ||","pf320a_count!=4 || pf320a_total!=12 || index<5 || index>=12 ||")
change("    rounded_size=end-begin;","    if(begin<pf321a_end[index-1]) _exit(1);\n    rounded_size=end-begin;")
change("    pf320a_count++;\n    pf292a_armed=(pf320a_count==4 || pf320a_count+1==pf320a_total)?37:36;","    pf321a_count++;\n    pf292a_armed=pf321a_count==7?38:37;")
# The copied ledger assignment above records original protection and non-overlapping range.
one("static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(",fn+"static NTSTATUS __attribute__((used,noinline)) pf293a_first_service(")
one("phase>36","phase>37")
one("((phase==34 || phase==35 || phase==36) && a->service==0x50))","((phase==34 || phase==35 || phase==36 || phase==37) && a->service==0x50))")
one("    if(phase==36 && a->service==0x50)\n    {",r'''    if(phase==37 && a->service==0x50)
    {
        if(pf320a_count!=4 || pf320a_total!=12) _exit(1);
        if(!pf321a_count)
        {
            fprintf(stderr,"PF320A_NEXT_PE_BOUNDARY kind=1 service=50 additional=4 total=12\n");
            fprintf(stderr,"PF320A_PROTECT_BUDGET_REACHED\n");
            fprintf(stderr,"PF320A_FIXED_PROTECT_BATCH_OK additional=4 total=12\n");
        }
        fprintf(stderr,"PF321A_NATIVE_PROTECT_SERVICE_MATCH_OK index=%u\n",pf321a_count+6);
        return pf321a_protect_remaining(a,host_x18);
    }
    if(phase==36 && a->service==0x50)
    {''')
bs=chr(92)
def asm(line): return '    "'+line+bs+'n'+bs+'t" '+bs+'\n'
old=["sub w10,w10,#36","cbnz w10,71f"]
new=["sub w10,w10,#37","cbnz w10,70f","sub x10,x8,#0x50","cbz x10,97f","b 98f","70:",
     "adrp x10,pf292a_armed","ldr w10,[x10,:lo12:pf292a_armed]"]+old
one(''.join(map(asm,old)),''.join(map(asm,new)))
one("pf292a_armed>37 || host_x18","pf292a_armed>38 || host_x18")
one(r'''    if(pf319a_done)
    {
        fprintf(stderr,"PF320A_NEXT_PE_BOUNDARY''',r'''    if(pf319a_done && !pf321a_count)
    {
        fprintf(stderr,"PF320A_NEXT_PE_BOUNDARY''')
one(r'''    pf295a_stop(pf320a_count?"image-protect-batch-next-boundary":''',r'''    if(pf321a_count)
    {
        unsigned int i;
        ULONG prot;
        fprintf(stderr,"PF321A_NEXT_PE_BOUNDARY kind=%u service=%lx additional=%u total=%u\n",
                kind,(unsigned long)service,pf321a_count,pf320a_total);
        if(kind!=1 || pf321a_count!=7 || pf320a_total!=12) _exit(1);
        for(i=0;i<12;i++)
        {
            if(!pf321a_old[i] || !pf321a_begin[i] || pf321a_begin[i]>=pf321a_end[i] ||
               (i && pf321a_begin[i]<pf321a_end[i-1]) ||
               !pf319a_query_range(pf321a_begin[i],pf321a_end[i],&prot) ||
               (prot!=PAGE_READWRITE && prot!=PAGE_WRITECOPY)) _exit(1);
            fprintf(stderr,"PF321A_SECTION_LEDGER_OK index=%u old=%lx current=%lx\n",
                    i+1,(unsigned long)pf321a_old[i],(unsigned long)prot);
        }
        fprintf(stderr,"PF321A_ALL_SECTIONS_WRITABLE_OK total=12\n");
        fprintf(stderr,"PF321A_FIXED_PROTECT_COMPLETE_OK additional=7 total=12\n");
    }
    pf295a_stop(pf321a_count?"image-protect-complete-next-boundary":pf320a_count?"image-protect-batch-next-boundary":''')
p.write_text(s)
print("PF321A_SOURCE_READY syscall=0x50 remaining=7")
