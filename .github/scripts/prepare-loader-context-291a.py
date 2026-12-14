#!/usr/bin/env python3
"""Exercise native ARM64 thread-start frame creation, stop before PE execution."""
from pathlib import Path
import sys
root=Path(sys.argv[1])
p=root/"dlls/ntdll/unix/signal_arm64.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
one("void init_syscall_frame( LPTHREAD_START_ROUTINE entry, void *arg, BOOL suspend, TEB *teb )\n{",r'''#ifdef __ANDROID__
static BOOL pf291a_context_only;
static ULONG64 pf291a_host_x18;
void pf291a_start_context(PRTL_THREAD_START_ROUTINE entry, void *arg, TEB *teb);
void pf291a_start_context(PRTL_THREAD_START_ROUTINE entry, void *arg, TEB *teb)
{
    if (pf291a_context_only || !entry || arg!=peb || teb!=NtCurrentTeb() ||
        !teb->Tib.StackBase || !teb->Tib.StackLimit ||
        (ULONG_PTR)teb->Tib.StackBase <= (ULONG_PTR)teb->Tib.StackLimit + sizeof(CONTEXT) + 32)
    { fprintf(stderr,"PF291A invalid native thread-start inputs\n"); _exit(1); }
    __asm__ volatile("mov %0,x18" : "=r"(pf291a_host_x18));
    pf291a_context_only=TRUE;
    fprintf(stderr,"PF291A_NATIVE_SIGNAL_START_BEGIN\n");
    signal_start_thread(entry,arg,FALSE,teb);
    _exit(1);
}
#endif

void init_syscall_frame( LPTHREAD_START_ROUTINE entry, void *arg, BOOL suspend, TEB *teb )
{''')
one("    signal_set_full_context( ctx );\n\n    frame->sp    = (ULONG64)ctx;",r'''#ifdef __ANDROID__
    if (pf291a_context_only)
    {
        NTSTATUS status=signal_set_full_context(ctx);
        fprintf(stderr,"PF291A_NATIVE_SET_CONTEXT_STATUS=%08x\n",(unsigned int)status);
        if (status) _exit(1);
    }
    else
#endif
    signal_set_full_context( ctx );

    frame->sp    = (ULONG64)ctx;''')
one("    frame->x[18] = (ULONG64)teb;\n    syscall_frame_fixup_for_fastpath( frame );\n\n    pthread_sigmask",r'''    frame->x[18] = (ULONG64)teb;
    syscall_frame_fixup_for_fastpath( frame );
#ifdef __ANDROID__
    if (pf291a_context_only)
    {
        CONTEXT readback={ CONTEXT_FULL };
        ULONG64 host_x18;
        ULONG_PTR low=(ULONG_PTR)teb->Tib.StackLimit,high=(ULONG_PTR)teb->Tib.StackBase;
        NTSTATUS status;
        if (suspend || arg!=peb || teb->Peb!=peb ||
            (ULONG_PTR)ctx<low || (ULONG_PTR)ctx>high-sizeof(*ctx) ||
            ((ULONG_PTR)ctx&15) || ctx->Sp!=high || ctx->ContextFlags!=CONTEXT_FULL ||
            ctx->X0!=(ULONG64)entry || ctx->X1!=(ULONG64)peb || ctx->X18!=(ULONG64)teb ||
            !pRtlUserThreadStart || ctx->Pc!=(ULONG64)pRtlUserThreadStart)
        { fprintf(stderr,"PF291A saved startup context mismatch\n"); _exit(1); }
        fprintf(stderr,"PF291A_NATIVE_STARTUP_CONTEXT_OK\n");
        if (!pLdrInitializeThunk || frame->pc!=(ULONG64)pLdrInitializeThunk ||
            frame->sp!=(ULONG64)ctx || frame->x[0]!=(ULONG64)ctx ||
            frame->x[18]!=(ULONG64)teb || frame->x[16]!=frame->pc ||
            frame->x[17]!=frame->sp || !frame->syscall_cfa || frame->prev_frame)
        { fprintf(stderr,"PF291A loader handoff frame mismatch\n"); _exit(1); }
        fprintf(stderr,"PF291A_LOADER_HANDOFF_FRAME_OK\n");
        status=NtGetContextThread(GetCurrentThread(),&readback);
        if (status || readback.Pc!=frame->pc || readback.Sp!=frame->sp ||
            readback.X0!=(ULONG64)ctx || readback.X18!=(ULONG64)teb)
        { fprintf(stderr,"PF291A native context readback failed %08x\n",(unsigned int)status); _exit(1); }
        fprintf(stderr,"PF291A_NATIVE_CONTEXT_READBACK_OK\n");
        __asm__ volatile("mov %0,x18" : "=r"(host_x18));
        if (host_x18!=pf291a_host_x18)
        { fprintf(stderr,"PF291A host X18 changed\n"); _exit(1); }
        fprintf(stderr,"PF291A_HOST_X18_UNCHANGED\n");
        fprintf(stderr,"PF291A_STOP_BEFORE_LOADER_PE_EXECUTION\n");
        fprintf(stderr,"PF291A_FIXED_LOADER_CONTEXT_OK\n");
        _exit(0);
    }
#endif

    pthread_sigmask''')
p.write_text(s)
p=root/"dlls/ntdll/unix/loader.c"
s=p.read_text()
one("extern void pf290a_server_register(void);","extern void pf290a_server_register(void);\nextern void pf291a_start_context(PRTL_THREAD_START_ROUTINE entry, void *arg, TEB *teb);")
one(r'''    fprintf(stderr,"PF290A_FIXED_SERVER_REGISTRATION_OK\n");
    _exit(0);''',r'''    fprintf(stderr,"PF290A_FIXED_SERVER_REGISTRATION_OK\n");
    pf291a_start_context(main_image_info.TransferAddress,peb,NtCurrentTeb());
    fatal_error("PF291A thread-start probe unexpectedly returned\n");''')
p.write_text(s)
print("PF291A_SOURCE_READY")
