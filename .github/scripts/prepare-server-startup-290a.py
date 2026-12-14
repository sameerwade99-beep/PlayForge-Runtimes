#!/usr/bin/env python3
"""Complete real native server registration; stop before PE startup."""
from pathlib import Path
import sys
root=Path(sys.argv[1])
p=root/"dlls/ntdll/unix/server.c"
s=p.read_text()
def one(a,b):
    global s
    assert s.count(a)==1,(a,s.count(a))
    s=s.replace(a,b)
one("void server_init_process_done(void)\n{",r'''#ifdef __ANDROID__
static BOOL pf290a_register_only;
void pf290a_server_register(void);
void pf290a_server_register(void)
{
    if (pf290a_register_only) fatal_error("PF290A duplicate registration\n");
    pf290a_register_only=TRUE;
    server_init_process_done();
    pf290a_register_only=FALSE;
}
#endif

void server_init_process_done(void)
{''')
one("    signal_init_process();\n    thread_data->syscall_table = KeServiceDescriptorTable;\n    thread_data->syscall_trace = TRACE_ON(syscall);",r'''    signal_init_process();
    thread_data->syscall_table = KeServiceDescriptorTable;
    thread_data->syscall_trace = TRACE_ON(syscall);
#ifdef __ANDROID__
    if (pf290a_register_only)
    {
        if (!thread_data->syscall_frame || !thread_data->kernel_stack ||
            thread_data->syscall_table != KeServiceDescriptorTable)
            fatal_error("PF290A syscall context missing\n");
        fprintf(stderr,"PF290A_NATIVE_SIGNAL_SYSCALL_CONTEXT_OK\n");
    }
#endif''')
one("    assert( !status );\n    signal_start_thread( main_image_info.TransferAddress, peb, suspend, NtCurrentTeb() );",r'''#ifdef __ANDROID__
    if (pf290a_register_only)
    {
        unsigned int pstatus,tstatus;
        client_ptr_t registered_peb=0,registered_teb=0;
        unsigned int pid=0,tid=0,tpid=0;
        TEB *current_teb=NtCurrentTeb();
        fprintf(stderr,"PF290A_SERVER_INIT_DONE_STATUS=%08x suspend=%d\n",status,suspend);
        if (status || suspend || !current_teb || current_teb->Peb!=peb ||
            teb!=current_teb || NtCurrentTeb64())
            fatal_error("PF290A unexpected registration response or TEB mode\n");
        SERVER_START_REQ( get_process_info )
        {
            req->handle=wine_server_obj_handle(NtCurrentProcess());
            pstatus=wine_server_call(req);
            if (!pstatus)
            {
                registered_peb=reply->peb;
                pid=reply->pid;
            }
        }
        SERVER_END_REQ;
        SERVER_START_REQ( get_thread_info )
        {
            req->handle=wine_server_obj_handle(NtCurrentThread());
            tstatus=wine_server_call(req);
            if (!tstatus)
            {
                registered_teb=reply->teb;
                tpid=reply->pid;
                tid=reply->tid;
            }
        }
        SERVER_END_REQ;
        if (pstatus || tstatus || !registered_peb || !registered_teb ||
            registered_peb!=wine_server_client_ptr(peb) ||
            registered_teb!=wine_server_client_ptr(current_teb) ||
            !pid || !tid || pid!=tpid ||
            pid!=HandleToULong(current_teb->ClientId.UniqueProcess) ||
            tid!=HandleToULong(current_teb->ClientId.UniqueThread))
            fatal_error("PF290A server registration readback failed p=%08x t=%08x\n",pstatus,tstatus);
        fprintf(stderr,"PF290A_SERVER_PEB_TEB_READBACK_OK pid=%u tid=%u\n",pid,tid);
        fprintf(stderr,"PF290A_STOP_BEFORE_SIGNAL_START_THREAD\n");
        return;
    }
#endif
    assert( !status );
    signal_start_thread( main_image_info.TransferAddress, peb, suspend, NtCurrentTeb() );''')
p.write_text(s)
p=root/"dlls/ntdll/unix/loader.c"
s=p.read_text()
one("extern void pf289a_init_startup_info(void);","extern void pf289a_init_startup_info(void);\nextern void pf290a_server_register(void);")
one(r'''    fprintf(stderr,"PF289A_STOP_BEFORE_SERVER_INIT_DONE_AND_PE_ENTRY\n");
    fprintf(stderr,"PF289A_NATIVE_STARTUP_PREFLIGHT_OK\n");
    _exit(0);''',r'''    fprintf(stderr,"PF290A_PREFLIGHT_BOUNDARY_NO_PE_ENTRY\n");
    fprintf(stderr,"PF289A_NATIVE_STARTUP_PREFLIGHT_OK\n");
    if (main_image_info.Machine!=current_machine)
        fatal_error("PF290A non-native startup forbidden\n");
    fprintf(stderr,"PF290A_SERVER_REGISTRATION_BEGIN\n");
    pf290a_server_register();
    if (peb->ProcessHeap || peb->LdrData || NtCurrentTeb()->Peb!=peb)
        fatal_error("PF290A unexpected PE loader state after registration\n");
    fprintf(stderr,"PF290A_FIXED_SERVER_REGISTRATION_OK\n");
    _exit(0);''')
p.write_text(s)
print("PF290A_SOURCE_READY")
