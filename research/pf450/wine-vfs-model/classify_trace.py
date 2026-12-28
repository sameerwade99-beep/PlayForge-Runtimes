#!/usr/bin/env python3
"""Classify exact retained aggregate trace, not a host syscall allowlist."""
import json, pathlib, sys, zipfile
from vfs_model import digest
source=pathlib.Path(sys.argv[1]).read_bytes()
assert digest(source)=="9fad1db7dfa9577d1888063bae204df081bfc300990968b50d6d6653553f4bd0"
with zipfile.ZipFile(__import__("io").BytesIO(source)) as z:
    t=json.loads(z.read("capability-scope.json"))
# Model operations are typed VFS semantics only; no Linux syscall ABI implemented.
groups={
 "VFS_REFERENCE_PARTIAL":"open openat newfstatat fstat read pread64 write pwrite64 close readlink mkdir getdents64 lseek dup ftruncate unlink rename",
 "VFS_AND_FD_ABI_UNIMPLEMENTED":"access faccessat2 chdir fchdir getcwd fcntl dup2 fstatfs getxattr fgetxattr chmod umask ioctl writev",
 "MEMORY_TLS_AND_THREAD_STATE":"brk mmap mprotect munmap arch_prctl set_tid_address set_robust_list rseq",
 "PROCESS_AND_SIGNALS_UNIMPLEMENTED":"execve clone clone3 wait4 exit_group exit setsid kill tgkill prctl rt_sigprocmask rt_sigaction sigaltstack rt_sigreturn",
 "IPC_AND_POLL_UNIMPLEMENTED":"socket setsockopt connect recvmsg sendmsg pipe2 socketpair bind recvfrom shutdown poll listen epoll_create epoll_ctl epoll_pwait2 accept pselect6 futex",
 "IDENTITY_RESOURCE_VIRTUALIZATION_UNIMPLEMENTED":"prlimit64 getrandom getuid getpid gettid sysinfo uname getrusage sched_yield setpriority sched_getaffinity sched_setaffinity"
}
g={name:category for category,ns in groups.items() for name in ns.split()}
assert len(g)==sum(len(ns.split()) for ns in groups.values())==83 and set(g)==set(t["attempts"])
report=[]
for name in sorted(g):
    report.append({"syscall":name,"category":g[name],"attempts":t["attempts"][name],
                   "successful_return":t["successful_returns"].get(name,0),
                   "no_success_return_is_not_failure":name in ("exit","exit_group"),
                   "observed_errors":{k.split(":",1)[1]:v for k,v in t["failed_errno"].items() if k.startswith(name+":")}})
assert len(t["execs"])==14 and sum(x["ok"] for x in t["execs"])==12
assert len(t["creation_edges"])==46 and sum(x["thread"] for x in t["creation_edges"])==30
assert t["permission_requests"]["mprotect:WRITE_EXEC_OK"]==3
summary={"scope":"retained native Linux x86 Wine trace only; no Android or QEMU Wine run; categorization is not syscall permission",
         "operations":report,
         "exec_paths_ok": sorted({x["path"] for x in t["execs"] if x["ok"]}),
         "process_edges":16,"thread_edges":30,"trace_tasks":49,
         "typed_scm_counts":t["accepted_descriptor_types"],
         "tmpmap_maxima":sorted(t["tmpmap_successful_ftruncate_maxima"].values()),
         "guest_write_exec_attempts_without_sharing_classification":3,
         "reference_model_limits":"VFS reference only; no OS forwarding, real process/thread/IPC/signal/memory implementation, no W+X"}
print(json.dumps(summary,indent=2,sort_keys=True))
