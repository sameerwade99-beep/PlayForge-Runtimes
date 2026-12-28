#include <assert.h>
#include "fd-abi.h"
int main(void){
    assert(pf450_fd_int(UINT64_C(0xffffffff))==-1);
    assert(pf450_fd_int(UINT64_C(0xffffffffffffffff))==-1);
    assert(pf450_fd_int(UINT64_C(0x00000000ffffff9c))==-100);
    assert(pf450_fd_int(UINT64_C(0xffffffffffffff9c))==-100);
    assert(pf450_fd_int(UINT64_C(0x80000000))==INT32_MIN);
    assert(pf450_fd_int(UINT64_C(99))==99);
    assert(pf450_fd_int(UINT64_C(100))==100);
    assert(pf450_fd_int(UINT64_C(0x100000063))==99);
    /* Upper bits do not alter signed int semantics; only normalized fd -1
       can pass the anonymous gate; other normalized fds still require an
       exact virtual descriptor in the file-backed capability path. */
    return 0;
}
