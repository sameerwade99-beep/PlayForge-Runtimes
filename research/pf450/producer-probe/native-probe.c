#define _GNU_SOURCE
#include <jni.h>
#include <errno.h>
#include <stdio.h>
#include <unistd.h>
#include "producer-trace.h"
JNIEXPORT jobjectArray JNICALL Java_com_playforge_pf450_producerprobe_MainActivity_runProbe(JNIEnv *e,jclass cls,jint kind,jbyteArray bytes){
    (void)cls;
    uid_t uid=getuid()%100000;
    if(uid<10000||uid>19999||!bytes||(kind!=0&&kind!=1))return NULL;
    jsize n=(*e)->GetArrayLength(e,bytes);
    if(n!=(kind?4096:9392))return NULL;
    jbyte *b=(*e)->GetByteArrayElements(e,bytes,NULL);if(!b)return NULL;
    struct pf_observation o=pf450_probe_fixed_data(kind,(const unsigned char*)b,(size_t)n);
    (*e)->ReleaseByteArrayElements(e,bytes,b,JNI_ABORT);
    char out[1200];
    int count=snprintf(out,sizeof(out),
        "PF450_PRODUCER_CASE kind=%s outcome=%s first_stage=%s first_syscall_errno=%d first_rc=%lld source_errno=%d last_stage=%s attempted_mask=0x%08x completed_mask=0x%08x\n"
        "PF450_PRODUCER_CLEANUP rw_created=%d ro_created=%d rw_close_attempted=%d rw_close_rc=%d ro_close_attempted=%d ro_close_rc=%d cleanup_verified=%d\n",
        kind?"FIXTURE":"GUEST",o.outcome?"BLOCKED":"OK",pf450_stage_name(o.first_stage),o.first_errno,o.first_rc,o.source_errno,
        pf450_stage_name(o.last_stage),o.attempted,o.completed,o.rw_created,o.ro_created,o.rw_close_attempted,o.rw_close_rc,
        o.ro_close_attempted,o.ro_close_rc,o.cleanup_verified);
    if(count<=0||count>=(int)sizeof(out))return NULL;
    jclass strings=(*e)->FindClass(e,"java/lang/String");if(!strings)return NULL;
    jobjectArray a=(*e)->NewObjectArray(e,2,strings,NULL);if(!a)return NULL;
    jstring status=(*e)->NewStringUTF(e,o.outcome?"BLOCKED":"OK"),report=(*e)->NewStringUTF(e,out);
    if(!status||!report)return NULL;
    (*e)->SetObjectArrayElement(e,a,0,status);(*e)->SetObjectArrayElement(e,a,1,report);return a;
}
