#ifndef PF450_CANONICAL_MARKERS_H
#define PF450_CANONICAL_MARKERS_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
/* Strict compatibility for exactly two fixed engine log records whose compiled
 * format strings ended in literal backslash+n. No permission or mapping change. */
static bool pf450_marker_starts(const char*s,size_t n,const char*k,size_t klen){
    return n>=klen&&!memcmp(s,k,klen);
}
static bool pf450_marker_token(const char*s,size_t n,size_t*at,unsigned radix,size_t max){
    const size_t first=*at;uint64_t value=0;
    while(*at<n){
        unsigned char c=(unsigned char)s[*at];unsigned d;
        if(c>='0'&&c<='9')d=c-'0';
        else if(radix==16&&c>='a'&&c<='f')d=c-'a'+10;
        else break;
        if(d>=radix||*at-first>=max||value>(UINT64_MAX-d)/radix)return false;
        value=value*radix+d;(*at)++;
    }
    return *at>first&&(*at-first==1||s[first]!='0');
}
static bool pf450_canonical_fixed_markers(const char*s,size_t n,char*out,size_t cap){
    static const char scratch[]="PF450_DYN_SCRATCH_ADDR=0x";
    static const char dso[]="PF450_DYN_DSO_MAP=0x";
    static const char scratch_name[]="PF450_DYN_SCRATCH_ADDR";
    static const char dso_name[]="PF450_DYN_DSO_MAP";
    if(!s||!out||!n||n>=cap||memchr(s,0,n))return false;
    size_t i=0,w=0;bool seen_scratch=false;
    while(i<n){
        bool is_scratch=pf450_marker_starts(s+i,n-i,scratch,sizeof(scratch)-1);
        bool is_dso=pf450_marker_starts(s+i,n-i,dso,sizeof(dso)-1);
        if(is_scratch||is_dso){
            size_t start=i;
            if(is_scratch){if(seen_scratch)return false;seen_scratch=true;i+=sizeof(scratch)-1;}
            else i+=sizeof(dso)-1;
            if(!pf450_marker_token(s,n,&i,16,16))return false;
            if(is_dso){
                if(i>=n||s[i++]!=':'||!pf450_marker_token(s,n,&i,10,20))return false;
            }
            size_t end=i;
            if(i<n&&s[i]=='\n')i++;
            else if(n-i>=2&&s[i]=='\\'&&s[i+1]=='n')i+=2;
            else return false;
            memcpy(out+w,s+start,end-start);w+=end-start;out[w++]='\n';
        }else{
            /* Preserve complete non-target physical lines byte-for-byte.
             * No escaped delimiter or hidden/prefixed target key is accepted. */
            size_t start=i;
            while(i<n&&s[i]!='\n'){
                if(s[i]=='\\'||pf450_marker_starts(s+i,n-i,scratch_name,sizeof(scratch_name)-1)||
                   pf450_marker_starts(s+i,n-i,dso_name,sizeof(dso_name)-1))return false;
                i++;
            }
            if(i==n)return false;
            i++;memcpy(out+w,s+start,i-start);w+=i-start;
        }
    }
    out[w]=0;return true;
}
#endif
