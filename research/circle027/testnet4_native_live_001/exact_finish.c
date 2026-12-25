#include <CommonCrypto/CommonDigest.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define NTHREAD 12
static uint8_t header[80], target[32];
static uint32_t base_nonce, winning_nonce;
static uint8_t winning_digest[32];
static atomic_int found;
static uint64_t counts[NTHREAD];
static int nib(char c) { if(c>='0'&&c<='9') return c-'0'; if(c>='a'&&c<='f') return c-'a'+10; if(c>='A'&&c<='F') return c-'A'+10; return -1; }
static int unhex(const char *s,uint8_t *dst,size_t n) {
    if(strlen(s)!=n*2)return 0;
    for(size_t i=0;i<n;i++){int a=nib(s[i*2]),b=nib(s[i*2+1]);if(a<0||b<0)return 0;dst[i]=(uint8_t)((a<<4)|b);}
    return 1;
}
static int meets(const uint8_t digest[32]) {
    for(int i=0;i<32;i++){uint8_t b=digest[31-i];if(b<target[i])return 1;if(b>target[i])return 0;}
    return 1;
}
static void *worker(void *arg) {
    uintptr_t id=(uintptr_t)arg;
    uint8_t h[80],a[32],b[32];
    memcpy(h,header,80);
    uint64_t count=0;
    for(uint64_t i=id;i<0x100000000ull;i+=NTHREAD) {
        if((count&4095u)==0u && atomic_load_explicit(&found,memory_order_relaxed))break;
        uint32_t n=base_nonce+(uint32_t)i;
        memcpy(h+76,&n,4);
        CC_SHA256(h,80,a);
        CC_SHA256(a,32,b);
        count++;
        if(meets(b)) {
            int expected=0;
            if(atomic_compare_exchange_strong(&found,&expected,1)){winning_nonce=n;memcpy(winning_digest,b,32);}
            break;
        }
    }
    counts[id]=count;
    return NULL;
}
int main(int argc,char **argv) {
    if(argc!=4 || !unhex(argv[1],header,80) || !unhex(argv[2],target,32)) {fprintf(stderr,"usage: exact_finish HEADER80_HEX TARGET32_HEX START_NONCE_DECIMAL\n");return 2;}
    base_nonce=(uint32_t)strtoul(argv[3],NULL,10);
    struct timespec a,b;
    clock_gettime(CLOCK_MONOTONIC,&a);
    pthread_t threads[NTHREAD];
    for(uintptr_t i=0;i<NTHREAD;i++)if(pthread_create(&threads[i],NULL,worker,(void*)i))return 3;
    for(int i=0;i<NTHREAD;i++)pthread_join(threads[i],NULL);
    clock_gettime(CLOCK_MONOTONIC,&b);
    uint64_t checked=0;
    for(int i=0;i<NTHREAD;i++)checked+=counts[i];
    double secs=(b.tv_sec-a.tv_sec)+(b.tv_nsec-a.tv_nsec)/1e9;
    printf("{\"found\":%s,\"nonce\":%u,\"checks\":%llu,\"seconds\":%.6f,\"rate\":%.3f,\"hash\":\"",atomic_load(&found)?"true":"false",winning_nonce,(unsigned long long)checked,secs,checked/secs);
    if(atomic_load(&found))for(int i=31;i>=0;i--)printf("%02x",winning_digest[i]);
    printf("\"}\n");
    fflush(stdout);
    return atomic_load(&found)?0:1;
}
