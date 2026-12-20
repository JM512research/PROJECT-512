/* Ephemeral, regtest-only positive fixtures. No key inputs or secret outputs. */
#include <stdio.h>
#include <string.h>
#include <api.h>
_Static_assert(CRYPTO_PUBLICKEYBYTES == 129 && CRYPTO_BYTES == 306, "unexpected profile");
int main(void) {
    unsigned char pk[9][129], sk[9][CRYPTO_SECRETKEYBYTES], sig[306], msg[544];
    const unsigned char idx[]={0,2,4,6,1,3,5,7,8};
    for (int i=0;i<9;i++) {
        if (crypto_sign_keypair(pk[i],sk[i])) return 1;
    }
    if (fwrite(pk,1,sizeof(pk),stdout)!=sizeof(pk) || fflush(stdout)) return 2;
    for (int i=0;i<9;i++) {
        int k=idx[i];
        size_t n=i<4?544:(i%2?275:263);
        if (fread(msg,1,n,stdin)!=n || memcmp(msg,i<4?"PQ154JT1":"PQ151EX1",8)
            || memcmp(msg+44,pk[k],129)) return 3;
        for(int j=8;j<40;j++) if(msg[j]!=0x42) return 4;
        unsigned long long bytes=0;
        if (crypto_sign_signature(sig,&bytes,msg,n,sk[k]) || bytes!=306 ||
            crypto_sign_verify(sig,bytes,msg,n,pk[k])) return 5;
        if (fwrite(sig,1,bytes,stdout)!=bytes || fflush(stdout)) return 6;
    }
    return 0;
}
