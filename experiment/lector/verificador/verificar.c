/* Verification of public fixtures only. No signing functions. */
#include <stdio.h>
#include <api.h>
#ifdef ENABLE_SIGN
#error The verification target must not use a signer
#endif
_Static_assert(CRYPTO_PUBLICKEYBYTES == 129 && CRYPTO_BYTES == 306, "unexpected profile");
int main(void) {
    unsigned char pk[129], sig[306], msg[545];
    if (fread(pk,1,129,stdin)!=129 || fread(sig,1,306,stdin)!=306) return 2;
    const size_t n=fread(msg,1,sizeof(msg),stdin);
    if ((n!=544 && n!=404 && n!=263 && n!=275) || ferror(stdin)) return 3;
    return crypto_sign_verify(sig,306,msg,n,pk)==0 ? 0 : 1;
}
