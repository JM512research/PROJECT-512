/* PQ-149. Fixed sizes are checked in the caller before entering this ABI. */
#include <api.h>
#ifdef ENABLE_SIGN
#error This adapter must be linked to the verification-only build.
#endif
_Static_assert(CRYPTO_PUBLICKEYBYTES == 129 && CRYPTO_BYTES == 306, "Expected SQIsign v3 p500_27");
int pq149_verify(const unsigned char *pk, const unsigned char *sig, const unsigned char *msg)
{
    if (!pk || !sig || !msg) return 0;
    return crypto_sign_verify(sig, CRYPTO_BYTES, msg, 404, pk) == 0;
}

/* PQ-151 conventional exits and PQ-153, PQ-154 split transactions. */
#include <stddef.h>
int pq151_exit_verify(const unsigned char *pk, const unsigned char *sig, const unsigned char *msg, size_t n)
{
    if (!pk || !sig || !msg || (n != 263 && n != 275 && n != 400 && n != 576 && n != 516 && n != 544)) return 0;
    return crypto_sign_verify(sig, CRYPTO_BYTES, msg, n, pk) == 0;
}
