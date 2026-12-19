#include "pqccore.h"

#ifdef _WIN32
#include <windows.h>
#include <wincrypt.h>

int pqc_randombytes(uint8_t *out, size_t outlen) {
    if (!out && outlen > 0) {
        return PQC_ERR_NULL_PTR;
    }
    if (outlen == 0) {
        return PQC_OK;
    }
    HCRYPTPROV hProv = 0;
    if (!CryptAcquireContextA(&hProv, NULL, NULL, PROV_RSA_FULL,
                              CRYPT_VERIFYCONTEXT | CRYPT_SILENT)) {
        return PQC_ERR_RNG_FAILED;
    }
    BOOL ok = CryptGenRandom(hProv, (DWORD)outlen, out);
    CryptReleaseContext(hProv, 0);
    return ok ? PQC_OK : PQC_ERR_RNG_FAILED;
}

#elif defined(__APPLE__)
#include <stdlib.h>

int pqc_randombytes(uint8_t *out, size_t outlen) {
    if (!out && outlen > 0) {
        return PQC_ERR_NULL_PTR;
    }
    arc4random_buf(out, outlen);
    return PQC_OK;
}

#else
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/random.h>
#endif

int pqc_randombytes(uint8_t *out, size_t outlen) {
    if (!out && outlen > 0) {
        return PQC_ERR_NULL_PTR;
    }
    size_t offset = 0;
#ifdef __linux__
    while (offset < outlen) {
        ssize_t n = getrandom(out + offset, outlen - offset, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        offset += (size_t)n;
    }
    if (offset == outlen) {
        return PQC_OK;
    }
#endif
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) {
        return PQC_ERR_RNG_FAILED;
    }
    while (offset < outlen) {
        ssize_t n = read(fd, out + offset, outlen - offset);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            close(fd);
            return PQC_ERR_RNG_FAILED;
        }
        offset += (size_t)n;
    }
    close(fd);
    return PQC_OK;
}
#endif
