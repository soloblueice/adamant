/**
 * @file adamant.h
 * @brief Umbrella public header for **Adamant** — zero-dependency pure C11 Post-Quantum Cryptography library.
 *
 * Applications may include this umbrella header or include only the specific module header(s):
 *   - `pqc_config.h`       : Compile-time resource profiles & feature toggles
 *   - `pqc_check_config.h` : Compile-time validation & RFC / NIST SP 800-208 spec limits
 *   - `pqc_common.h`       : Error codes, `pqc_strerror`, zeroize, CSPRNG, SHA-256/512, FIPS 202
 *   - `pqc_mlkem.h`        : FIPS 203 ML-KEM-512 / 768 / 1024
 *   - `pqc_hbs.h`          : Stateful HBS (LMS / HSS / XMSS / XMSS^MT), BDS, NVSRAM persist & FRNG
 */

#ifndef ADAMANT_H
#define ADAMANT_H

#include "pqc_config.h"
#include "pqc_common.h"

#if PQC_ENABLE_MLKEM
#include "pqc_mlkem.h"
#endif

#if PQC_ENABLE_MLDSA
#include "pqc_mldsa.h"
#endif

#if PQC_ENABLE_FNDSA
#include "pqc_fndsa.h"
#endif

#if PQC_ENABLE_SLHDSA
#include "pqc_slhdsa.h"
#endif

#if PQC_ENABLE_AIGIS
#include "pqc_aigis.h"
#endif

#if PQC_ENABLE_LAC
#include "pqc_lac.h"
#endif

#if PQC_ENABLE_SCLOUDPLUS
#include "pqc_scloudplus.h"
#endif

#if PQC_ENABLE_HBS
#include "pqc_hbs.h"
#endif

#endif /* ADAMANT_H */
