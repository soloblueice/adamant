CC ?= gcc
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -Werror -Iinclude
LDFLAGS ?=
ifeq ($(OS),Windows_NT)
  LDFLAGS += -ladvapi32
  EXE := .exe
else
  EXE :=
endif

SRCS := \
	src/common/zeroize.c \
	src/common/randombytes.c \
	src/common/sha256.c \
	src/common/sha512.c \
	src/common/fips202.c \
	src/mlkem/reduce.c \
	src/mlkem/ntt.c \
	src/mlkem/poly.c \
	src/mlkem/indcpa.c \
	src/mlkem/kem.c \
	src/mldsa/mldsa_ntt.c \
	src/mldsa/mldsa_packing.c \
	src/mldsa/mldsa.c \
	src/fndsa/fndsa.c \
	src/slhdsa/slhdsa.c \
	src/aigis/aigis.c \
	src/lac/lac.c \
	src/scloudplus/scloudplus.c \
	src/hbs/bds.c \
	src/hbs/lmots_lms.c \
	src/hbs/xmss.c \
	src/hbs/hbs_api.c \
	src/hbs/hbs_persist.c

OBJS := $(SRCS:.c=.o)

TEST_BINS := \
	tests/test_pqccore$(EXE) \
	tests/test_hbs_matrix$(EXE) \
	tests/test_acvp_lms$(EXE) \
	tests/test_mldsa$(EXE) \
	tests/test_fndsa$(EXE) \
	tests/test_slhdsa$(EXE) \
	tests/test_aigis$(EXE) \
	tests/test_lac$(EXE) \
	tests/test_scloudplus$(EXE)

EXAMPLE_BINS := \
	examples/demo_mlkem$(EXE) \
	examples/demo_hbs_bds$(EXE) \
	examples/demo_hbs_nvsram_frng$(EXE)

all: libadamant.a

libadamant.a: $(OBJS)
	ar rcs $@ $(OBJS)

%.o: %.c include/adamant.h include/pqccore.h
	$(CC) $(CFLAGS) -c $< -o $@

tests/test_pqccore$(EXE): tests/test_pqccore.c libadamant.a include/adamant.h
	$(CC) $(CFLAGS) $< libadamant.a $(LDFLAGS) -o $@

tests/test_hbs_matrix$(EXE): tests/test_hbs_matrix.c libadamant.a include/adamant.h
	$(CC) $(CFLAGS) $< libadamant.a $(LDFLAGS) -o $@

tests/test_acvp_lms$(EXE): tests/test_acvp_lms.c tests/acvp_lms_vectors.h libadamant.a include/adamant.h
	$(CC) $(CFLAGS) $< libadamant.a $(LDFLAGS) -o $@

tests/test_mldsa$(EXE): tests/test_mldsa.c libadamant.a include/adamant.h
	$(CC) $(CFLAGS) $< libadamant.a $(LDFLAGS) -o $@

tests/test_fndsa$(EXE): tests/test_fndsa.c libadamant.a include/adamant.h
	$(CC) $(CFLAGS) $< libadamant.a $(LDFLAGS) -o $@

tests/test_slhdsa$(EXE): tests/test_slhdsa.c libadamant.a include/adamant.h
	$(CC) $(CFLAGS) $< libadamant.a $(LDFLAGS) -o $@

tests/test_aigis$(EXE): tests/test_aigis.c libadamant.a include/adamant.h
	$(CC) $(CFLAGS) $< libadamant.a $(LDFLAGS) -o $@

tests/test_lac$(EXE): tests/test_lac.c libadamant.a include/adamant.h
	$(CC) $(CFLAGS) $< libadamant.a $(LDFLAGS) -o $@

tests/test_scloudplus$(EXE): tests/test_scloudplus.c libadamant.a include/adamant.h
	$(CC) $(CFLAGS) $< libadamant.a $(LDFLAGS) -o $@

examples/demo_mlkem$(EXE): examples/demo_mlkem.c libadamant.a include/adamant.h
	$(CC) $(CFLAGS) $< libadamant.a $(LDFLAGS) -o $@

examples/demo_hbs_bds$(EXE): examples/demo_hbs_bds.c libadamant.a include/adamant.h
	$(CC) $(CFLAGS) $< libadamant.a $(LDFLAGS) -o $@

examples/demo_hbs_nvsram_frng$(EXE): examples/demo_hbs_nvsram_frng.c libadamant.a include/adamant.h
	$(CC) $(CFLAGS) $< libadamant.a $(LDFLAGS) -o $@

test: $(TEST_BINS)
	./tests/test_pqccore$(EXE)
	./tests/test_hbs_matrix$(EXE)
	./tests/test_acvp_lms$(EXE)
	./tests/test_mldsa$(EXE)
	./tests/test_fndsa$(EXE)
	./tests/test_slhdsa$(EXE)
	./tests/test_aigis$(EXE)
	./tests/test_lac$(EXE)
	./tests/test_scloudplus$(EXE)

examples: $(EXAMPLE_BINS)

run-examples: examples
	./examples/demo_mlkem$(EXE)
	./examples/demo_hbs_bds$(EXE)
	./examples/demo_hbs_nvsram_frng$(EXE)

check: test run-examples

clean:
	rm -f $(OBJS) libadamant.a libpqccore.a \
	      tests/test_pqccore tests/test_pqccore.exe \
	      tests/test_hbs_matrix tests/test_hbs_matrix.exe \
	      tests/test_acvp_lms tests/test_acvp_lms.exe \
	      tests/test_mldsa tests/test_mldsa.exe \
	      tests/test_fndsa tests/test_fndsa.exe \
	      tests/test_slhdsa tests/test_slhdsa.exe \
	      tests/test_aigis tests/test_aigis.exe \
	      tests/test_lac tests/test_lac.exe \
	      tests/test_scloudplus tests/test_scloudplus.exe \
	      examples/demo_mlkem examples/demo_mlkem.exe \
	      examples/demo_hbs_bds examples/demo_hbs_bds.exe \
	      examples/demo_hbs_nvsram_frng examples/demo_hbs_nvsram_frng.exe

.PHONY: all test examples run-examples check clean
