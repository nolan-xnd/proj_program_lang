CC = clang
CPPFLAGS = -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE -Iinclude
CFLAGS = -std=c11 -O2 -g -Wall -Wextra -Wpedantic -Werror
SAN = -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
COV = -fsanitize-coverage=trace-pc-guard
CORE = src/util.c src/mutate.c src/runner.c src/corpus.c

PYTHON ?= python3
.DELETE_ON_ERROR:
.PHONY: all clean test check sanitize demo evidence
all: build/dfuzz build/base64_ref build/base64_buggy build/base64_fixed
build:
	mkdir -p build
build/dfuzz: src/main.c $(CORE) include/dfuzz.h | build
	$(CC) $(CPPFLAGS) $(CFLAGS) src/main.c $(CORE) -o $@
build/coverage.o: runtime/coverage.c include/dfuzz.h | build
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@
build/base64_ref: targets/base64_ref.c targets/io.h build/coverage.o
	$(CC) $(CPPFLAGS) $(CFLAGS) $(SAN) $(COV) $< build/coverage.o -o $@
build/base64_buggy: targets/base64_candidate.c targets/io.h build/coverage.o
	$(CC) $(CPPFLAGS) $(CFLAGS) $(SAN) $(COV) $< build/coverage.o -o $@
build/base64_fixed: targets/base64_candidate.c targets/io.h build/coverage.o
	$(CC) $(CPPFLAGS) $(CFLAGS) $(SAN) $(COV) -DFIX_PADDING $< build/coverage.o -o $@
build/fixture: tests/fixture.c build/coverage.o
	$(CC) $(CPPFLAGS) $(CFLAGS) $(SAN) $(COV) $< build/coverage.o -o $@
build/unit: tests/unit.c src/util.c src/mutate.c include/dfuzz.h | build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(SAN) tests/unit.c src/util.c src/mutate.c -o $@
build/dfuzz-san: src/main.c $(CORE) include/dfuzz.h | build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(SAN) src/main.c $(CORE) -o $@
test: all build/fixture build/unit
	./build/unit
	$(PYTHON) tests/integration.py
sanitize: build/dfuzz-san all build/fixture
	DFUZZ=./build/dfuzz-san $(PYTHON) tests/integration.py
evidence:
	$(PYTHON) tests/test_evidence.py
	$(PYTHON) -O tests/test_evidence.py
check: evidence test sanitize
demo: all
	$(PYTHON) scripts/demo.py
clean:
	rm -rf build
