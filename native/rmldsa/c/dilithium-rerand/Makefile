CC ?= cc
CFLAGS ?= -O2
CPPFLAGS ?=
LDFLAGS ?=
LDLIBS ?=

REF_DIR := ref
TEST_BIN := $(REF_DIR)/test_rerand
TEST_SRC := $(REF_DIR)/test_rerand.c
LIB_SRCS := $(filter-out $(TEST_SRC),$(wildcard $(REF_DIR)/*.c))
REF_HDRS := $(wildcard $(REF_DIR)/*.h)

.PHONY: all test clean

all: $(TEST_BIN)

test: $(TEST_BIN)
	./$(TEST_BIN)

$(TEST_BIN): $(TEST_SRC) $(LIB_SRCS) $(REF_HDRS) Makefile
	$(CC) $(CPPFLAGS) $(CFLAGS) -I$(REF_DIR) -o $@ $(TEST_SRC) $(LIB_SRCS) $(LDFLAGS) $(LDLIBS)

clean:
	rm -f $(TEST_BIN)
