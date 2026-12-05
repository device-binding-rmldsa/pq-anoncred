CC ?= cc
CFLAGS ?= -Wall -Wextra -O3 -g -march=native -mtune=native -fomit-frame-pointer -DNDEBUG

RMLDSA_DIR = rmldsa/c/dilithium-rerand/ref
RMLDSA_INC = $(wildcard $(RMLDSA_DIR)/*.h)
RMLDSA_SRC = $(filter-out $(RMLDSA_DIR)/test_rerand.c,$(wildcard $(RMLDSA_DIR)/*.c))

.PHONY: all clean

all: librmldsa.so

librmldsa.so: $(RMLDSA_INC) $(RMLDSA_SRC)
	$(CC) $(CFLAGS) -I$(RMLDSA_DIR) -shared -fPIC -o $@ $(RMLDSA_SRC)

clean:
	rm -f librmldsa.so
