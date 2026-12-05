# LAZER_DIR points at a sibling checkout of lazer that has already been
# built (`make` at its root) and installed (`pip install -e $(LAZER_DIR)`).
# Resolved to an absolute path up front so it stays correct after the
# rules below `cd` into src/.
LAZER_DIR ?= ../lazer
LAZER_DIR := $(abspath $(LAZER_DIR))

# numbers of attributes whose online-proof params are generated if missing; the params of
# every number already generated are built in as well, and all are regenerated when out of date
NUM_ATTR_SET ?= 8 32
PARAMS_HDRS := $(sort $(wildcard src/anon_cred_params_*.h) $(NUM_ATTR_SET:%=src/anon_cred_params_%.h))

.PHONY: all clean clean-params

all: src/_anon_cred_params_cffi.o src/_rmldsa_cffi.o

# --- rmldsa (key-rerandomizable ML-DSA), fully local to device-binding ---

native/librmldsa.so:
	$(MAKE) -C native

src/_rmldsa_cffi.o: native/librmldsa.so codegen/rmldsa_cffi_build.py
	cd src && python3 ../codegen/rmldsa_cffi_build.py

# --- anon_cred LNP proof params, generated against the sibling lazer ---

src/_anon_cred_params_cffi.o: src/anon_cred_params.h
	cd src && python3 $(LAZER_DIR)/python/params_cffi_build.py anon_cred_params.h $(LAZER_DIR)

# all generated proof params in one header: online_param_<N> per size, and offline_param
src/anon_cred_params.h: $(PARAMS_HDRS) src/anon_cred_offline_params.h
	cat $^ > $@.tmp
	mv $@.tmp $@

# the precomputation proof's params (independent of NUM_ATTR; not named anon_cred_params_%.h)
src/anon_cred_offline_params.h: codegen/anon_cred_offline_params.py src/anon_cred_config.py
	cd $(LAZER_DIR)/scripts && PYTHONPATH=$(CURDIR)/src sage lin-codegen.sage $(CURDIR)/codegen/anon_cred_offline_params.py > $(CURDIR)/src/anon_cred_offline_params.h.tmp
	mv $(CURDIR)/src/anon_cred_offline_params.h.tmp $(CURDIR)/src/anon_cred_offline_params.h

# the online proof's params for N attributes (lattice-parameter search is the slow part of the build)
src/anon_cred_params_%.h: codegen/anon_cred_online_params.py src/anon_cred_config.py
	cd $(LAZER_DIR)/scripts && ANON_CRED_NUM_ATTR=$* PYTHONPATH=$(CURDIR)/src sage lin-codegen.sage $(CURDIR)/codegen/anon_cred_online_params.py > $(CURDIR)/src/anon_cred_params_$*.h.tmp
	mv $(CURDIR)/src/anon_cred_params_$*.h.tmp $(CURDIR)/src/anon_cred_params_$*.h

clean:
	rm -rf __pycache__ src/__pycache__ tests/__pycache__ codegen/__pycache__
	rm -f src/*.c src/*.o src/*.so src/anon_cred_params.h src/*.h.tmp
	$(MAKE) -C native clean

# also removes the generated per-size params, which are committed: regenerating them needs sage
clean-params: clean
	rm -f src/anon_cred_params_*.h src/anon_cred_offline_params.h
