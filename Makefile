# SPDX-License-Identifier: GPL-3.0-or-later
# Makefile: mbm-decompiler top-level build driver
#
# Usage:
#   make              decompile, assemble, check
#   make decompile    run decompiler -> output/firmware.nasm
#   make assemble     assemble output/firmware.nasm -> output/firmware_content.bin
#   make check        byte-exact comparison against the original image
#   make patch        apply patches/*.patch to a fresh output/firmware.nasm
#   make patched.bin  apply patches/*.patch then build the firmware image
#   make unpatch      regenerate an unpatched output/firmware.nasm
#   make firmware.bin build output/firmware.bin (header + content) from the
#                     current firmware.nasm, patched or not
#   make clean        remove generated build artifacts
#   make distclean    also remove Rust build artifacts

FIRMWARE    ?= ../GS1280/mbm_v2_7_7.bin
OUTPUT_DIR  ?= output
PATCH_DIR   ?= patches
# Empty uses the decompiler's default, firmware::MBM_BASE_VA.
BASE_VA     ?=
CARGO       := cargo
PYTHON      := python3
PATCH       := patch
DECOMPILER  := target/release/mbm-decompiler

.PHONY: all decompile assemble check check-classify patch unpatch patched.bin firmware.bin clean distclean

all: check

$(OUTPUT_DIR)/firmware.lst: $(OUTPUT_DIR)/firmware.nasm
	$(MAKE) -C $(OUTPUT_DIR) firmware.lst

$(DECOMPILER): $(wildcard src/*.rs) src/prelude.nasm Cargo.toml Cargo.lock
	$(CARGO) build --release

$(OUTPUT_DIR)/firmware.nasm: $(FIRMWARE) $(DECOMPILER) $(wildcard annotations/*.json)
	$(DECOMPILER) $(FIRMWARE) $(if $(BASE_VA),--base-va $(BASE_VA)) --output $(OUTPUT_DIR)

decompile: $(OUTPUT_DIR)/firmware.nasm

$(OUTPUT_DIR)/firmware_content.bin: $(OUTPUT_DIR)/firmware.nasm
	$(MAKE) -C $(OUTPUT_DIR) firmware_content.bin

assemble: $(OUTPUT_DIR)/firmware_content.bin

check: $(OUTPUT_DIR)/firmware_content.bin
	$(MAKE) -C $(OUTPUT_DIR) check FIRMWARE_ORIG=$(abspath $(FIRMWARE))
	$(MAKE) check-classify

# Lint the disassembly for code/data misclassifications (see tools/).
# Fails on ERROR findings; add PEDANTIC=1 to also fail on WARNs.
check-classify: $(OUTPUT_DIR)/firmware.lst
	$(PYTHON) tools/check_classification.py $(OUTPUT_DIR)/firmware.nasm --list $(OUTPUT_DIR)/firmware.lst $(if $(PEDANTIC),--pedantic)

# Apply patches/*.patch to a freshly-decompiled $(OUTPUT_DIR)/firmware.nasm.
# The nasm is regenerated first so patches always apply to a pristine tree
# (no stacking, no stale context). The patches name a/output/firmware.nasm;
# -p2 inside $(OUTPUT_DIR) makes them follow an OUTPUT_DIR override. Fuzz is
# off so a hunk cannot land on a neighboring, nearly identical PMUS row.
patch: unpatch
	@for p in $(sort $(wildcard $(PATCH_DIR)/*.patch)); do \
		echo "Applying $$p"; \
		$(PATCH) -d $(OUTPUT_DIR) -p2 --fuzz=0 --no-backup-if-mismatch < "$$p" || exit 1; \
	done

unpatch:
	rm -f $(OUTPUT_DIR)/firmware.nasm $(OUTPUT_DIR)/firmware.nasm.orig $(OUTPUT_DIR)/firmware.nasm.rej
	$(MAKE) decompile

# Apply patches, then build the patched firmware image.
patched.bin: patch
	$(MAKE) firmware.bin

firmware.bin: $(OUTPUT_DIR)/firmware_content.bin
	$(MAKE) -C $(OUTPUT_DIR) firmware.bin FIRMWARE_ORIG=$(abspath $(FIRMWARE))

clean:
	$(if $(wildcard $(OUTPUT_DIR)/Makefile),$(MAKE) -C $(OUTPUT_DIR) clean)

distclean: clean
	$(CARGO) clean
