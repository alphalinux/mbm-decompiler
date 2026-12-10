# SPDX-License-Identifier: GPL-3.0-or-later
# Makefile: mbm-decompiler top-level build driver
#
# Usage:
#   make              decompile, assemble, check
#   make decompile    run decompiler -> output/firmware.nasm
#   make assemble     assemble output/firmware.nasm -> output/firmware_content.bin
#   make check        byte-exact comparison against the original image
#   make firmware.bin build patched firmware image (header + content)
#   make clean        remove generated build artifacts
#   make distclean    also remove Rust build artifacts

FIRMWARE    ?= ../GS1280/mbm_v2_7_7.bin
OUTPUT_DIR  ?= output
# Empty uses the decompiler's default, firmware::MBM_BASE_VA.
BASE_VA     ?=
CARGO       := cargo
PYTHON      := python3
DECOMPILER  := target/release/mbm-decompiler

.PHONY: all decompile assemble check check-classify firmware.bin clean distclean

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

firmware.bin: $(OUTPUT_DIR)/firmware_content.bin
	$(MAKE) -C $(OUTPUT_DIR) firmware.bin FIRMWARE_ORIG=$(abspath $(FIRMWARE))

clean:
	$(if $(wildcard $(OUTPUT_DIR)/Makefile),$(MAKE) -C $(OUTPUT_DIR) clean)

distclean: clean
	$(CARGO) clean
