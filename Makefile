# Build a KernelPatch Module (KPM) for ARM64.
#
# Requirements:
#   TARGET_COMPILE  cross compiler prefix (e.g. aarch64-none-elf- or aarch64-linux-gnu-)
#   KP_DIR          path to a KernelPatch source tree that contains kernel/include,
#                   kernel/patch/include and kernel/linux/include.
#
# Example:
#   make TARGET_COMPILE=aarch64-linux-gnu- KP_DIR=../KernelPatch

ifneq ($(MAKECMDGOALS),clean)
ifndef TARGET_COMPILE
$(error TARGET_COMPILE is not set (e.g. TARGET_COMPILE=aarch64-linux-gnu-))
endif

ifndef KP_DIR
$(error KP_DIR is not set (path to a KernelPatch source checkout))
endif
endif

CC = $(TARGET_COMPILE)gcc
OBJDUMP = $(TARGET_COMPILE)objdump

INCLUDE_DIRS := . include patch/include linux/include linux/arch/arm64/include linux/tools/arch/arm64/include
INCLUDE_FLAGS := $(foreach dir,$(INCLUDE_DIRS),-I$(KP_DIR)/kernel/$(dir))

CFLAGS += -nostdinc
CFLAGS += -fno-pic -fno-PIC -fno-pie
CFLAGS += -fno-stack-protector
CFLAGS += -fno-asynchronous-unwind-tables -fno-unwind-tables -fno-exceptions
CFLAGS += -fno-common -fno-builtin -fno-tree-loop-distribute-patterns
# Keep va_list copies and all generated code in general-purpose registers.
# KernelPatch's kf_vsnprintf consumes the copied va_list; a SIMD/FP copy leaves
# a corrupted vr_offs and can panic in vsnprintf.  The link target below also
# rejects any q/v/d/s register anywhere in the linked .kpm.
CFLAGS += -mgeneral-regs-only
CFLAGS += -mno-outline-atomics
CFLAGS += -Wall -Wextra -Wno-unused-parameter -Wno-sign-compare -Wno-cast-function-type

OBJ = kpm_anti_brick_strict.o
TARGET = kpm_anti_brick_strict.kpm

all: $(TARGET)

$(TARGET): $(OBJ)
	$(CC) -r -o $@ $^
	@if $(OBJDUMP) -d --no-show-raw-insn $@ | grep -qP '\b[qvsd][0-9]+\b(?!\s*[<:])'; then \
		echo "ERROR: floating-point/SIMD register (q/v/d/s) found in $@; refusing to ship this build" >&2; \
		$(OBJDUMP) -d --no-show-raw-insn $@ | grep -P '\b[qvsd][0-9]+\b(?!\s*[<:])' | head -20 >&2; \
		exit 1; \
	fi
	@echo "FP/SIMD register check passed: no q/v/d/s registers in $@"

$(OBJ): kpm_anti_brick_strict.c
	$(CC) $(CFLAGS) $(INCLUDE_FLAGS) -T kpm_anti_brick_strict.lds -c -O2 -o $@ $<

.PHONY: clean
clean:
	rm -f $(TARGET) $(OBJ)
