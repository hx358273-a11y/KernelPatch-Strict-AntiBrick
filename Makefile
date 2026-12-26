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

INCLUDE_DIRS := . include patch/include linux/include linux/arch/arm64/include linux/tools/arch/arm64/include
INCLUDE_FLAGS := $(foreach dir,$(INCLUDE_DIRS),-I$(KP_DIR)/kernel/$(dir))

CFLAGS += -nostdinc
CFLAGS += -fno-pic -fno-PIC -fno-pie
CFLAGS += -fno-stack-protector
CFLAGS += -fno-asynchronous-unwind-tables -fno-unwind-tables -fno-exceptions
CFLAGS += -fno-common -fno-builtin -fno-tree-loop-distribute-patterns
CFLAGS += -mno-outline-atomics
CFLAGS += -Wall -Wextra -Wno-unused-parameter -Wno-sign-compare -Wno-cast-function-type

OBJ = kpm_anti_brick_strict.o
TARGET = kpm_anti_brick_strict.kpm

all: $(TARGET)

$(TARGET): $(OBJ)
	$(CC) -r -o $@ $^

$(OBJ): kpm_anti_brick_strict.c
	$(CC) $(CFLAGS) $(INCLUDE_FLAGS) -T kpm_anti_brick_strict.lds -c -O2 -o $@ $<

.PHONY: clean
clean:
	rm -f $(TARGET) $(OBJ)
