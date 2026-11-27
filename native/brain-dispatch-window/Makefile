# Built inside the disposable guest on the pinned kernel; never on the CI host.
BPFTOOL ?= bpftool
CLANG ?= clang
CC ?= gcc

all: window window.bpf.o

vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

window.bpf.o: window.bpf.c vmlinux.h
	$(CLANG) -O2 -g -target bpf -D__TARGET_ARCH_x86 -c window.bpf.c -o $@

window: window.c
	$(CC) -O2 -Wall -Wextra -Werror -o $@ window.c -lbpf

clean:
	rm -f window window.bpf.o vmlinux.h

.PHONY: all clean
