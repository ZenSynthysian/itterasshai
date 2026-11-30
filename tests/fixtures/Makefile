# Test binaries for Itterasshai. Fixed flags so addresses stay predictable.
CC ?= gcc
CFLAGS := -g -O0 -fno-stack-protector -no-pie -Wno-deprecated-declarations -Wno-implicit-function-declaration -Wno-stringop-overflow
BINS := overflow sleeper spew heap calls calls_nodbg calls_stripped calls_hardened lists lists_nodbg lists_stripped tcache heapfun pwnme fmt sandbox

all: $(BINS)

calls_nodbg: calls.c
	$(CC) $(filter-out -g,$(CFLAGS)) -o $@ $<

calls_hardened: calls.c
	$(CC) -g -O0 -fstack-protector-all -fPIE -pie -Wl,-z,relro,-z,now -o $@ $<

lists_nodbg: lists.c
	$(CC) $(filter-out -g,$(CFLAGS)) -o $@ $<

lists_stripped: lists_nodbg
	strip -o $@ $<

fmt: fmt.c
	$(CC) -g -O0 -fstack-protector-all -no-pie -Wno-format-security -o $@ $<

calls_stripped: calls_nodbg
	strip -o $@ $<

%: %.c
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f $(BINS)
