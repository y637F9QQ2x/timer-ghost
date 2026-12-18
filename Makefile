# timer-ghost BOF -- Timer2-to-IOCP ring-0 delivery for local shellcode execution.

NAME    := timer_ghost
SRC     := timer-ghost.c
COMMON  := common

CC_X64  := C:/msys64/mingw64/bin/x86_64-w64-mingw32-gcc
STRIP64 := C:/msys64/mingw64/bin/objcopy --strip-unneeded '--remove-section=.rdata$$zzz'

CFLAGS  := -I$(COMMON) -Os -fno-jump-tables -fno-asynchronous-unwind-tables -c -DBOF
WARN    := -Wall -Wextra

all: $(NAME).x64.o

$(NAME).x64.o: $(SRC)
	$(CC_X64) $(CFLAGS) $(WARN) -o $@ $(SRC)
	$(STRIP64) $@

# Standalone test exe -- links ntdll for Nt* API stubs via import lib.
test: $(SRC)
	$(CC_X64) -I$(COMMON) -g -O0 -DTEST -o $(NAME).exe $(SRC) $(COMMON)/beacon_stubs.c -lntdll

# OPSEC verification: no DFR symbols, no sensitive strings, no CRT helpers.
verify: $(NAME).x64.o
	@echo "--- CRT helper relocation check ---"
	@objdump -r $(NAME).x64.o | grep -E '__chkstk_ms|__udivdi3|__divdi3|__u?moddi3' \
	  && echo "WARNING: CRT helper relocation present" || echo "OK: no CRT helper relocations"
	@echo "--- .rdata string check ---"
	@objdump -s -j .rdata $(NAME).x64.o 2>/dev/null || echo "(no .rdata section)"
	@echo "--- DFR symbol check ---"
	@objdump -t $(NAME).x64.o | grep -iE 'NTDLL\$$|KERNEL32\$$|KERNELBASE\$$|ADVAPI32\$$' \
	  && echo "WARNING: DFR symbols found" || echo "OK: no NTDLL/KERNEL32 DFR symbols"
	@echo "--- sensitive string check ---"
	@strings $(NAME).x64.o | grep -iE 'ntdll|kernel32|kernelbase|advapi|NtAlloc|NtWrite|NtProtect|NtCreate|NtMap|NtOpen|NtFlush|NtSet|NtQuery|NtClose|NtGet|NtChange|Timer2|IoCompletion|WaitCompletion|Section' \
	  && echo "WARNING: sensitive strings found" || echo "OK: no sensitive strings"
	@echo "--- compiler ident check ---"
	@objdump -h $(NAME).x64.o | grep -i 'rdata.*zzz' \
	  && echo "WARNING: .rdata$$zzz compiler ident present" || echo "OK: no compiler ident section"

clean:
	rm -f *.o *.exe

.PHONY: all test verify clean
