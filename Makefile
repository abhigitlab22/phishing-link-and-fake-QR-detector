CC     := gcc
CFLAGS := -std=c11 -D_WIN32_WINNT=0x0601 -Wall -Wextra -Werror -O2
LIBS   := -lzbar -lws2_32 -lwinhttp -lm

SRCS   := url_check.c net_check.c qr_check.c

all: scanner.exe

scanner.exe: main.c $(SRCS) scanner.h
	$(CC) $(CFLAGS) -o $@ main.c $(SRCS) $(LIBS)

test: test.c $(SRCS) scanner.h
	$(CC) $(CFLAGS) -o test_runner.exe test.c $(SRCS) $(LIBS)
	./test_runner.exe

clean:
	rm -f scanner.exe test_runner.exe
