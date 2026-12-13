CC      ?= cc
CFLAGS  ?= -O2
CFLAGS  += -Wall -Wextra -std=c11 -I.

all: aes_test test_aes aes_cli

aes_test: main.c aes.c aes.h
	$(CC) $(CFLAGS) -o $@ main.c aes.c

test_aes: test_aes.c aes.c aes.h
	$(CC) $(CFLAGS) -o $@ test_aes.c aes.c

aes_cli: aes_cli.c aes.c aes.h
	$(CC) $(CFLAGS) -o $@ aes_cli.c aes.c

test: test_aes aes_test aes_cli
	./test_aes
	./aes_test
	sh ./test_cli.sh

clean:
	rm -f aes_test test_aes aes_cli *.o

.PHONY: all test clean
