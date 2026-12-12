CC ?= gcc
AR ?= ar
CFLAGS ?= -O2 -g -Wall -Wextra -std=c11

.PHONY: all clean install

all: libhpyc_sdk.a example_client

libhpyc_sdk.a: hpyc_sdk.o
	$(AR) rcs $@ $^

hpyc_sdk.o: hpyc_sdk.c hpyc_sdk.h
	$(CC) $(CFLAGS) -c -o $@ hpyc_sdk.c

example_client: example_client.c libhpyc_sdk.a
	$(CC) $(CFLAGS) -o $@ example_client.c -L. -lhpyc_sdk

install: libhpyc_sdk.a
	install -d $(DESTDIR)/usr/include/hpyc
	install -m 0644 hpyc_sdk.h $(DESTDIR)/usr/include/hpyc/
	install -d $(DESTDIR)/usr/lib
	install -m 0644 libhpyc_sdk.a $(DESTDIR)/usr/lib/

clean:
	rm -f *.o libhpyc_sdk.a example_client
