CC ?= gcc
CFLAGS ?= -O2 -g -Wall -Wextra -std=c11 -D_GNU_SOURCE
TARGET := hpycctl
SDK := ../sdk/libhpyc_sdk.a

.PHONY: all clean install

all: $(TARGET)

$(TARGET): hpycctl.c $(SDK)
	$(CC) $(CFLAGS) -o $@ hpycctl.c $(SDK)

install: $(TARGET)
	install -d $(DESTDIR)/usr/bin
	install -m 0755 $(TARGET) $(DESTDIR)/usr/bin/$(TARGET)

clean:
	rm -f $(TARGET)
