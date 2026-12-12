CC ?= gcc
CFLAGS ?= -O2 -g -Wall -Wextra -std=c11 -D_GNU_SOURCE -pthread
LDFLAGS ?= -pthread

SRCS := main.c config.c util.c sha256.c netlink.c scanner.c integrity.c \
	report.c sdk_server.c watcher.c
OBJS := $(SRCS:.c=.o)
TARGET := hpycd

.PHONY: all clean install

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS) $(LDFLAGS)

%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<

install: $(TARGET)
	install -d $(DESTDIR)/usr/sbin
	install -m 0755 $(TARGET) $(DESTDIR)/usr/sbin/$(TARGET)

clean:
	rm -f $(OBJS) $(TARGET)
