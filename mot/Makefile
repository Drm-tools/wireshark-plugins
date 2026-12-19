LIBS=-ldl -lc $(shell pkg-config --libs glib-2.0)
CFLAGS+=-fpic -Wall -g
CFLAGS+=$(shell pkg-config --cflags glib-2.0 wireshark)
OBJS=packet-mot.o
mot.so : $(OBJS)
	$(CC) -shared -Wl,-soname,$@ -Wl,-export-dynamic  -Wl,--discard-none -o $@ $(LIBS) $^
clean:
	rm -f mot.so packet-mot.o
