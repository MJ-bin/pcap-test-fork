CPPFLAGS += -I../assets/libnet/include
LDLIBS += -lpcap

all: pcap-test

pcap-test: pcap-test.c

clean:
	rm -f pcap-test *.o
