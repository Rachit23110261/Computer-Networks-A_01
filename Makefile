CC = gcc
CFLAGS = -Wall -O2

# Targets
all: Server Client

Server: Server.c
	$(CC) $(CFLAGS) -o Server Server.c

Client: Client.c
	$(CC) $(CFLAGS) -o Client Client.c -lpcap

# Clean up
clean:
	rm -f Server Client *.o
