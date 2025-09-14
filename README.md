## Requirements
- GCC (GNU Compiler Collection)
- `libpcap` development package  
  (on Ubuntu/Debian: `sudo apt-get install libpcap-dev`)

---

## Compilation

Build both client and server using the provided Makefile:
```bash
make
````

This produces two executables:

* `Client`
* `Server`

---

## Usage

### 1. Start the server

Run the server first. It listens on UDP port `9999` by default.

```bash
./Server
```

You should see:

```
Server running... waiting for packets
```

### 2. Run the client

The client reads DNS packets from the provided `0.pcap` file, appends the custom header, and sends them to the server.

```bash
./Client
```

---

## Example Output

When running together, the server prints the processed packet details:

```
Custom header: 14253001 | Domain: www.example.com | Resolved IP: 192.168.1.12
Custom header: 14253102 | Domain: api.test.org     | Resolved IP: 192.168.1.8
```

* **Custom header** → `[HH][MM][SS][ID]`
* **Domain** → extracted from DNS query
* **Resolved IP** → chosen from IP pool based on hour and query ID

---

## Notes

* The client uses `0.pcap` as the input file. Replace this file with your own DNS capture if needed.
* Server resolution is simulated: IPs are selected from a static pool (`192.168.1.1` → `192.168.1.15`) based on predefined rules (morning/afternoon/night).
* For simplicity, the server currently **prints results** instead of sending real DNS replies.

---

```
```
