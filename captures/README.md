# PCAP replay files

Place `.pcap` or `.pcapng` files here and click **Refresh PCAP files** in the dashboard.
Alternatively set `CYBERKAVACH_PCAP_DIR` to an existing capture folder before starting
the backend. No packet data is transmitted onto the network during replay.

Official source: https://www.unb.ca/cic/datasets/ids-2017.html

- Monday-WorkingHours.pcap: benign activity (about 11 GB).
- Tuesday-WorkingHours.pcap: FTP/SSH brute force mixed with benign activity.
- Wednesday-workingHours.pcap: DoS/Heartbleed mixed with benign activity.
- Thursday-WorkingHours.pcap: web attacks/infiltration mixed with benign activity.
- Friday-WorkingHours.pcap: bot, port scan and DDoS mixed with benign activity (about 8.3 GB).

Choose raw PCAP downloads, not `.pcap_ISCX.csv` files (those are extracted flows).
For a first demonstration, use Monday and Friday. A daily attack capture also
contains benign traffic; the filename is not a label for every packet or flow.
Replaying CIC-IDS2017 is a demonstration, not independent evaluation, since our
model was trained on flow records from those same captures.

`demo-generated.pcap`, when created with `tools/make_demo_pcap.py`, is a small
synthetic protocol fixture to test the software. It is not a real attack dataset,
and its predictions must not be presented as detection accuracy.
