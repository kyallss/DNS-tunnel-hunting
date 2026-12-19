P6 - DNS Tunnel Hunting - PCAP handoff (Participant 1 -> Participant 2)
======================================================================
Lab: 2 VMs, VirtualBox Internal Network (intnet), isolated, no internet egress during attacks.
  server/attacker : Kali 2026.3,  eth0   = 10.6.6.10
  victim          : Ubuntu 25.10, enp0s3 = 10.6.6.20
Capture: tcpdump, filter 'udp port 53'. Attacks captured on server eth0; benign on victim NAT iface.
Tool versions: dnscat2 commit 42f8d783488836c0e24ff25571684170be0a0cc2 ; iodine 0.7.0

1) p6_dnscat2.pcap   LABEL = ATTACK (dnscat2)
   domain dc.lab, direct mode (TXT/CNAME/MX); 626 pkts, ~316 s
   exfil: secret.txt (2704 B) via dnscat2 'download'
   signature: long (~240 char) high-entropy hex labels under dc.lab

2) p6_iodine.pcap    LABEL = ATTACK (iodine)
   domain io.lab, server tunnel 10.7.0.1 / victim 10.7.0.2; 144 pkts, ~188 s
   exfil: secret.txt (2704 B) via nc over the tunnel
   signature: NULL records (type 10) under io.lab + iodine codec-probe handshake

3) p6_benign.pcap    LABEL = BENIGN
   normal browsing + apt DNS via NAT resolver; 576 pkts, ~256 s
   no dc.lab / io.lab, short readable domains only -> use for false-positive rate

Ground truth: #1,#2 = positive (tunnel), #3 = negative (benign).
Note: Kali shows capture times in UTC, Ubuntu in local (UTC+6) - normalise if needed.
