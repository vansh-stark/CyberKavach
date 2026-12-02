"""Write a small synthetic PCAP fixture without sending any traffic."""
from pathlib import Path
from scapy.all import Ether, IP, TCP, UDP, Raw, wrpcap

def packets():
    result=[]
    for i in range(4):
        a='192.0.2.10'; b='198.51.100.20'
        for j,(src,dst,sport,dport,flags,payload) in enumerate([
            (a,b,41000+i,80,'S',b''),(b,a,80,41000+i,'SA',b''),
            (a,b,41000+i,80,'PA',b'GET / HTTP/1.0\r\n\r\n'),
            (b,a,80,41000+i,'PA',b'HTTP/1.0 200 OK\r\n\r\ndemo'),
            (a,b,41000+i,80,'FA',b''),(b,a,80,41000+i,'FA',b'')]):
            p=Ether()/IP(src=src,dst=dst)/TCP(sport=sport,dport=dport,flags=flags,window=8192)/Raw(payload)
            p.time=1700000000+i+j*.05
            result.append(p)
    p=Ether()/IP(src='192.0.2.10',dst='198.51.100.53')/UDP(sport=51000,dport=53)/Raw(b'fixture')
    p.time=1700000005
    result.append(p)
    return result

if __name__=='__main__':
    path=Path(__file__).resolve().parent.parent/'captures'/'demo-generated.pcap'
    wrpcap(str(path),packets())
    print(f'Wrote {path}; synthetic fixture only; no packets transmitted.')
