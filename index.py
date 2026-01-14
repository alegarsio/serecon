from scapy.all import sniff

def paket_masuk(paket):
    print(f'[{paket[0][1].src}] -> [{paket[0][1].dst}]')

# Menggunakan nama domain (host)
sniff(filter="host www.example.com", prn=paket_masuk, count=5)
