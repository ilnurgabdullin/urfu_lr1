import asyncio
import pyshark
import pandas as pd
import re

loop = asyncio.new_event_loop()
asyncio.set_event_loop(loop)

TSHARK_PATH = r"C:\Program Files\Wireshark\tshark.exe"

capture = pyshark.FileCapture(
    'my_data.pcapng',
    display_filter='dns',
    tshark_path=TSHARK_PATH,
    eventloop=loop
)

dns_data = []

for packet in capture:
    try:
        dns_data.append({
            'time': packet.sniff_time,
            'src_ip': packet.ip.src,
            'dst_ip': packet.ip.dst,
            'query': packet.dns.qry_name
        })
    except AttributeError:
        continue

capture.close()

df = pd.DataFrame(dns_data)

if df.empty:
    print("DNS-запросы не найдены.")
    exit()

print(f"\nВсего DNS-запросов: {len(df)}")


print("\nСамые частые:")
domain_counts = df['query'].value_counts()
print(domain_counts.head(5))

suspicious_domains = domain_counts[domain_counts > 20]
if not suspicious_domains.empty:
    print("\nчастые домены:")
    print(suspicious_domains)

print("\nПроверка на DGA-домены:")

def is_suspicious_domain(domain):
    if not isinstance(domain, str):
        return False
    long_domain = len(domain) > 30
    random_pattern = bool(re.search(r'[a-z0-9]{15,}', domain))
    return long_domain or random_pattern

mask = df['query'].apply(is_suspicious_domain)
dga_domains = df[mask]

if not dga_domains.empty:
    print("подозрительные домены:")
    print(*dga_domains['query'].unique())
else:
    print("DGA-домены не обнаружены.")


print("\nзапросы к DNS:")
ip_counts = df['src_ip'].value_counts()
print(ip_counts.head(10))

suspicious_ips = ip_counts[ip_counts > 50]

if not suspicious_ips.empty:
    print("\nслишком много запросов:")
    print(suspicious_ips)


df.to_csv("dns_analysis.csv")
