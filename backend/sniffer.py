import threading
import time
import math
import collections
from scapy.all import sniff, DNS, DNSQR, IP
from datetime import datetime

class PacketSniffer:
    def __init__(self):
        self.running = False
        self.thread = None
        self.logs = []
        self.stats = {
            "total_queries": 0,
            "suspicious_queries": 0,
            "start_time": None,
            "qpm": 0,
            "nxdomain_count": 0,
            "query_types": collections.defaultdict(int),
            "top_domains": []
        }
        self.query_history = collections.deque(maxlen=1000)
        self.domain_counter = collections.Counter()

    def calculate_entropy(self, string):
        """Calculates the Shannon entropy of a string."""
        if not string:
            return 0
        prob = [float(string.count(c)) / len(string) for c in dict.fromkeys(list(string))]
        entropy = - sum([p * math.log(p) / math.log(2.0) for p in prob])
        return entropy

    def detect_tunnel(self, domain):
        """Heuristic detection logic with Risk Scoring."""
        reasons = []
        is_suspicious = False
        score = 0
        
        # 1. High Entropy
        entropy = self.calculate_entropy(domain)
        if entropy > 4.1:
            reasons.append(f"High Entropy ({entropy:.2f})")
            score += 50
            is_suspicious = True

        # 2. Long Query Length
        if len(domain) > 50:
            reasons.append(f"Long Query ({len(domain)} chars)")
            score += 40
            is_suspicious = True
            
        # 3. Very Long Query (likely hex/base64 payload)
        if len(domain) > 120:
            score += 10
            
        # Cap score at 100
        score = min(score, 100)
            
        return is_suspicious, reasons, entropy, score

    def packet_callback(self, packet):
        if not self.running:
            return

        if packet.haslayer(DNS):
            # Check for NXDOMAIN (Response)
            if packet.haslayer(DNS) and packet[DNS].qr == 1: # Response
                if packet[DNS].rcode == 3: # NXDOMAIN
                    self.stats["nxdomain_count"] += 1
                return # Don't process responses further for query stats

            # Process Queries
            if packet.haslayer(DNSQR):
                try:
                    query = packet[DNSQR].qname.decode('utf-8').rstrip('.')
                    qtype_num = packet[DNSQR].qtype
                    qtype = self.get_qtype_name(qtype_num)
                    
                    src_ip = packet[IP].src if packet.haslayer(IP) else "Unknown"
                    dst_ip = packet[IP].dst if packet.haslayer(IP) else "Unknown"
                    
                    timestamp = datetime.now().strftime("%H:%M:%S")
                    
                    is_suspicious, reasons, entropy, score = self.detect_tunnel(query)
                    
                    self.stats["total_queries"] += 1
                    self.stats["query_types"][qtype] += 1
                    self.query_history.append(time.time())
                    self.domain_counter[query] += 1
                    self.stats["top_domains"] = self.domain_counter.most_common(5)
                    
                    # Update QPM
                    now = time.time()
                    while self.query_history and now - self.query_history[0] > 60:
                        self.query_history.popleft()
                    self.stats["qpm"] = len(self.query_history)

                    # Log every query for the table, but mark suspicious ones
                    log_entry = {
                        "id": len(self.logs) + 1,
                        "timestamp": timestamp,
                        "source": src_ip,
                        "destination": dst_ip,
                        "type": qtype,
                        "domain": query,
                        "status": "Suspicious" if is_suspicious else "Safe",
                        "reason": ", ".join(reasons) if reasons else "Normal Traffic",
                        "entropy": round(entropy, 2),
                        "score": score,
                        "details": "View"
                    }
                    
                    if is_suspicious:
                        self.stats["suspicious_queries"] += 1
                    
                    self.logs.append(log_entry)
                    if len(self.logs) > 200:
                        self.logs.pop(0)
                        
                except Exception as e:
                    pass

    def get_qtype_name(self, qtype_num):
        types = {1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA'}
        return types.get(qtype_num, str(qtype_num))

    def start_sniffing(self):
        if not self.running:
            self.running = True
            self.stats["start_time"] = time.time()
            self.thread = threading.Thread(target=self._sniff_thread)
            self.thread.daemon = True
            self.thread.start()

    def _sniff_thread(self):
        sniff(filter="udp port 53", prn=self.packet_callback, store=0, stop_filter=lambda x: not self.running)

    def stop_sniffing(self):
        self.running = False
        if self.thread:
            self.thread.join(timeout=1)

    def reset_data(self):
        self.logs = []
        self.stats = {
            "total_queries": 0,
            "suspicious_queries": 0,
            "start_time": None if not self.running else time.time(),
            "qpm": 0,
            "nxdomain_count": 0,
            "query_types": collections.defaultdict(int),
            "top_domains": []
        }
        self.query_history.clear()
        self.domain_counter.clear()

    def simulate_attack(self):
        """Generates a fake suspicious DNS query for testing."""
        fake_domains = [
            "verylongsubdomainwithrandomcharactersxyz123456789.tunnel.com",
            "a83921839128391283912839.malicious.net",
            "exfiltration.data.stealing.system.critical.info.org"
        ]
        import random
        domain = random.choice(fake_domains)
        timestamp = datetime.now().strftime("%H:%M:%S")
        is_suspicious, reasons, entropy, score = self.detect_tunnel(domain)
        
        # Simulate stats update
        self.stats["total_queries"] += 1
        self.stats["suspicious_queries"] += 1
        self.stats["query_types"]["TXT"] += 1
        
        log_entry = {
            "id": len(self.logs) + 1,
            "timestamp": timestamp,
            "source": "192.168.1.105",
            "destination": "8.8.8.8",
            "type": "TXT",
            "domain": domain,
            "status": "Suspicious",
            "reason": ", ".join(reasons) + " (Simulated)",
            "entropy": round(entropy, 2),
            "score": score,
            "details": "View"
        }
        self.logs.append(log_entry)

    def process_pcap(self, pcap_file):
        """Process a PCAP file for offline analysis."""
        try:
            from scapy.all import rdpcap
            packets = rdpcap(pcap_file)
            packet_count = 0
            
            for packet in packets:
                if packet.haslayer(DNS) and packet.haslayer(DNSQR):
                    # Process each DNS query packet
                    self.packet_callback(packet)
                    packet_count += 1
            
            return packet_count
        except Exception as e:
            print(f"Error processing PCAP: {e}")
            return 0
