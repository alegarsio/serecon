# app_folder/utils.py
import subprocess
import platform
import nmap
from pythonping import ping as execute_ping 
import requests
import ipaddress
from app_folder.models.open_port import OpenPort
import nmap
import datetime
from app_folder import db
import socket


import dns.resolver
import dns.reversename
from flask import current_app



SCAPY_AVAILABLE = False
try:
    from scapy.all import sniff, IP, TCP, UDP, Ether,ARP,srp # Import layer yang dibutuhkan
    from collections import Counter
    SCAPY_AVAILABLE = True
except ImportError:
    logger_scapy_utils = current_app.logger if current_app else print
    logger_scapy_utils("PERINGATAN (utils.py): Pustaka Scapy tidak ditemukan. Fitur analisis trafik dengan Scapy tidak akan berfungsi.")

def get_host_type(ip_addr_str):
    try:
        ip_obj = ipaddress.ip_address(ip_addr_str)
        return 'local' if ip_obj.is_private else 'public'
    except ValueError:
        return 'unknown' 


def get_logger_util():
    """ Helper untuk mendapatkan logger Flask atau fallback ke print. """
    if current_app:
        return current_app.logger
    else:
        import logging
        logger_instance = logging.getLogger("app_folder.utils") # Beri nama logger
        if not logger_instance.handlers: # Hindari duplikasi handler jika dipanggil berkali-kali
            handler = logging.StreamHandler()
            formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')
            handler.setFormatter(formatter)
            logger_instance.addHandler(handler)
            logger_instance.setLevel(logging.INFO)
        return logger_instance


def get_geolocation_for_ip(ip_address: str):
    """
    Mendapatkan data geolokasi (latitude, longitude) untuk alamat IP publik.
    Menggunakan ip-api.com.
    """
    try:
        ip_obj = ipaddress.ip_address(ip_address)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified:
            print(f"IP address {ip_address} is private/local, skipping geolocation.")
            return None, None
    except ValueError:
        print(f"Invalid IP address format: {ip_address}")
        return None, None # Invalid IP

    api_url = f"http://ip-api.com/json/{ip_address}?fields=status,message,lat,lon"
    
    try:
        response = requests.get(api_url, timeout=5) 
        response.raise_for_status()
        data = response.json()

        if data.get("status") == "success":
            return data.get("lat"), data.get("lon")
        else:
            print(f"Geolocation API error for {ip_address}: {data.get('message', 'Unknown error')}")
            return None, None
    except requests.exceptions.RequestException as e:
        print(f"Error saat menghubungi Geolocation API untuk {ip_address}: {e}")
        return None, None
    except ValueError: # JSONDecodeError
        print(f"Error decoding JSON response from Geolocation API for {ip_address}")
        return None, None


def ping_host(ip_address: str, count: int = 3, timeout: int = 1) -> dict:
    """
    Melakukan ping ke alamat IP untuk mengecek status dan latency.
    Mengembalikan dict: {"status": "up"|"down"|"error", "avg_latency_ms": float|None, "message": str}
    """
    result = {"status": "error", "avg_latency_ms": None, "message": ""}
    try:
        response_list = execute_ping(ip_address, count=count, timeout=timeout, verbose=False)
        if response_list.success:
            result["status"] = "up"
            # Ambil rtt_avg_ms jika ada, jika tidak None
            avg_latency = response_list.rtt_avg_ms 
            result["avg_latency_ms"] = round(avg_latency, 2) if avg_latency is not None else None
            result["message"] = f"Host is up, avg latency: {result['avg_latency_ms']} ms" if result['avg_latency_ms'] is not None else "Host is up, latency not available"
        else:
            result["status"] = "down"
            result["message"] = "Host is down or no reply within timeout."
    except Exception as e:
        result["status"] = "error"
        result["message"] = f"Error saat ping {ip_address}: {str(e)}"
        print(f"Error saat ping {ip_address}: {str(e)}")
    return result


def detect_os_nmap(ip_address: str) -> str:
    """
    Mendeteksi Sistem Operasi host menggunakan Nmap.
    Membutuhkan Nmap terinstall dan mungkin hak akses root untuk hasil akurat.
    """
    nm = nmap.PortScanner()
    os_result = "Unknown"
    print(f"Starting Nmap OS detection for {ip_address}...")
    try:
        scan_output = nm.scan(hosts=ip_address, arguments='-O -T4')
        
        if ip_address not in nm.all_hosts() or not nm[ip_address].state() == 'up':
            print(f"Nmap: Host {ip_address} is down or not responding to scan.")
            return "Host Down (Nmap)"

        if 'osmatch' in nm[ip_address] and nm[ip_address]['osmatch']:
            # Ambil hasil terbaik (pertama atau dengan akurasi tertinggi)
            best_match = sorted(nm[ip_address]['osmatch'], key=lambda x: int(x['accuracy']), reverse=True)[0]
            os_name_parts = []
            if best_match['osclass']:
                for osc in best_match['osclass']:
                    if osc.get('osfamily'): os_name_parts.append(osc.get('osfamily'))
                    if osc.get('osgen'): os_name_parts.append(osc.get('osgen'))
                    break # Ambil dari osclass pertama saja
            if not os_name_parts and best_match.get('name'):
                 os_name_parts.append(best_match.get('name'))

            os_result = " ".join(filter(None, os_name_parts)) if os_name_parts else "Not Detected"
            if best_match.get('accuracy'):
                 os_result += f" (Acc: {best_match.get('accuracy')}%)"
            
            print(f"Nmap OS for {ip_address}: {os_result}")
        else:
            print(f"Nmap: No OS match found for {ip_address}.")
            os_result = "Not Detected"
            
    except nmap.nmap.PortScannerError as e:
        # Ini bisa terjadi jika nmap tidak ada di PATH atau error nmap lainnya
        print(f"Nmap PortScannerError for {ip_address}: {str(e)}")
        if "root privileges" in str(e).lower() or "operation not permitted" in str(e).lower():
             os_result = "Error (Nmap: Root Privileges Required)"
        else:
            os_result = "Error (Nmap Not Found or Scan Failed)"
    except KeyError:
        print(f"Nmap OS detection: No OS match or host key not found for {ip_address} in scan results.")
        os_result = "Not Detected"
    except Exception as e:
        print(f"General error in Nmap OS detection for {ip_address}: {str(e)}")
        os_result = f"Error (Nmap: {type(e).__name__})"
        
    return os_result
def scan_and_save_ports(host_db_instance, nmap_arguments='-sS -T4 -F --reason'):
    """
    Memindai port pada sebuah host menggunakan Nmap dan menyimpan/memperbarui hasilnya
    ke tabel OpenPorts.

    Args:
        host_db_instance: Instance objek Host dari SQLAlchemy.
        nmap_arguments: String argumen Nmap untuk pemindaian port.
    Returns:
        dict: Berisi status sukses/error, pesan, dan detail port yang diproses.
    """
    nm = nmap.PortScanner()
    ip_address = host_db_instance.ip_address
    host_id_db = host_db_instance.host_id
    ports_processed_summary = []
    scan_start_time = datetime.datetime.utcnow()

    print(f"[{scan_start_time.strftime('%Y-%m-%d %H:%M:%S')}] Memulai Nmap port scan untuk {ip_address} (ID: {host_id_db}) dengan argumen: {nmap_arguments}...")
    
    try:
        # PERHATIAN: -sS (SYN scan) biasanya membutuhkan hak akses root/administrator.
        # Jika Flask tidak berjalan sebagai root, nmap mungkin otomatis beralih ke -sT (TCP connect scan)
        # atau gagal untuk beberapa operasi.
        scan_data = nm.scan(hosts=ip_address, arguments=nmap_arguments)

        if ip_address not in nm.all_hosts() or nm[ip_address].state() != 'up':
            message = f"Nmap: Host {ip_address} tidak aktif atau tidak merespons pemindaian port."
            print(f"  -> {message}")
            # Update status host di tabel Hosts jika Nmap menyatakan down
            if host_db_instance.status != 'down':
                host_db_instance.status = 'down'
                host_db_instance.updated_at = datetime.datetime.utcnow()
                # db.session.add(host_db_instance) # Akan di-add oleh pemanggil jika perlu
            return {"status": "host_down", "message": message, "ports": ports_processed_summary, "new_host_status": host_db_instance.status}

        # Jika host UP menurut Nmap, pastikan status di DB juga UP
        if host_db_instance.status != 'up':
            host_db_instance.status = 'up'
            host_db_instance.updated_at = datetime.datetime.utcnow()
            # db.session.add(host_db_instance)

        processed_ports_in_scan = set() 

        for proto in nm[ip_address].all_protocols():
            if proto not in ['tcp', 'udp']:
                continue

            lports = nm[ip_address][proto].keys()
            for port_num_str in lports: 
                port_num = int(port_num_str)
                port_details = nm[ip_address][proto][port_num]
                current_port_state = port_details.get('state', 'unknown').lower()

                if current_port_state not in ['open', 'closed', 'filtered']:
                    # print(f"  Port {port_num}/{proto} dengan state '{current_port_state}' dilewati.")
                    continue 
                
                processed_ports_in_scan.add((port_num, proto))

                service_name = port_details.get('name', '')
                service_version = port_details.get('version', '')
                
                existing_port_entry = OpenPort.query.filter_by(
                    host_id=host_id_db,
                    port_number=port_num,
                    protocol=proto
                ).first()

                action_taken = ""
                if existing_port_entry:
                    if (existing_port_entry.state != current_port_state or
                        existing_port_entry.service_name != service_name or
                        existing_port_entry.service_version != service_version):
                        
                        existing_port_entry.state = current_port_state
                        existing_port_entry.service_name = service_name
                        existing_port_entry.service_version = service_version
                        action_taken = "updated"
                    
                    existing_port_entry.last_seen = scan_start_time 
                    db.session.add(existing_port_entry)
                    if not action_taken: action_taken = "seen_again"
                else: 
                    new_port_entry = OpenPort(
                        host_id=host_id_db,
                        port_number=port_num,
                        protocol=proto,
                        state=current_port_state,
                        service_name=service_name,
                        service_version=service_version,
                        first_seen=scan_start_time,
                        last_seen=scan_start_time
                    )
                    db.session.add(new_port_entry)
                    action_taken = "added"
                
                if action_taken:
                    ports_processed_summary.append({
                        "port": port_num, "protocol": proto, 
                        "state": current_port_state, "action": action_taken, "service": service_name
                    })
        
        # Logika untuk menandai port yang tidak lagi terdeteksi (misalnya jika scope scan berubah)
        # bisa ditambahkan di sini jika diperlukan. Untuk saat ini, kita fokus pada yang terdeteksi.

        message = f"Pemindaian port untuk {ip_address} selesai. {len(ports_processed_summary)} status port diproses/diperbarui."
        print(f"  -> {message}")
        return {"status": "success", "message": message, "ports": ports_processed_summary, "new_host_status": host_db_instance.status}

    except nmap.nmap.PortScannerError as e:
        message = f"Nmap PortScannerError untuk {ip_address}: {str(e)}. Pastikan Nmap terinstall."
        if "root privileges" in str(e).lower():
            message += " Beberapa jenis scan Nmap membutuhkan hak akses root."
        print(f"  -> {message}")
        return {"status": "error_nmap", "message": message, "ports": ports_processed_summary, "new_host_status": host_db_instance.status}
    except Exception as e:
        message = f"Error umum saat pemindaian port untuk {ip_address}: {str(e)}"
        print(f"  -> {message}")
        return {"status": "error_general", "message": message, "ports": ports_processed_summary, "new_host_status": host_db_instance.status}

 # Modul untuk socket programming

# ... (fungsi ping_host, execute_traceroute, analyze_traffic_tshark, scan_and_save_ports, dll. yang sudah ada) ...

def check_port_socket(host_ip: str, port: int, timeout: float = 0.5) -> dict:
    """
    Mengecek apakah sebuah port TCP terbuka pada host tertentu menggunakan socket.

    Args:
        host_ip (str): Alamat IP host yang akan dicek.
        port (int): Nomor port yang akan dicek.
        timeout (float): Waktu timeout koneksi dalam detik.

    Returns:
        dict: Berisi status port ("open", "closed", "error") dan pesan.
    """
    result = {"host": host_ip, "port": port, "status": "error", "service": "unknown", "message": ""}
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout) # Atur timeout koneksi

        # Coba hubungkan ke host dan port
        connection_result = sock.connect_ex((host_ip, port))

        if connection_result == 0:
            result["status"] = "open"
            result["message"] = f"Port {port}/TCP terbuka."
            try:
                # Coba dapatkan nama layanan (ini mungkin tidak selalu akurat atau tersedia)
                result["service"] = socket.getservbyport(port, "tcp")
            except OSError:
                result["service"] = "unknown" # Jika nama layanan tidak ditemukan
        else:
            result["status"] = "closed" # Atau bisa juga "filtered" jika tidak ada respons sama sekali, tapi socket.connect_ex biasanya mengembalikan error code
            result["message"] = f"Port {port}/TCP tertutup atau tidak dapat dijangkau (kode: {connection_result})."
        
        sock.close()

    except socket.gaierror: # Error resolusi alamat (getaddrinfo error)
        result["message"] = f"Error: Tidak dapat me-resolve hostname/IP {host_ip}."
        result["status"] = "error_resolve"
    except socket.timeout:
        result["message"] = f"Error: Koneksi ke {host_ip}:{port} timeout setelah {timeout} detik."
        result["status"] = "error_timeout"
    except ConnectionRefusedError: # Khusus untuk koneksi ditolak
        result["status"] = "closed" # Port ada tapi menolak koneksi
        result["message"] = f"Port {port}/TCP ditolak koneksinya (Connection Refused)."
    except Exception as e:
        result["message"] = f"Error umum saat socket scan ke {host_ip}:{port}: {str(e)}"
        print(f"Socket scan error: {e}")

    return result

def get_host_latency_from_ping(host_db_instance, ping_count: int = 3, ping_timeout: int = 1) -> dict:
   
    if not host_db_instance or not hasattr(host_db_instance, 'ip_address'):
        message = "Invalid host instance provided to get_host_latency_from_ping."
        print(f"Error: {message}")
        return {"status": "error", "avg_latency_ms": None, "message": message}

    ip_address = host_db_instance.ip_address
    
    print(f"[{datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] Memulai ping latency check untuk {ip_address} (Host ID: {host_db_instance.host_id})...")
    
    ping_result = ping_host(ip_address, count=ping_count, timeout=ping_timeout)
    
    print(f"[{datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] Hasil ping latency check untuk {ip_address}: {ping_result}")
    
    return ping_result


def dns_enumerate(hostname_or_ip):
    """
    Melakukan enumerasi DNS untuk hostname atau reverse DNS lookup untuk IP.
    Mengembalikan dictionary berisi berbagai record DNS.
    """
    logger = current_app.logger if current_app else print
    logger.info(f"DNS_ENUM: Memulai enumerasi untuk input: {hostname_or_ip}")
    results = {
        "query": hostname_or_ip,
        "a_records": [],
        "aaaa_records": [],
        "mx_records": [],
        "ns_records": [],
        "cname_records": [],
        "ptr_records": [], 
        "primary_ip": None, 
        "resolved_hostname": None,
        "errors": []
    }

    try:
        # Cek apakah input adalah IP address
        ip_obj = ipaddress.ip_address(hostname_or_ip)
        logger.info(f"DNS_ENUM: Input '{hostname_or_ip}' terdeteksi sebagai IP address.")
        # Jika ya, lakukan reverse DNS lookup (PTR)
        try:
            rev_name = dns.reversename.from_address(str(ip_obj))
            logger.debug(f"DNS_ENUM: Mencoba PTR lookup untuk {rev_name}")
            ptr_answers = dns.resolver.resolve(rev_name, "PTR")
            for rdata in ptr_answers:
                resolved_name = str(rdata.target).rstrip('.')
                results["ptr_records"].append(resolved_name)
                logger.debug(f"DNS_ENUM: PTR record ditemukan: {resolved_name}")
            if results["ptr_records"]:
                results["resolved_hostname"] = results["ptr_records"][0]
        except dns.resolver.NXDOMAIN:
            results["errors"].append(f"Tidak ada PTR record (NXDOMAIN) untuk IP {hostname_or_ip}.")
            logger.warning(f"DNS_ENUM: NXDOMAIN untuk PTR lookup IP {hostname_or_ip}")
        except dns.resolver.NoAnswer:
            results["errors"].append(f"Tidak ada jawaban untuk query PTR IP {hostname_or_ip}.")
            logger.warning(f"DNS_ENUM: NoAnswer untuk PTR lookup IP {hostname_or_ip}")
        except Exception as e_ptr:
            results["errors"].append(f"Error saat PTR lookup untuk {hostname_or_ip}: {str(e_ptr)}")
            logger.error(f"DNS_ENUM: Exception saat PTR lookup untuk {hostname_or_ip}: {e_ptr}", exc_info=True)
        
        if ip_obj.version == 4:
            results["a_records"].append(str(ip_obj))
            results["primary_ip"] = str(ip_obj)
        elif ip_obj.version == 6:
            results["aaaa_records"].append(str(ip_obj))
        
        logger.info(f"DNS_ENUM: Selesai untuk input IP. Hasil: {results}")
        return results

    except ValueError:
        # Jika bukan IP, anggap sebagai hostname dan lakukan forward lookup
        target_hostname = hostname_or_ip.rstrip('.')
        logger.info(f"DNS_ENUM: Input '{target_hostname}' dianggap sebagai hostname. Memulai forward lookup...")

        # Prioritaskan A record untuk mendapatkan primary_ip
        try:
            logger.debug(f"DNS_ENUM: Mencoba A record untuk {target_hostname}")
            a_answers = dns.resolver.resolve(target_hostname, 'A')
            for rdata in a_answers:
                ip = str(rdata.address)
                results["a_records"].append(ip)
                if results["primary_ip"] is None: # Ambil A record pertama sebagai primary IP
                    results["primary_ip"] = ip
                    logger.info(f"DNS_ENUM: Primary IP (A record) ditemukan untuk {target_hostname}: {ip}")
            if not results["a_records"]:
                 logger.warning(f"DNS_ENUM: Tidak ada A record ditemukan untuk {target_hostname} setelah query berhasil (NoAnswer).")
                 results["errors"].append(f"Tidak ada A record ditemukan untuk {target_hostname}.")


        except dns.resolver.NXDOMAIN:
            logger.warning(f"DNS_ENUM: Hostname {target_hostname} tidak ditemukan (NXDOMAIN).")
            results["errors"].append(f"Hostname {target_hostname} tidak ditemukan.")
        except dns.resolver.NoAnswer:
            logger.warning(f"DNS_ENUM: Tidak ada A record (NoAnswer) untuk {target_hostname}.")
            results["errors"].append(f"Tidak ada A record ditemukan untuk {target_hostname}.")
        except dns.resolver.LifetimeTimeout:
            logger.error(f"DNS_ENUM: Timeout saat query A record untuk {target_hostname}.")
            results["errors"].append(f"Timeout saat query A record untuk {target_hostname}.")
        except Exception as e_a:
            logger.error(f"DNS_ENUM: Error umum saat query A record untuk {target_hostname}: {e_a}", exc_info=True)
            results["errors"].append(f"Error query A record: {str(e_a)}")

        # Jika primary_ip sudah didapatkan, lanjutkan dengan record lain
        if results["primary_ip"]:
            record_types_secondary = ['AAAA', 'MX', 'NS', 'CNAME']
            for rtype in record_types_secondary:
                try:
                    logger.debug(f"DNS_ENUM: Mencoba {rtype} record untuk {target_hostname}")
                    answers = dns.resolver.resolve(target_hostname, rtype)
                    for rdata in answers:
                        if rtype == 'AAAA':
                            results["aaaa_records"].append(str(rdata.address))
                        elif rtype == 'MX':
                            results["mx_records"].append({"priority": rdata.preference, "exchange": str(rdata.exchange).rstrip('.')})
                        elif rtype == 'NS':
                            results["ns_records"].append(str(rdata.target).rstrip('.'))
                        elif rtype == 'CNAME':
                            results["cname_records"].append(str(rdata.target).rstrip('.'))
                except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                    logger.info(f"DNS_ENUM: Record {rtype} tidak ditemukan atau tidak ada jawaban untuk {target_hostname}.")
                except dns.resolver.LifetimeTimeout:
                    results["errors"].append(f"Timeout saat query {rtype} untuk {target_hostname}.")
                    logger.error(f"DNS_ENUM: Timeout saat query {rtype} untuk {target_hostname}.")
                except Exception as e_dns_other:
                    logger.error(f"DNS_ENUM: Error saat query {rtype} untuk {target_hostname}: {e_dns_other}", exc_info=True)
                    results["errors"].append(f"Error query {rtype}: {str(e_dns_other)}")
            
            results["mx_records"].sort(key=lambda x: x["priority"])
        
        logger.info(f"DNS_ENUM: Selesai untuk input hostname. Hasil: {results}")
    return results


def get_mac_address_scapy(ip_address: str, timeout: int = 1, retry: int = 2, interface: str = None) -> str | None:
    """
    Mencoba mendapatkan MAC address dari IP address di jaringan lokal menggunakan ARP ping dengan Scapy.
    Hanya efektif untuk host di segmen jaringan lokal yang sama.
    Membutuhkan hak akses root/administrator.

    Args:
        ip_address (str): Alamat IP target di jaringan lokal.
        timeout (int): Timeout untuk respons ARP dalam detik.
        retry (int): Jumlah percobaan ulang.
        interface (str, optional): Nama interface jaringan yang akan digunakan untuk mengirim paket. 
                                   Jika None, Scapy akan mencoba memilihnya secara otomatis.

    Returns:
        str: MAC address jika ditemukan (dalam format XX:XX:XX:XX:XX:XX), atau None jika tidak.
    """
    logger = get_logger_util()
    if not SCAPY_AVAILABLE:
        logger.warning(f"SCAPY_MAC_DETECT: Scapy tidak tersedia, tidak dapat mendeteksi MAC untuk {ip_address}.")
        return None

    try:
        ip_obj = ipaddress.ip_address(ip_address)
        if not ip_obj.is_private: # Hanya coba ARP untuk IP privat/lokal
            logger.info(f"SCAPY_MAC_DETECT: IP {ip_address} bukan alamat privat, ARP ping tidak akan efektif.")
            return None
    except ValueError:
        logger.warning(f"SCAPY_MAC_DETECT: Input '{ip_address}' bukan alamat IP yang valid untuk ARP scan.")
        return None

    logger.info(f"SCAPY_MAC_DETECT: Mencoba mendapatkan MAC address untuk {ip_address} menggunakan Scapy ARP...")
    
    arp_request = Ether(dst="ff:ff:ff:ff:ff:ff")/ARP(pdst=ip_address)
    
    try:
        # Menggunakan srp1 untuk mendapatkan hanya paket pertama yang menjawab (lebih efisien)
        # Atau srp untuk mendapatkan semua paket yang menjawab dan tidak menjawab
        answered_packet = srp(arp_request, timeout=timeout, retry=retry, verbose=False, iface=interface, multi=False) # multi=False untuk srp1-like behavior
        
        if answered_packet and answered_packet[0]: # answered_packet a
            received_packet = answered_packet[0][0][1] # Akses paket yang diterima dari pasangan pertama
            if ARP in received_packet and received_packet[ARP].op == 2: # Pastikan ini adalah ARP reply (is-at)
                mac_address = received_packet[ARP].hwsrc
                logger.info(f"SCAPY_MAC_DETECT: MAC address ditemukan untuk {ip_address}: {mac_address}")
                return mac_address.upper() # Kembalikan dalam format uppercase
            else:
                logger.warning(f"SCAPY_MAC_DETECT: Paket diterima dari {ip_address} tapi bukan ARP reply yang valid.")
        else:
            logger.warning(f"SCAPY_MAC_DETECT: Tidak ada respons ARP diterima dari {ip_address} setelah {retry+1} percobaan.")
            
    except OSError as e_os: 
        logger.error(f"SCAPY_MAC_DETECT: OSError saat mengirim paket ARP untuk {ip_address} (kemungkinan masalah hak akses atau interface tidak valid): {e_os}")
    except Exception as e_srp: 
        logger.error(f"SCAPY_MAC_DETECT: Exception umum saat srp untuk {ip_address}: {e_srp}", exc_info=True)
    
    return None


def capture_and_analyze_traffic_scapy(target_ip: str, duration: int = 10, interface: str = None, packet_count: int = 100):
    """
    Menangkap paket yang melibatkan target_ip menggunakan Scapy dan melakukan analisis dasar.
    Membutuhkan hak akses root/administrator.

    Args:
        target_ip (str): Alamat IP target yang trafiknya ingin dianalisis.
        duration (int): Durasi maksimum sniffing dalam detik.
        interface (str, optional): Nama interface jaringan untuk sniffing.
        packet_count (int): Jumlah maksimum paket yang akan ditangkap sebelum durasi habis.

    Returns:
        dict: Berisi hasil analisis atau pesan error.
    """
    logger = get_logger_util()
    if not SCAPY_AVAILABLE or not Counter: # Pastikan Counter juga ada
        logger.warning(f"SCAPY_TRAFFIC: Scapy atau Collections tidak tersedia, tidak dapat menganalisis trafik untuk {target_ip}.")
        return {"error": "Pustaka Scapy/Collections tidak tersedia di server.", "data": None}

    logger.info(f"SCAPY_TRAFFIC: Memulai capture trafik untuk {target_ip} selama {duration}s (maks {packet_count} pkt) di interface '{interface or 'default'}'.")
    
    packets_captured = []
    
    try:
        ipaddress.ip_address(target_ip) 
        bpf_filter = f"host {target_ip}"
    except ValueError:
        logger.error(f"SCAPY_TRAFFIC: Alamat IP target tidak valid: {target_ip}")
        return {"error": f"Alamat IP target tidak valid: {target_ip}", "data": None}

    capture_start_time = datetime.datetime.now()
    try:
        def process_packet_for_analysis(packet):
            packets_captured.append(packet)
            # Untuk menghindari capture yang terlalu lama jika trafik sangat tinggi sebelum timeout
            if len(packets_captured) >= packet_count:
                return True # Menghentikan sniff jika packet_count tercapai
            # Cek juga durasi secara manual di sini jika perlu, karena timeout sniff kadang tidak presisi
            if (datetime.datetime.now() - capture_start_time).total_seconds() > duration + 2: # Tambah buffer sedikit
                return True # Menghentikan sniff jika durasi terlampaui
            return False # Lanjutkan sniffing

        sniff(iface=interface, filter=bpf_filter, prn=None, stop_filter=process_packet_for_analysis, store=0, timeout=duration)
        
        logger.info(f"SCAPY_TRAFFIC: Capture selesai. {len(packets_captured)} paket ditangkap untuk {target_ip}.")

    except OSError as e_os:
        logger.error(f"SCAPY_TRAFFIC: OSError saat sniffing (kemungkinan masalah hak akses atau interface '{interface}' tidak valid): {e_os}")
        return {"error": f"OSError saat sniffing: {e_os}. Pastikan hak akses root/admin dan interface valid.", "data": None}
    except Exception as e_sniff:
        logger.error(f"SCAPY_TRAFFIC: Exception umum saat sniffing: {e_sniff}", exc_info=True)
        return {"error": f"Exception saat sniffing: {str(e_sniff)}", "data": None}

    if not packets_captured:
        logger.info(f"SCAPY_TRAFFIC: Tidak ada paket yang ditangkap untuk {target_ip} dengan filter '{bpf_filter}'.")
        return {"message": "Tidak ada paket yang cocok ditangkap dalam durasi/jumlah yang ditentukan.", "data": {"total_packets_captured": 0}}

    # Analisis Dasar
    protocol_counts = Counter()
    ip_conversations = Counter() 
    total_bytes = 0

    for pkt in packets_captured:
        total_bytes += len(pkt)
        if IP in pkt: # Pastikan layer IP ada
            src_ip = pkt[IP].src
            dst_ip = pkt[IP].dst
            proto_num = pkt[IP].proto
            
            dst_port = 0 
            protocol_name = f"IP_Proto_{proto_num}" # Default jika bukan TCP/UDP/ICMP

            if TCP in pkt:
                protocol_counts['TCP'] += 1
                dst_port = pkt[TCP].dport
                protocol_name = "TCP"
            elif UDP in pkt:
                protocol_counts['UDP'] += 1
                dst_port = pkt[UDP].dport
                protocol_name = "UDP"
            elif proto_num == 1: # ICMP
                 protocol_counts['ICMP'] +=1
                 protocol_name = "ICMP"
            else:
                protocol_counts[protocol_name] += 1 # Hitung protokol IP lainnya
            
            if src_ip == target_ip or dst_ip == target_ip: # Pastikan target IP terlibat
                # Untuk top conversation, kita bisa buat key yang lebih generik
                # (ip_a, ip_b, port_b, proto) di mana ip_a < ip_b
                ip_pair = tuple(sorted((src_ip, dst_ip)))
                # Jika target adalah src, maka port_b adalah dst_port. Jika target adalah dst, port_b adalah dst_port juga.
                # Ini mungkin perlu disesuaikan tergantung apa yang ingin Anda lihat sebagai "percakapan"
                key_conv = (ip_pair[0], ip_pair[1], dst_port, protocol_name)
                ip_conversations[key_conv] += 1
    
    analysis_results = {
        "target_ip": target_ip,
        "capture_duration_actual": (datetime.datetime.now() - capture_start_time).total_seconds(),
        "total_packets_captured": len(packets_captured),
        "total_bytes_captured": total_bytes,
        "protocol_distribution": dict(protocol_counts.most_common(5)),
        "top_conversations": []
    }

    for conv_key, count in ip_conversations.most_common(5):
        analysis_results["top_conversations"].append({
            "ip_a": conv_key[0],
            "ip_b": conv_key[1],
            "port_on_b_or_dst": conv_key[2] if conv_key[2] != 0 else "N/A",
            "protocol": conv_key[3],
            "packet_count": count
        })
        
    logger.info(f"SCAPY_TRAFFIC: Analisis selesai untuk {target_ip}.")
    return {"message": "Analisis trafik Scapy selesai.", "data": analysis_results}
