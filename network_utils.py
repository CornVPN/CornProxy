# network_utils.py
import socket
import struct
import threading
import logging
from typing import Tuple, Optional

# Security constants for DNS tunnel
MAX_DNS_PACKET_SIZE = 512  # Standard DNS max size
MAX_DNS_RESPONSE_SIZE = 4096  # Maximum allowed response size
DNS_TIMEOUT = 5  # Timeout for DNS operations
MAX_CONCURRENT_DNS_QUERIES = 100  # Rate limiting for DNS queries

class DNSTunnel:
    def __init__(self, listen_port: int = 5353, upstream: Tuple[str, int] = ("1.1.1.1", 853)):
        self.listen_port = listen_port
        self.upstream = upstream
        self.sock: Optional[socket.socket] = None
        self.running = False
        self.query_count = 0
        self.query_lock = threading.Lock()
        
    def start(self):
        self.running = True
        self.sock = create_dual_stack_socket(socket.SOCK_DGRAM)
        self.sock.bind(("::", self.listen_port))
        
        logging.info(f"[+] DNS Tunnel active on UDP :{self.listen_port} → TCP {self.upstream[0]}:{self.upstream[1]}")
        threading.Thread(target=self._listen_loop, daemon=True).start()
        
    def stop(self):
        self.running = False
        if self.sock:
            self.sock.close()
            
    def _listen_loop(self):
        while self.running:
            try:
                data, addr = self.sock.recvfrom(MAX_DNS_PACKET_SIZE)
                
                # Rate limiting check
                with self.query_lock:
                    if self.query_count >= MAX_CONCURRENT_DNS_QUERIES:
                        logging.warning(f"DNS rate limit exceeded for {addr}")
                        continue
                    self.query_count += 1
                
                threading.Thread(
                    target=self._forward_tcp, 
                    args=(data, addr), 
                    daemon=True
                ).start()
            except OSError:
                if not self.running: break
            except Exception as e:
                logging.debug(f"DNS Tunnel recv error: {e}")
                
    def _forward_tcp(self, query: bytes, client_addr: tuple):
        tcp_sock = None
        try:
            # Validate DNS packet size
            if len(query) > MAX_DNS_PACKET_SIZE:
                logging.warning(f"Oversized DNS packet from {client_addr}: {len(query)} bytes")
                return
            
            # Basic DNS packet validation (minimum header size)
            if len(query) < 12:
                logging.warning(f"Invalid DNS packet from {client_addr}: too short")
                return
            
            tcp_query = struct.pack(">H", len(query)) + query
            
            tcp_sock = socket.create_connection(self.upstream, timeout=DNS_TIMEOUT)
            tcp_sock.settimeout(DNS_TIMEOUT)
            tcp_sock.sendall(tcp_query)
            
            
            length_data = tcp_sock.recv(2)
            if len(length_data) < 2: 
                return
            resp_length = struct.unpack(">H", length_data)[0]
            
            # Validate response size to prevent DoS
            if resp_length > MAX_DNS_RESPONSE_SIZE:
                logging.warning(f"Oversized DNS response: {resp_length} bytes")
                return
            
            response = b""
            while len(response) < resp_length:
                chunk = tcp_sock.recv(min(resp_length - len(response), 1024))
                if not chunk: 
                    break
                response += chunk
                
            self.sock.sendto(response, client_addr)
            
        except Exception as e:
            logging.debug(f"DNS TCP forward failed for {client_addr}: {e}")
        finally:
            if tcp_sock:
                tcp_sock.close()
            # Decrement query count
            with self.query_lock:
                if self.query_count > 0:
                    self.query_count -= 1


def create_dual_stack_socket(sock_type: int = socket.SOCK_STREAM) -> socket.socket:
    """
    Создает IPv6 сокет с поддержкой Dual-Stack (принимает и IPv4, и IPv6).
    Автоматически настраивает SO_REUSEADDR.
    """
    sock = socket.socket(socket.AF_INET6, sock_type)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    except (AttributeError, OSError):
        logging.warning("IPV6_V6ONLY not supported, IPv4-mapped connections may fail")
        
    return sock
