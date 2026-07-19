#!/usr/bin/env python3
"""
Simple TCP Port Scanner
Author: Cybersecurity Learner / Student Project
Description: A beginner-friendly, multi-functional TCP port scanner that resolves 
             hostnames, scans user-defined ranges or specific lists of ports, 
             identifies common services, and outputs results to the console and a file.
"""

from datetime import datetime
import json
import os
import socket
import sys
import time

# Configurable global timeout in seconds for socket connection attempts
SOCKET_TIMEOUT = 1.0


def clear_screen():
    """Clears the terminal screen depending on the operating system."""
    os.system("cls" if os.name == "nt" else "clear")


def get_service_name(port: int) -> str:
    """
    Looks up the common service name for a given port.
    Uses Python's built-in mapping, falling back to a manual dictionary
    for common cybersecurity assessment ports if not found system-wide.
    """
    try:
        return socket.getservbyport(port, "tcp").upper()
    except (OSError, OverflowError):
        # Fallback common dictionary for standard ports if system lookup fails
        common_services = {
            20: "FTP-DATA",
            21: "FTP",
            22: "SSH",
            23: "TELNET",
            25: "SMTP",
            53: "DNS",
            80: "HTTP",
            110: "POP3",
            143: "IMAP",
            443: "HTTPS",
            445: "MICROSOFT-DS",
            3306: "MYSQL",
            3389: "RDP",
            8080: "HTTP-PROXY",
        }
        return common_services.get(port, "UNKNOWN")


def resolve_target(target: str) -> str:
    """
    Resolves a domain name hostname to an IPv4 address.
    
    Args:
        target (str): The domain name or IP address string.
        
    Returns:
        str: The resolved IPv4 address, or None if resolution fails.
    """
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        print(f"\n[ERROR] Could not resolve hostname/IP: {target}")
        return None


def scan_single_port(ip: str, port: int) -> bool:
    """
    Attempts to establish a raw TCP connection to a specific port on a target IP.
    
    Args:
        ip (str): The target IP address.
        port (int): The port number to test.
        
    Returns:
        bool: True if the port is open (connection successful), False otherwise.
    """
    try:
        # Create a socket object using IPv4 (AF_INET) and TCP (SOCK_STREAM)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            # Set a timeout so the script doesn't hang indefinitely on closed/filtered ports
            s.settimeout(SOCKET_TIMEOUT)
            # Connect_ex returns an error code instead of throwing an exception
            result = s.connect_ex((ip, port))
            # 0 indicates a successful connection (Port is OPEN)
            if result == 0:
                return True
            return False
    except Exception:
        return False


def parse_ports_input() -> list:
    """
    Prompts the user to define their scanning target scope.
    Supports either an inclusive range (e.g., 20-100) or comma-separated lists (e.g., 22,80,443).
    
    Returns:
        list: A sorted list of unique integer ports to scan.
    """
    while True:
        print("\nChoose Port Scope Option:")
        print("1. Scan a Range (e.g., 20-500)")
        print("2. Scan Specific Ports (e.g., 22,80,443,3389)")
        choice = input("Select option (1 or 2): ").strip()

        if choice == "1":
            range_str = input("Enter port range (format: start-end): ").strip()
            try:
                start, end = map(int, range_str.split("-"))
                if 1 <= start <= 65535 and 1 <= end <= 65535 and start <= end:
                    return list(range(start, end + 1))
                print("[!] Invalid range values. Ports must be between 1 and 65535.")
            except ValueError:
                print("[!] Format error. Please use 'start-end' (e.g., 20-80).")

        elif choice == "2":
            ports_str = input("Enter comma-separated ports: ").strip()
            try:
                ports = [int(p.strip()) for p in ports_str.split(",") if p.strip()]
                # Validate numbers are valid ports
                valid_ports = [p for p in ports if 1 <= p <= 65535]
                if valid_ports:
                    return sorted(list(set(valid_ports)))
                print("[!] No valid port numbers provided.")
            except ValueError:
                print("[!] Format error. Please use numbers separated by commas.")
        else:
            print("[!] Invalid selection. Please choose 1 or 2.")


def save_results_to_file(target: str, resolved_ip: str, open_ports: list, duration: float):
    """
    Saves the final port scan report summary into a text file report.
    """
    filename = f"scan_report_{resolved_ip}.txt"
    try:
        with open(filename, "w") as f:
            f.write("=" * 40 + "\n")
            f.write("        PORT SCANNER REPORT\n")
            f.write("=" * 40 + "\n")
            f.write(f"Timestamp   : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"Target Host : {target}\n")
            f.write(f"Resolved IP : {resolved_ip}\n")
            f.write("-" * 40 + "\n")
            if open_ports:
                for port, service in open_ports:
                    f.write(f"[OPEN] Port {port:<5} -> {service}\n")
            else:
                f.write("No open ports discovered.\n")
            f.write("-" * 40 + "\n")
            f.write(f"Total Open Ports: {len(open_ports)}\n")
            f.write(f"Time Taken      : {duration:.2f} seconds\n")
        print(f"\n[INFO] Scan results successfully saved to file: {filename}")
    except IOError as e:
        print(f"\n[ERROR] Failed to write scan results to file: {e}")


def main():
    """Main function controlling program configuration, execution flow, and rendering."""
    clear_screen()
    print("=" * 40)
    print("        SIMPLE PORT SCANNER")
    print("=" * 40)

    # 1. Target Intake and Resolution
    target = input("Enter target hostname or IP address (e.g., scanme.nmap.org): ").strip()
    if not target:
        print("[ERROR] Target input cannot be empty.")
        sys.exit(1)

    print("[*] Resolving target hostname...")
    resolved_ip = resolve_target(target)
    if not resolved_ip:
        sys.exit(1)

    # 2. Scope Definition Configuration
    ports_to_scan = parse_ports_input()
    
    print("\n" + "=" * 40)
    print(f"Target Host : {target}")
    print(f"IP Address  : {resolved_ip}")
    print(f"Total Ports : {len(ports_to_scan)}")
    print("=" * 40)
    print(f"\nScanning started at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")

    open_ports = []
    start_time = time.time()

    # 3. Execution Engine
    try:
        for index, port in enumerate(ports_to_scan, 1):
            # Print an in-place progress message updates in terminal console
            print(f"[*] Scanning port {port}... ({index}/{len(ports_to_scan)})", end="\r", flush=True)
            
            is_open = scan_single_port(resolved_ip, port)
            if is_open:
                service = get_service_name(port)
                # Clear line and print the open status flag permanently
                print(f"\033[K[OPEN] Port {port:<5} -> {service}")
                open_ports.append((port, service))
                
        # Clear the residual trailing runtime status update line
        print("\033[K", end="", flush=True)

    except KeyboardInterrupt:
        # Graceful handling for termination keys sequence interrupt (Ctrl+C)
        print("\n\n[!] User Interrupted Scan execution via keyboard termination event. Exiting...")
        sys.exit(0)

    end_time = time.time()
    elapsed_time = end_time - start_time

    # 4. Reporting Delivery Output
    print("\n" + "-" * 40)
    print("Scan Completed")
    print("-" * 40)
    print(f"Total Open Ports : {len(open_ports)}")
    print(f"Time Taken       : {elapsed_time:.2f} seconds")
    print("-" * 40)

    # 5. Output persisting
    save_choice = input("\nDo you want to save these results to a file? (y/n): ").strip().lower()
    if save_choice == "y" or save_choice == "yes":
        save_results_to_file(target, resolved_ip, open_ports, elapsed_time)
        
    print("\nThank you for using Simple Port Scanner!")


if __name__ == "__main__":
    main()