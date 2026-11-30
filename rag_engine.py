import os
import json
import re
import urllib.request
import urllib.error

# User-configured default fallback key if not set in environment
DEFAULT_GEMINI_API_KEY = "AQ.Ab8RN6J3y76E2VH_OUIQL60IlFwcbGuHEq0eMMiQm49uBKFg6w"

# --- DOMAIN KNOWLEDGE BASE: THREAT INTEL & REMEDIATION PLAYBOOKS ---
THREAT_KNOWLEDGE_BASE = {
    "neptune": {
        "name": "Neptune (TCP SYN Flood)",
        "category": "Denial of Service (DoS)",
        "mitre_id": "T1498.001",
        "mitre_name": "Network Denial of Service: Direct Network Flood",
        "severity": "CRITICAL",
        "description": "Attacker initiates a massive barrage of TCP SYN packets with forged or unresponsive source IP addresses without completing the three-way handshake (sending ACK). This exhausts the server's SYN backlog queue (TCP half-open connection table), rendering the host unable to accept legitimate incoming connections.",
        "indicators": {
            "protocol_type": "tcp",
            "flag": "S0",
            "serror_rate": "> 0.8",
            "dst_host_srv_serror_rate": "> 0.8"
        },
        "impact": "Service degradation, complete network connection starvation, high CPU interrupts in network stack, dropped legitimate TCP sessions.",
        "remediation": [
            "Enable TCP SYN cookies immediately: sysctl -w net.ipv4.tcp_syncookies=1",
            "Increase TCP SYN backlog buffer: sysctl -w net.ipv4.tcp_max_syn_backlog=4096",
            "Reduce SYN-ACK retry count: sysctl -w net.ipv4.tcp_synack_retries=2",
            "Rate-limit incoming TCP SYN packets: iptables -A INPUT -p tcp --syn -m limit --limit 10/s --limit-burst 20 -j ACCEPT",
            "Drop excessive TCP SYN floods: iptables -A INPUT -p tcp --syn -j DROP"
        ]
    },
    "smurf": {
        "name": "Smurf Attack (ICMP Broadcast Amplification)",
        "category": "Denial of Service (DoS)",
        "mitre_id": "T1498.001",
        "mitre_name": "Network Denial of Service: Reflection Amplification Flood",
        "severity": "CRITICAL",
        "description": "Attacker transmits ICMP Echo Request (ping) packets spoofed with the victim's IP address to network broadcast addresses. Every active device on the intermediary network sends an ICMP Echo Reply back to the victim, magnifying traffic by a factor of 100x-1000x.",
        "indicators": {
            "protocol_type": "icmp",
            "service": "ecr_i",
            "count": "> 200",
            "same_srv_rate": "1.0"
        },
        "impact": "Network bandwidth saturation, gateway interface congestion, packet loss across the entire local subnet.",
        "remediation": [
            "Disable response to ICMP broadcast requests: sysctl -w net.ipv4.icmp_echo_ignore_broadcasts=1",
            "Ignore bogus ICMP error messages: sysctl -w net.ipv4.icmp_ignore_bogus_error_responses=1",
            "Throttle ICMP ingress rates: iptables -A INPUT -p icmp -m limit --limit 1/s --limit-burst 5 -j ACCEPT",
            "Configure border router: no ip directed-broadcast on all network interfaces"
        ]
    },
    "teardrop": {
        "name": "Teardrop (Malformed IP Fragment Overlap)",
        "category": "Denial of Service (DoS)",
        "mitre_id": "T1499",
        "mitre_name": "Endpoint Denial of Service: OS Kernel Crash",
        "severity": "HIGH",
        "description": "Attacker sends fragmented IP packets where the second fragment contains an overlapping payload offset smaller than the previous fragment's size. Vulnerable TCP/IP reassembly routines fail to compute remaining lengths properly, leading to kernel panics or reassembly deadlocks.",
        "indicators": {
            "wrong_fragment": "> 0",
            "protocol_type": "udp or tcp"
        },
        "impact": "Host OS kernel freeze, unexpected reboot, system service failure.",
        "remediation": [
            "Drop overlapping or abnormal IP fragments: iptables -A INPUT -f -j DROP",
            "Enable strict IP defragmentation in firewall connection tracking: iptables -A PREROUTING -t raw -j CT --notrack",
            "Upgrade host kernel to the latest patched LTS distribution."
        ]
    },
    "pod": {
        "name": "Ping of Death (Oversized ICMP)",
        "category": "Denial of Service (DoS)",
        "mitre_id": "T1499",
        "mitre_name": "Endpoint Denial of Service: Buffer Overflow",
        "severity": "HIGH",
        "description": "Attacker sends malicious ICMP echo packets that, when reassembled from fragments, exceed the maximum IPv4 packet size of 65,535 bytes, overflowing network memory buffers.",
        "indicators": {
            "protocol_type": "icmp",
            "wrong_fragment": "> 0"
        },
        "impact": "Buffer overflow in IP stack, system freeze, memory corruption.",
        "remediation": [
            "Filter fragmented ICMP packets: iptables -A INPUT -p icmp -f -j DROP",
            "Drop ICMP packets exceeding standard MTU: iptables -A INPUT -p icmp -m length --length 1500:65535 -j DROP",
            "Verify network interface MTU configuration: ip link set eth0 mtu 1500"
        ]
    },
    "portsweep": {
        "name": "Portsweep (Port Scanning Reconnaissance)",
        "category": "Probe / Reconnaissance",
        "mitre_id": "T1046",
        "mitre_name": "Network Service Discovery",
        "severity": "MEDIUM",
        "description": "Attacker sweeps a single target host across hundreds or thousands of ports to map listening services, open daemons, and potential vulnerability vectors.",
        "indicators": {
            "diff_srv_rate": "> 0.5",
            "dst_host_diff_srv_rate": "> 0.5",
            "dst_host_count": "> 100"
        },
        "impact": "Information disclosure of running service versions, preliminary intelligence gathering for subsequent exploitation.",
        "remediation": [
            "Blacklist the scanning IP address: iptables -A INPUT -s <attacker_ip> -j DROP",
            "Deploy Fail2Ban with portscan jail or configure psad (Port Scan Attack Detector).",
            "Drop TCP scan flags (NULL, XMAS, FIN): iptables -A INPUT -p tcp --tcp-flags ALL NONE -j DROP",
            "Enforce default-deny firewall policy on all unused TCP/UDP ports."
        ]
    },
    "ipsweep": {
        "name": "IPsweep (Host Discovery Probe)",
        "category": "Probe / Reconnaissance",
        "mitre_id": "T1046",
        "mitre_name": "Network Service Discovery: Sweep",
        "severity": "MEDIUM",
        "description": "Attacker probes an entire IP address range or subnet looking for responsive live hosts using ICMP echo, TCP SYN, or UDP probes.",
        "indicators": {
            "dst_host_count": "> 200",
            "diff_srv_rate": "> 0.7",
            "count": "> 50"
        },
        "impact": "Discovery of internal network topology, active assets, and unmanaged perimeter systems.",
        "remediation": [
            "Disable ICMP responses on edge gateways: iptables -A INPUT -p icmp --icmp-type echo-request -j DROP",
            "Enable network egress filtering to restrict internal topology mapping.",
            "Alert SOC via SIEM rule when a single IP queries > 20 distinct destination IPs in 60s."
        ]
    },
    "nmap": {
        "name": "Nmap Network Mapping Probe",
        "category": "Probe / Reconnaissance",
        "mitre_id": "T1046",
        "mitre_name": "Network Service Discovery: Active Scanner",
        "severity": "MEDIUM",
        "description": "Automated security scanner or penetration tester fingerprinting operating systems and service versions using crafted TCP window sizes, SYN/ACK sequences, and banners.",
        "indicators": {
            "protocol_type": "tcp",
            "flag": "REJ or RSTO",
            "diff_srv_rate": "> 0.6"
        },
        "impact": "Exposes open services, weak protocol versions, and potential zero-day vulnerabilities.",
        "remediation": [
            "Block source IP with iptables or firewall ACL.",
            "Hide service banners and version disclosures in Apache/Nginx/SSH configs.",
            "Configure honeypot / tarpit to slow down aggressive scanners."
        ]
    },
    "satan": {
        "name": "Satan / Vulnerability Probe",
        "category": "Probe / Reconnaissance",
        "mitre_id": "T1595.002",
        "mitre_name": "Active Scanning: Vulnerability Scanning",
        "severity": "MEDIUM",
        "description": "Broad-spectrum probe checking for known system weaknesses (unrestricted NFS shares, TFTP access, Sendmail exploits).",
        "indicators": {
            "dst_host_diff_srv_rate": "> 0.7",
            "service": "various unprivileged ports"
        },
        "impact": "Identifies misconfigured services ready for immediate remote compromise.",
        "remediation": [
            "Audit exposed services and shut down legacy protocols (TFTP, Telnet, Rsh).",
            "Enable host-based firewall: ufw default deny incoming; ufw allow 22/tcp; ufw allow 80,443/tcp",
            "Apply security patches to all publicly facing services."
        ]
    },
    "guess_passwd": {
        "name": "Guess Password / Brute Force (R2L)",
        "category": "Remote-to-Local (R2L)",
        "mitre_id": "T1110.001",
        "mitre_name": "Brute Force: Password Guessing",
        "severity": "HIGH",
        "description": "Attacker performs dictionary attacks or credential stuffing against remote authentication daemons (SSH, FTP, Telnet, HTTP basic auth).",
        "indicators": {
            "num_failed_logins": "> 3",
            "service": "ssh, ftp, or telnet",
            "logged_in": 0
        },
        "impact": "Unauthorized account takeover, subsequent lateral movement or privilege escalation.",
        "remediation": [
            "Install and enable Fail2Ban: fail2ban-client set sshd banip <attacker_ip>",
            "Enforce account lockout policy after 5 failed attempts via pam_faillock / pam_tally2.",
            "Disable root login over SSH: PermitRootLogin no in /etc/ssh/sshd_config",
            "Require public key authentication and Multi-Factor Authentication (MFA)."
        ]
    },
    "warezclient": {
        "name": "Warezclient (Unauthorized File Download/Transfer)",
        "category": "Remote-to-Local (R2L)",
        "mitre_id": "T1048",
        "mitre_name": "Exfiltration Over Alternative Protocol",
        "severity": "MEDIUM",
        "description": "Attacker downloads pirated software, malware tools, or unauthorized files through an insecure FTP server.",
        "indicators": {
            "service": "ftp or ftp_data",
            "is_guest_login": 1
        },
        "impact": "Storage exhaustion, hosting illegal materials, egress bandwidth consumption.",
        "remediation": [
            "Disable anonymous and guest FTP logins.",
            "Restrict FTP directories with chroot jail.",
            "Transition all file transfers to secure SFTP with key-based authentication."
        ]
    },
    "buffer_overflow": {
        "name": "Buffer Overflow (Privilege Escalation U2R)",
        "category": "User-to-Root (U2R)",
        "mitre_id": "T1068",
        "mitre_name": "Exploitation for Privilege Escalation",
        "severity": "CRITICAL",
        "description": "Local user exploits a memory corruption flaw in a setuid root binary to overwrite return pointers and spawn an unauthorized root shell.",
        "indicators": {
            "root_shell": 1,
            "num_root": "> 0",
            "num_compromised": "> 0"
        },
        "impact": "Complete compromise of host machine, arbitrary kernel/system level execution, persistent backdoor installation.",
        "remediation": [
            "Immediately terminate offending shell process: kill -9 <pid>",
            "Isolate compromised host from corporate network VLAN.",
            "Audit SUID/SGID binaries: find / -perm /6000 -type f 2>/dev/null",
            "Verify Address Space Layout Randomization (ASLR): sysctl -w kernel.randomize_va_space=2",
            "Mount temporary filesystems with noexec, nosuid: mount -o remount,noexec,nosuid /tmp"
        ]
    },
    "rootkit": {
        "name": "Rootkit Installation & Execution (U2R)",
        "category": "User-to-Root (U2R)",
        "mitre_id": "T1014",
        "mitre_name": "Rootkit / Kernel Module Hijacking",
        "severity": "CRITICAL",
        "description": "Malicious code injected into user-space libraries or kernel modules (LKM) to hide processes, network sockets, files, and maintain privileged persistence.",
        "indicators": {
            "root_shell": 1,
            "num_root": "> 0",
            "su_attempted": 1
        },
        "impact": "Total loss of system trust, concealed attacker activity, undetectable eavesdropping.",
        "remediation": [
            "Quarantine host immediately and preserve memory image for forensic analysis.",
            "Run rootkit verification tools: rkhunter --check and chkrootkit",
            "Verify binary hashes against package manager checksums: rpm -Va or debsums -c",
            "Prepare clean rebuild from trusted golden image."
        ]
    },
    "normal": {
        "name": "Normal Baseline Traffic",
        "category": "Benign",
        "mitre_id": "None",
        "mitre_name": "Authorized Network Traffic",
        "severity": "LOW",
        "description": "Standard legitimate network communication following RFC protocols, completing handshakes (flag SF), and maintaining regular session durations.",
        "indicators": {
            "flag": "SF",
            "logged_in": 1,
            "serror_rate": 0.0
        },
        "impact": "No threat detected; normal operations.",
        "remediation": [
            "Continue routine continuous monitoring.",
            "Ensure baseline traffic metrics are logged in SIEM for anomaly detection."
        ]
    }
}


def retrieve_security_context(query: str, attack_type: str = None, packet_data: dict = None) -> list:
    """
    RAG Retrieval Step: Scores and extracts relevant threat intel & playbooks from the knowledge base.
    """
    query_lower = (query or "").lower()
    attack_lower = (attack_type or "").lower()
    packet = packet_data or {}
    
    scored_items = []
    
    for key, data in THREAT_KNOWLEDGE_BASE.items():
        score = 0.0
        
        # Match attack_type directly
        if attack_lower:
            if key in attack_lower or attack_lower in key:
                score += 15.0
            if data["name"].lower() in attack_lower:
                score += 15.0
            if data["category"].lower() in attack_lower:
                score += 5.0
                
        # Match query text
        if query_lower:
            if key in query_lower:
                score += 10.0
            for term in [data["name"].lower(), data["category"].lower(), data["mitre_id"].lower()]:
                if term in query_lower:
                    score += 8.0
            # Keyword matching
            words = set(re.findall(r'\w+', query_lower))
            db_words = set(re.findall(r'\w+', data["description"].lower() + " " + " ".join(data["remediation"]).lower()))
            common_words = words.intersection(db_words)
            score += len(common_words) * 1.5

        # Match packet features
        flag = str(packet.get("flag", "")).upper()
        protocol = str(packet.get("protocol_type", "")).lower()
        serror = float(packet.get("serror_rate", 0.0) or 0.0)
        wrong_frag = float(packet.get("wrong_fragment", 0.0) or 0.0)
        root_shell = int(packet.get("root_shell", 0) or 0)
        num_failed = int(packet.get("num_failed_logins", 0) or 0)

        if key == "neptune" and (flag == "S0" or serror > 0.5):
            score += 12.0
        if key == "smurf" and protocol == "icmp":
            score += 10.0
        if key == "teardrop" and wrong_frag > 0:
            score += 14.0
        if key in ["buffer_overflow", "rootkit"] and root_shell == 1:
            score += 12.0
        if key == "guess_passwd" and num_failed > 0:
            score += 12.0
        if key == "normal" and flag == "SF" and serror == 0.0:
            score += 4.0

        scored_items.append((score, data))

    # Sort descending by relevance score
    scored_items.sort(key=lambda x: x[0], reverse=True)
    
    # Return top matches (if top score > 0, return top 1-2, otherwise fallback to top item)
    results = [item[1] for item in scored_items if item[0] > 0]
    if not results:
        results = [THREAT_KNOWLEDGE_BASE["neptune"]] # Default fallback
    return results[:2]


def call_llm(prompt: str, system_prompt: str, api_key: str = None) -> tuple[str, str]:
    """
    Calls the configured LLM API (Google GenAI or OpenRouter) with automatic fallback.
    Returns: (generated_text, model_identifier)
    """
    key = api_key or os.getenv("GEMINI_API_KEY", DEFAULT_GEMINI_API_KEY)
    
    # 1. Direct Google GenAI API (supports AQ..., AIza..., or any direct Google AI Studio key):
    if not (key.startswith("sk-or-") or (key.startswith("sk-") and not key.startswith("AQ."))):
        from google import genai
        client = genai.Client(api_key=key)
        full_prompt = f"{system_prompt}\n\nUser Request:\n{prompt}"
        for model_name in ["gemini-3.5-flash", "gemini-3.5-flash-lite", "gemini-3.8-flash"]:
            try:
                response = client.models.generate_content(
                    model=model_name,
                    contents=full_prompt
                )
                if response and response.text:
                    return response.text, f"{model_name} (Direct Google GenAI)"
            except Exception as e:
                print(f"[WARN] Google GenAI ({model_name}) call failed: {e}")
                continue

    # 2. If key is an OpenRouter key (starts with sk-or- or sk-):
    if key.startswith("sk-or-") or key.startswith("sk-"):
        # Models to try in sequence
        models_to_try = [
            "google/gemini-2.5-flash",
            "inclusionai/ling-3.2-flash:free",
            "google/gemma-4-26b-a4b-it:free",
            "meta-llama/llama-3.3-70b-instruct:free"
        ]
        for model_name in models_to_try:
            try:
                req = urllib.request.Request(
                    "https://openrouter.ai/api/v1/chat/completions",
                    headers={
                        "Authorization": f"Bearer {key}",
                        "Content-Type": "application/json",
                        "HTTP-Referer": "http://localhost:5000",
                        "X-Title": "ML-IDS Threat Intelligence RAG"
                    },
                    data=json.dumps({
                        "model": model_name,
                        "messages": [
                            {"role": "system", "content": system_prompt},
                            {"role": "user", "content": prompt}
                        ],
                        "temperature": 0.2,
                        "max_tokens": 800
                    }).encode("utf-8")
                )
                with urllib.request.urlopen(req, timeout=12) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
                    text = data["choices"][0]["message"]["content"]
                    if text:
                        return text, f"{model_name} (OpenRouter)"
            except Exception as e:
                # Silently try next model if 402/404
                continue

    # 3. High-Quality Local RAG Expert Engine Fallback (Zero external failure risk)
    return None, "ML-IDS Local RAG Engine"


def query_rag_engine(query: str = "", attack_type: str = None, packet_data: dict = None, api_key: str = None) -> dict:
    """
    Complete RAG Pipeline:
    1. Retrieval: Fetch relevant threat intel & incident response playbooks.
    2. Augmentation: Construct context-rich prompts.
    3. Generation: Query Gemini/LLM or generate structured security runbook.
    """
    # 1. Retrieve threat context
    retrieved = retrieve_security_context(query, attack_type, packet_data)
    primary_threat = retrieved[0]
    
    # 2. Build augmentation context
    context_intel = (
        f"THREAT INTELLIGENCE DOSSIER:\n"
        f"- Name: {primary_threat['name']}\n"
        f"- Classification: {primary_threat['category']}\n"
        f"- MITRE ATT&CK: {primary_threat['mitre_id']} ({primary_threat['mitre_name']})\n"
        f"- Severity Level: {primary_threat['severity']}\n"
        f"- Technical Overview: {primary_threat['description']}\n"
        f"- Potential Impact: {primary_threat['impact']}\n"
        f"- Remediation Playbook Commands:\n" + "\n".join(f"  * {cmd}" for cmd in primary_threat["remediation"])
    )
    
    system_prompt = (
        "You are an Elite SOC Cybersecurity Incident Response Analyst and Threat Intelligence Assistant. "
        "Use the retrieved threat intelligence and telemetry provided below to explain the security incident, "
        "analyze the threat vector, and provide precise, actionable technical remediation commands."
    )
    
    user_prompt = (
        f"Context from Incident Response Runbook:\n{context_intel}\n\n"
        f"Network Packet Telemetry:\n{json.dumps(packet_data or {}, indent=2)}\n\n"
        f"User / Operator Query: {query or 'Provide incident analysis, root cause, and immediate mitigation commands.'}"
    )
    
    # 3. Generation via LLM
    llm_text, model_used = call_llm(user_prompt, system_prompt, api_key)
    
    if not llm_text:
        # Generate synthesized expert analysis from RAG context
        analysis_lines = [
            f"### Incident Threat Analysis: {primary_threat['name']}",
            f"**Classification**: {primary_threat['category']} | **Severity**: {primary_threat['severity']}",
            f"**MITRE ATT&CK Mapping**: [{primary_threat['mitre_id']}] {primary_threat['mitre_name']}",
            "",
            "#### 1. Threat Mechanism & Technical Root Cause",
            primary_threat['description'],
            "",
            "#### 2. Observed Indicators & Impact Assessment",
            f"The observed traffic patterns indicate {primary_threat['impact']}. " +
            (f"Associated packet parameters: {json.dumps(packet_data)}" if packet_data else "Telemetry aligns with known attack signatures."),
            "",
            "#### 3. Immediate Containment & Mitigation Playbook",
            "Execute the following containment steps on the affected Linux host / perimeter gateway immediately:"
        ]
        for cmd in primary_threat['remediation']:
            analysis_lines.append(f"- `{cmd}`")
            
        llm_text = "\n".join(analysis_lines)
        model_used = "ML-IDS Expert RAG Engine (Local Playbook)"

    return {
        "status": "success",
        "query": query or f"Incident analysis for {primary_threat['name']}",
        "attack_type": attack_type or primary_threat["name"],
        "severity": primary_threat["severity"],
        "mitre_attack": f"{primary_threat['mitre_id']} - {primary_threat['mitre_name']}",
        "retrieved_intel": {
            "name": primary_threat["name"],
            "category": primary_threat["category"],
            "mitre_id": primary_threat["mitre_id"],
            "mitre_name": primary_threat["mitre_name"],
            "severity": primary_threat["severity"],
            "summary": primary_threat["description"],
            "impact": primary_threat["impact"]
        },
        "analysis": llm_text,
        "remediation_steps": primary_threat["remediation"],
        "model_used": model_used
    }
