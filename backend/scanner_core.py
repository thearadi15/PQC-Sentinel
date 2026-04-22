import nmap
import json
import ssl
import socket
import asyncio
from typing import List, Dict
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from datetime import datetime
import uuid

# PQC Identifiers
PQC_GROUPS = {
    0x11EC: "ML-KEM-768 (SecP256R1 hybrid)",
    0x11ED: "ML-KEM-768 (X25519 hybrid)",
    0x11EE: "ML-KEM-1024 (X448 hybrid)",
    0x11EF: "ML-KEM-512 (SecP256R1 hybrid)",
}

PQC_OIDS = {
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
}

class PQCScannerEngine:
    def __init__(self):
        self.nm = nmap.PortScanner()

    async def discover_assets(self, target: str, ports: List[int]) -> List[Dict]:
        """Performs port discovery using nmap."""
        port_str = ",".join(map(str, ports))
        # Running nmap in a thread to keep it async friendly
        loop = asyncio.get_event_loop()
        scan_data = await loop.run_in_executor(None, lambda: self.nm.scan(target, port_str, arguments="-sV --version-light"))
        
        assets = []
        for host in self.nm.all_hosts():
            for proto in self.nm[host].all_protocols():
                lport = self.nm[host][proto].keys()
                for port in lport:
                    state = self.nm[host][proto][port]['state']
                    if state == 'open':
                        assets.append({
                            "host": host,
                            "port": port,
                            "name": self.nm[host][proto][port]['name'],
                            "product": self.nm[host][proto][port]['product'],
                            "version": self.nm[host][proto][port]['version']
                        })
        return assets

    def get_cert_info(self, host: str, port: int, hostname: str = None) -> Dict:
        """Extracts TLS certificate info and checks for PQC Signatures."""
        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            # Use hostname for SNI if provided, otherwise fallback to host (IP)
            sni_host = hostname if hostname else host
            with socket.create_connection((host, port), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=sni_host) as ssock:
                    cert_bin = ssock.getpeercert(binary_form=True)
                    x509_cert = x509.load_der_x509_certificate(cert_bin)
                    
                    sig_alg_oid = x509_cert.signature_algorithm_oid.dotted_string
                    is_pqc_sig = sig_alg_oid in PQC_OIDS
                    
                    return {
                        "issuer": x509_cert.issuer.rfc4514_string(),
                        "subject": x509_cert.subject.rfc4514_string(),
                        "not_before": x509_cert.not_valid_before_utc.isoformat(),
                        "not_after": x509_cert.not_valid_after_utc.isoformat(),
                        "sig_alg": PQC_OIDS.get(sig_alg_oid, sig_alg_oid),
                        "is_pqc_sig": is_pqc_sig,
                        "tls_version": ssock.version(),
                        "cipher": ssock.cipher()
                    }
        except Exception as e:
            return {"error": str(e)}

    def calculate_qvs(self, tls_data: Dict) -> Dict:
        """Calculates the Quantum Vulnerability Score (0-100)."""
        score = 0
        details = []
        
        if "error" in tls_data:
            return {"score": 0, "label": "ERROR", "details": tls_data["error"]}

        tls_version = tls_data.get("tls_version", "")
        cipher_info = tls_data.get("cipher", ())
        cipher_name = cipher_info[0] if cipher_info else ""
        
        # Base score on TLS Version
        if tls_version == "TLSv1.3":
            score += 40
            details.append("TLS 1.3 detected (+40)")
        elif tls_version == "TLSv1.2":
            score += 20
            details.append("TLS 1.2 detected (+20)")
        else:
            details.append(f"Insecure TLS version: {tls_version} (+0)")

        # Key Exchange Analysis
        key_exchange = tls_data.get("key_exchange_group", "Unknown") # We'll improve this with sslyze if needed
        is_pqc_kem = any(group in cipher_name for group in ["KYBER", "MLKEM"]) or key_exchange in PQC_GROUPS.values()
        
        if is_pqc_kem:
            score += 40
            details.append("PQC Key Exchange detected (+40)")
        elif "ECDHE" in cipher_name or "DHE" in cipher_name:
            score += 15
            details.append("Strong Classical Key Exchange (PFS) detected (+15)")
        else:
            details.append("Weak Key Exchange (+0)")

        # Signature Analysis
        if tls_data.get("is_pqc_sig"):
            score += 20
            details.append("PQC Signature detected (+20)")
        else:
            details.append("Classical Signature (+0)")

        # Final Label
        if score >= 90:
            label = "★ CERTIFIED"
            pqc_status = "Fully Quantum Safe"
        elif score >= 70:
            label = "✓ COMPLIANT"
            pqc_status = "PQC Ready (Hybrid)"
        elif score >= 30:
            label = "⚠ WARNING"
            pqc_status = "Strong Classical (Not PQC)"
        else:
            label = "✗ CRITICAL"
            pqc_status = "Vulnerable"

        return {
            "score": min(score, 100),
            "label": label,
            "status": pqc_status,
            "details": "; ".join(details)
        }

    async def scan_target(self, target: str, ports: List[int]) -> Dict:
        """Main entry point for scanning a single target."""
        scan_id = f"PQC-{uuid.uuid4().hex[:8].upper()}"
        assets_found = await self.discover_assets(target, ports)
        
        cbom_assets = []
        for asset in assets_found:
            host = asset["host"]
            port = asset["port"]
            # Pass original target (hostname) to get_cert_info for SNI
            tls_info = self.get_cert_info(host, port, hostname=target)
            
            qvs = self.calculate_qvs(tls_info)
            
            # Recommendation mapping
            if qvs["label"] == "✗ CRITICAL":
                action = "Upgrade to TLS 1.3 and implement ECDHE/ML-KEM hybrid key exchange."
            elif qvs["label"] == "⚠ WARNING":
                action = "Transition to ML-KEM-768 for key encapsulation and ML-DSA for signatures."
            elif qvs["label"] == "✓ COMPLIANT":
                action = "Monitor NIST FIPS updates for final phase transition to pure PQC."
            else:
                action = "None. Asset is fully quantum-safe."

            cbom_assets.append({
                "endpoint": f"{target} ({host}:{port})",
                "port": port,
                "tls_version": tls_info.get("tls_version", "N/A"),
                "cipher_suite": tls_info.get("cipher", ("N/A",))[0],
                "key_exchange": tls_info.get("sig_alg", "N/A"), # simplified for now
                "pqc_status": qvs["status"],
                "qvs_score": qvs["score"],
                "label": qvs["label"],
                "recommended_action": action,
                "certificate_details": tls_info
            })

        return {
            "scan_id": scan_id,
            "scanned_at": datetime.now().isoformat(),
            "target": target,
            "assets": cbom_assets,
            "summary": {
                "total_assets": len(cbom_assets),
                "critical": len([a for a in cbom_assets if "CRITICAL" in a["label"]]),
                "warning": len([a for a in cbom_assets if "WARNING" in a["label"]]),
                "compliant": len([a for a in cbom_assets if "COMPLIANT" in a["label"]]),
                "certified": len([a for a in cbom_assets if "CERTIFIED" in a["label"]])
            }
        }
