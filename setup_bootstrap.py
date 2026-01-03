#!/usr/bin/env python3
"""
Setup script to generate RSA keys for bootstrap servers
and update the bootstrap_servers.yaml configuration
"""

import yaml
import os
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend
import base64

def generate_rsa_keypair():
    """Generate RSA-4096 keypair"""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=4096,
        backend=default_backend()
    )
    
    public_key = private_key.public_key()
    
    # Serialize private key
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    
    # Serialize public key
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    
    # Convert to base64url (no padding)
    private_b64 = base64.urlsafe_b64encode(private_pem).decode().rstrip('=')
    public_b64 = base64.urlsafe_b64encode(public_pem).decode().rstrip('=')
    
    return private_b64, public_b64

def setup_bootstrap_servers():
    """Generate keys for bootstrap servers and update config"""
    
    print("Setting up bootstrap servers...")
    print("-" * 50)
    
    # Generate keys for each bootstrap server
    bootstrap_keys = []
    for i in range(3):
        port = 8001 + i
        print(f"\nGenerating keys for bootstrap server on port {port}...")
        private_key, public_key = generate_rsa_keypair()
        
        # Save private key to file (server will need this)
        key_filename = f"bootstrap_server_{port}_private.key"
        with open(key_filename, 'w') as f:
            f.write(private_key)
        print(f"  Private key saved to: {key_filename}")
        
        bootstrap_keys.append({
            'port': port,
            'public_key': public_key,
            'private_key_file': key_filename
        })
    
    # Create bootstrap_servers.yaml with actual public keys
    config = {
        'bootstrap_servers': []
    }
    
    for key_info in bootstrap_keys:
        config['bootstrap_servers'].append({
            'host': 'localhost',
            'port': key_info['port'],
            'pubkey': key_info['public_key']
        })
    
    # Save configuration
    with open('bootstrap_servers.yaml', 'w') as f:
        yaml.dump(config, f, default_flow_style=False)
    
    print("\n" + "=" * 50)
    print("Bootstrap configuration created successfully!")
    print("=" * 50)
    
    print("\nGenerated files:")
    print("  - bootstrap_servers.yaml (configuration file)")
    for key_info in bootstrap_keys:
        print(f"  - {key_info['private_key_file']} (private key for port {key_info['port']})")
    
    print("\n" + "=" * 50)
    print("NEXT STEPS:")
    print("=" * 50)
    print("\n1. Start the introducer servers with their respective keys:")
    print("   python run_server.py --port 8001 --introducer --key bootstrap_server_8001_private.key")
    print("   python run_server.py --port 8002 --introducer --key bootstrap_server_8002_private.key")
    print("   python run_server.py --port 8003 --introducer --key bootstrap_server_8003_private.key")
    print("\n2. Start regular servers (they will connect to bootstrap servers):")
    print("   python run_server.py --port 8004")
    print("\n3. Connect clients to any server in the network:")
    print("   python run_client.py")
    
    return bootstrap_keys

def verify_setup():
    """Verify that the setup is complete"""
    print("\n" + "=" * 50)
    print("Verifying setup...")
    print("=" * 50)
    
    # Check if bootstrap_servers.yaml exists and is valid
    if os.path.exists('bootstrap_servers.yaml'):
        with open('bootstrap_servers.yaml', 'r') as f:
            config = yaml.safe_load(f)
            
        if 'bootstrap_servers' in config:
            print(f"✓ Configuration file valid with {len(config['bootstrap_servers'])} bootstrap servers")
            
            for server in config['bootstrap_servers']:
                if 'REPLACE_WITH_ACTUAL' not in server['pubkey']:
                    print(f"  ✓ Server on port {server['port']} has valid public key")
                else:
                    print(f"  ✗ Server on port {server['port']} needs public key")
        else:
            print("✗ Configuration file is invalid")
    else:
        print("✗ bootstrap_servers.yaml not found")
    
    # Check for private key files
    print("\nPrivate key files:")
    for port in [8001, 8002, 8003]:
        key_file = f"bootstrap_server_{port}_private.key"
        if os.path.exists(key_file):
            print(f"  ✓ {key_file} exists")
        else:
            print(f"  ✗ {key_file} not found")

if __name__ == "__main__":
    print("""
╔═══════════════════════════════════════════════════╗
║     SOCP Bootstrap Server Setup Utility v1.0      ║
╚═══════════════════════════════════════════════════╝
    """)
    
    # Check if bootstrap_servers.yaml already exists
    if os.path.exists('bootstrap_servers.yaml'):
        with open('bootstrap_servers.yaml', 'r') as f:
            content = f.read()
            if 'REPLACE_WITH_ACTUAL' in content:
                print("Found bootstrap_servers.yaml with placeholder keys.")
                response = input("Do you want to generate real keys and update the file? (yes/no): ")
                if response.lower() != 'yes':
                    print("Setup cancelled.")
                    exit(0)
            else:
                print("bootstrap_servers.yaml already contains keys.")
                response = input("Do you want to regenerate keys? (yes/no): ")
                if response.lower() != 'yes':
                    verify_setup()
                    exit(0)
    
    # Generate keys and update configuration
    setup_bootstrap_servers()
    
    # Verify setup
    verify_setup()
    
    print("\n✅ Setup complete! You can now start your bootstrap servers.")