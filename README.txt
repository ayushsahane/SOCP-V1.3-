================================================================================
                    SOCP SECURE CHAT SYSTEM - GROUP 34
================================================================================

Project Group Number: 34

Project Group Members:
    - Ayush Rabhaji Sahane         (Contact No. +61433459163)
    - Omkar Arun Thombre           (Contact No. +61433237995)
    - Sharvil Santosh Kadam        (Contact No. +61488704394)
    - Yashashree Milind Talele     (Contact No. +61478625156)

================================================================================
                            TABLE OF CONTENTS
================================================================================

1. OVERVIEW
2. SYSTEM REQUIREMENTS
3. INSTALLATION
4. RUNNING THE SERVER
5. RUNNING THE CLIENT
6. USAGE EXAMPLES
7. FEATURES
8. TESTING THE SYSTEM
9. TROUBLESHOOTING
10.PROJECT STRUCTURE
11.SUPPORT AND CONTACT  

================================================================================
                              1. OVERVIEW
================================================================================

This is a Secure Online Chat Protocol (SOCP) implementation that provides
encrypted messaging capabilities over a federated server network. The system
implements end-to-end encryption using RSA-4096, supports file transfers,
and allows users to communicate across multiple interconnected servers.

Key Features:
    - End-to-end encrypted messaging (RSA-4096)
    - Federated server architecture
    - File transfer with integrity verification (SHA-256)
    - Public key infrastructure with key exchange
    - Cross-server message routing
    - User discovery and listing

================================================================================
                         2. SYSTEM REQUIREMENTS
================================================================================

Required Software:
    - Python 3.8 or higher
    - pip (Python package manager)

Operating Systems:
    - Linux
    - macOS
    - Windows

Minimum Hardware:
    - 2GB RAM
    - 100MB free disk space
    - Network connectivity

================================================================================
                            3. INSTALLATION
================================================================================

Step 1: Extract the project archive
    tar -xzf group34_socp.tar.gz
    cd group34_socp

Step 2: Create a virtual environment (recommended)
    python3 -m venv venv
    
    On Linux/macOS:
        source venv/bin/activate
    
    On Windows:
        venv\Scripts\activate

Step 3: Install dependencies
    pip install -r requirements.txt

Note: The requirements.txt file includes:
    - websockets==12.0
    - cryptography==41.0.7
    - pyyaml==6.0.1
    - aiosqlite==0.19.0
    - aioconsole==0.6.2
    - colorama==0.4.6

Step 4: Verify installation
    python --version
    pip list

================================================================================
                         4. RUNNING THE SERVER
================================================================================

The system requires at least one server to operate. You can run multiple
servers to test the federated architecture.

------------------------
4.1 Starting Server 1 (Introducer/Bootstrap Server)
------------------------

Open a terminal and run:

    python run_server.py --port 8001 --introducer

This starts the bootstrap server on port 8001.

Expected Output:
    INFO:server.server:Generated new RSA-4096 keypair
    INFO:server.server:Server initialized with ID: <uuid>
    
    ===============================================
              SOCP Chat Server v1.3         
    ===============================================
    
    Server ID: <uuid>
    Binding to: localhost:8001
    Mode: Introducer
    
    Press Ctrl+C to stop...
    
    INFO:websockets.server:server listening on 127.0.0.1:8001
    INFO:server.server:Server listening on localhost:8001

------------------------
4.2 Starting Server 2 (Regular Server)
------------------------

Open another terminal and run:

    python run_server.py --port 8002

This starts a regular server that will connect to the bootstrap server.

Expected Output:
    INFO:server.server:Generated new RSA-4096 keypair
    INFO:server.server:Server initialized with ID: <uuid>
    INFO:server.server:Attempting to connect to bootstrap server at ws://localhost:8001
    INFO:server.server:Successfully joined network
    INFO:server.server:Server listening on localhost:8002

------------------------
4.3 Starting Server 3 (Optional)
------------------------

    python run_server.py --port 8003

------------------------
4.4 Server Command-Line Options
------------------------

Usage: python run_server.py [OPTIONS]

Options:
    --host HOST         Host to bind to (default: localhost)
    --port PORT         Port to bind to (default: 8001)
    --introducer        Run as introducer/bootstrap server
    --verbose           Enable verbose logging
    --key KEYFILE       Path to private key file (for bootstrap servers)

Examples:
    python run_server.py --host 0.0.0.0 --port 8001 --introducer
    python run_server.py --port 8002 --verbose
    python run_server.py --port 8003 --key my_key.pem

================================================================================
                         5. RUNNING THE CLIENT
================================================================================

After starting at least one server, you can connect clients.

------------------------
5.1 Starting a Client
------------------------

Open a new terminal and run:

    python secure_client.py

You will be prompted for:
    Server host (default: localhost): [Press Enter]
    Server port (default: 8001): [Press Enter or type 8001]
    Username: alice

The client will generate RSA keys and connect to the server.

Expected Output:
    ===============================================
          SOCP Secure Chat Client v2
        With Encryption & File Transfer
    ===============================================
    
    Server host (default: localhost): 
    Server port (default: 8001): 
    Username: alice
    
    Generating RSA-4096 keypair...
    Keypair generated
    Connecting to ws://localhost:8001...
    Connected as alice!
    Public key announced to network
    
    === Commands ===
      /tell <user> <msg>  - Send encrypted DM
      /file <user> <path> - Send file to user
      /all <msg>          - Send to public channel
      /list               - List all online users
      /keys               - Show known public keys
      /request <user>     - Request user's public key
      /help               - Show commands
      /quit               - Exit

------------------------
5.2 Connecting Multiple Clients
------------------------

To test messaging, open multiple terminals and run secure_client.py
with different usernames:

Terminal 1: alice (connected to server 8001)
Terminal 2: bob (connected to server 8002)
Terminal 3: charlie (connected to server 8001)

================================================================================
                          6. USAGE EXAMPLES
================================================================================

------------------------
6.1 Listing Online Users
------------------------

    > /list

Output:
    ==================================================
    Online Users:
    ==================================================
      1. alice (you) - Server: f8303...
      2. bob [] - Server: db4a5...
      3. charlie [] - Server: f8303...
    ==================================================
    Total: 3 user(s) online
    ==================================================

------------------------
6.2 Sending Direct Messages
------------------------

From alice's terminal:

    > /tell bob Hello Bob!

Alice's Output:
    [To bob]: Hello Bob! (encrypted)

Bob's Output:
    [From alice]: Hello Bob!

------------------------
6.3 Requesting Public Keys
------------------------

Before messaging, you may need to request a user's public key:

    > /request bob
    Requesting public key for bob...
    Received public key for bob

------------------------
6.4 Sending Files
------------------------

Create a test file:
    echo "Hello from Alice" > test.txt

Send the file:
    > /file bob test.txt

Alice's Output:
    Sending file: test.txt (17 bytes)
    File test.txt sent successfully to bob

Bob's Output:
    Receiving file from alice: test.txt (17 bytes)
    File received and verified: downloads/test.txt

------------------------
6.5 Public Channel Messages
------------------------

    > /all Hello everyone!

Output (visible to all users):
    [Public]: Hello everyone!

------------------------
6.6 Showing Known Keys
------------------------

    > /keys

Output:
    === Known Public Keys ===
      bob: LS0tLS1CRUdJTiBQVUJMSUMgS0V...
      charlie: LS0tLS1CRUdJTiBQVUJMSUMgS...

------------------------
6.7 Getting Help
------------------------

    > /help

Shows all available commands and their usage.

------------------------
6.8 Exiting the Client
------------------------

    > /quit

================================================================================
                             7. FEATURES
================================================================================

7.1 Security Features
    - RSA-4096 encryption for all messages
    - End-to-end encryption (server cannot read messages)
    - Public key infrastructure with key exchange
    - Message signing and verification
    - SHA-256 hash verification for file transfers

7.2 Messaging Features
    - Direct encrypted messages between users
    - Public channel broadcasting
    - Cross-server message routing
    - Message delivery across federated network

7.3 File Transfer Features
    - Encrypted file transfer
    - Chunked transmission (4KB chunks)
    - SHA-256 integrity verification
    - Automatic retry on failure
    - Progress indication

7.4 Network Features
    - Federated server architecture
    - Server-to-server communication
    - Automatic server discovery
    - Heartbeat-based connection monitoring
    - Message routing and forwarding

7.5 User Features
    - User discovery and listing
    - Public key announcement
    - Key request/response protocol
    - Multi-server support
    - Automatic reconnection handling

================================================================================
                        8. TESTING THE SYSTEM
================================================================================

------------------------
8.1 Basic Communication Test
------------------------

Terminal 1 - Start Server:
    python run_server.py --port 8001 --introducer

Terminal 2 - Start Alice:
    python secure_client.py
    Server: localhost
    Port: 8001
    Username: alice

Terminal 3 - Start Bob:
    python secure_client.py
    Server: localhost
    Port: 8001
    Username: bob

Alice's Terminal:
    > /list
    > /tell bob Hi Bob!

Bob's Terminal:
    > /tell alice Hi Alice!

------------------------
8.2 Cross-Server Communication Test
------------------------

Terminal 1 - Server 1:
    python run_server.py --port 8001 --introducer

Terminal 2 - Server 2:
    python run_server.py --port 8002

Terminal 3 - Alice (on Server 1):
    python secure_client.py
    Port: 8001
    Username: alice

Terminal 4 - Bob (on Server 2):
    python secure_client.py
    Port: 8002
    Username: bob

Alice's Terminal:
    > /list
    > /tell bob Hello from server 1!

Bob should receive the message even though on different server.

------------------------
8.3 File Transfer Test
------------------------

Create a test file:
    echo "Test file content" > testfile.txt

Alice's Terminal:
    > /file bob testfile.txt

Bob's Terminal:
    Check downloads/ directory for received file.


================================================================================
                          9. TROUBLESHOOTING
================================================================================

------------------------
10.1 Server Won't Start
------------------------

Problem: Port already in use
Solution: 
    - Use a different port: python run_server.py --port 8005
    - Or kill the process using the port

Problem: Module not found error
Solution:
    - Ensure virtual environment is activated
    - Run: pip install -r requirements.txt

------------------------
10.2 Client Can't Connect
------------------------

Problem: Connection refused
Solution:
    - Ensure server is running first
    - Check the port number matches
    - Verify firewall settings

Problem: Timeout error
Solution:
    - Check network connectivity
    - Ensure server is listening on correct interface
    - Try using 127.0.0.1 instead of localhost

------------------------
10.3 Messages Not Delivering
------------------------

Problem: "User not found" error
Solution:
    - Use /list to see online users
    - Ensure recipient is connected
    - Check spelling of username

Problem: "Don't have public key"
Solution:
    - Use /request <username> to get their key
    - Wait for key exchange to complete
    - Try sending message again

------------------------
10.4 File Transfer Fails
------------------------

Problem: File not found
Solution:
    - Use absolute path or ensure file is in current directory
    - Check file permissions

Problem: Decryption error
Solution:
    - Ensure you have recipient's public key
    - Try /request <username> first

------------------------
10.5 Getting More Help
------------------------

Enable verbose logging:
    python run_server.py --port 8001 --verbose

Check server logs for detailed error messages.

================================================================================
                        10. PROJECT STRUCTURE
================================================================================

SOCP_Group34/
|
|-- server/
|   |-- __init__.py
|   |-- server.py              # Main server implementation
|   |-- crypto_handler.py      # Cryptography operations
|   |-- database.py            # Database management
|   |-- routing.py             # Message routing logic
|   |-- config.py              # Configuration handling
|
|-- client/
|   |-- __init__.py
|   |-- client.py              # Original client implementation
|   |-- crypto_client.py       # Client-side cryptography
|
|-- common/
|   |-- __init__.py
|   |-- constants.py           # Protocol constants and enums
|
|-- secure_client.py           # Enhanced secure client
|-- key_exchange.py            # Key exchange implementation
|-- run_server.py              # Server runner script
|-- run_client.py              # Client runner script
|-- requirements.txt           # Python dependencies
|-- bootstrap_servers.yaml     # Bootstrap server configuration
|-- README.txt                 # This file
|
|-- downloads/                 # Directory for received files
|-- socp_server.db            # SQLite database (created at runtime)

================================================================================
                        11. SUPPORT & CONTACT
================================================================================

For questions about this implementation, please contact Group 34 members:
    - Ayush Rabhaji Sahane         (Contact No. +61433459163)
    - Omkar Arun Thombre           (Contact No. +61433237995)
    - Sharvil Santosh Kadam        (Contact No. +61488704394)
    - Yashashree Milind Talele     (Contact No. +61478625156) 

======================== ================================================

Thank you for using our SOCP Chat System implementation!

We hope this README provides all the information needed to run and test
our secure chat application. Good luck with your security analysis!

================================================================================
                              END OF README
================================================================================