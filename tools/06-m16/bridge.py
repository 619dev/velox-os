"""Serve one local QEMU. The guest supplies a nonce only, never TPM commands."""
import os
import socket
import subprocess
import sys
from gate import QUERY, decode

path, transport = sys.argv[1:]
os.umask(0o077)
with socket.socket(socket.AF_UNIX) as server:
    server.bind(path)
    server.listen(1)
    connection, _ = server.accept()
    with connection:
        while True:
            nonce = connection.recv(16, socket.MSG_WAITALL)
            if not nonce:
                break
            if len(nonce) != 16:
                raise ValueError("short nonce")
            response = subprocess.run(["tpm2_send", "-T", transport], input=QUERY, timeout=10,
                                      check=True, stdout=subprocess.PIPE).stdout
            print(decode(response), flush=True)
            connection.sendall(nonce + response)
