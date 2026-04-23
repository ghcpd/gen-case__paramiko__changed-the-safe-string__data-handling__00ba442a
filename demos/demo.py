#!/usr/bin/env python

# Copyright (C) 2003-2007  Robey Pointer <robeypointer@gmail.com>
#
# This file is part of paramiko.
#
# Paramiko is free software; you can redistribute it and/or modify it under the
# terms of the GNU Lesser General Public License as published by the Free
# Software Foundation; either version 2.1 of the License, or (at your option)
# any later version.
#
# Paramiko is distributed in the hope that it will be useful, but WITHOUT ANY
# WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR
# A PARTICULAR PURPOSE.  See the GNU Lesser General Public License for more
# details.
#
# You should have received a copy of the GNU Lesser General Public License
# along with Paramiko; if not, write to the Free Software Foundation, Inc.,
# 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301 USA.


import base64
from binascii import hexlify
import getpass
import os
import select
import socket
import sys
import time
import traceback
from paramiko.py3compat import input

import paramiko
from paramiko.util import format_fingerprint, resolve_ssh_config, safe_string

try:
    import interactive
except ImportError:
    from . import interactive


def agent_auth(transport, username):
    """
    Attempt to authenticate to the given transport using any of the private
    keys available from an SSH agent.
    """

    agent = paramiko.Agent()
    agent_keys = agent.get_keys()
    if len(agent_keys) == 0:
        return

    for key in agent_keys:
        print(
            "Trying ssh-agent key %s (%s)"
            % (hexlify(key.get_fingerprint()), format_fingerprint(key))
        )
        try:
            transport.auth_publickey(username, key)
            print("... success!")
            return
        except paramiko.SSHException:
            print("... nope.")


def manual_auth(username, hostname):
    default_auth = "p"
    auth = input("Auth by (p)assword, (r)sa key, or (k)ey from config? [%s] " % default_auth)
    if len(auth) == 0:
        auth = default_auth

    if auth == "r":
        default_path = os.path.join(os.environ["HOME"], ".ssh", "id_rsa")
        path = input("RSA key [%s]: " % default_path)
        if len(path) == 0:
            path = default_path
        try:
            key = paramiko.RSAKey.from_private_key_file(path)
        except paramiko.PasswordRequiredException:
            password = getpass.getpass("RSA key password: ")
            key = paramiko.RSAKey.from_private_key_file(path, password)
        t.auth_publickey(username, key)
    elif auth == "k":
        # Use identity file from SSH config
        resolved = resolve_ssh_config(hostname)
        identity_files = resolved.get("identityfile")
        if not identity_files:
            print("*** No identity file found in SSH config for %s" % hostname)
            return
        for identity_path in identity_files:
            identity_path = os.path.expanduser(identity_path)
            if not os.path.isfile(identity_path):
                continue
            print("Trying key from SSH config: %s" % identity_path)
            try:
                key = paramiko.RSAKey.from_private_key_file(identity_path)
            except paramiko.PasswordRequiredException:
                password = getpass.getpass(
                    "Key password for %s: " % identity_path
                )
                key = paramiko.RSAKey.from_private_key_file(
                    identity_path, password
                )
            except paramiko.SSHException:
                # Not an RSA key; try other key types
                try:
                    key = paramiko.Ed25519Key.from_private_key_file(
                        identity_path
                    )
                except Exception:
                    try:
                        key = paramiko.ECDSAKey.from_private_key_file(
                            identity_path
                        )
                    except Exception:
                        print(
                            "*** Could not load key: %s" % identity_path
                        )
                        continue
            t.auth_publickey(username, key)
            if t.is_authenticated():
                return
    else:
        pw = getpass.getpass("Password for %s@%s: " % (username, hostname))
        t.auth_password(username, pw)


def display_host_key_info(key, hostname):
    """Display detailed host key information including modern fingerprints."""
    key_type = key.get_name()
    md5_fp = hexlify(key.get_fingerprint()).decode("ascii")
    md5_formatted = ":".join(
        md5_fp[i : i + 2] for i in range(0, len(md5_fp), 2)
    )
    sha256_fp = format_fingerprint(key)
    # Sanitize hostname for display (handles non-ASCII hostnames safely)
    safe_host = safe_string(hostname.encode("utf-8")).decode("utf-8", errors="replace")
    print("*** Host key for %s:" % safe_host)
    print("***   Type: %s" % key_type)
    print("***   MD5:  %s" % md5_formatted)
    print("***   %s" % sha256_fp)


# setup logging
paramiko.util.log_to_file("demo.log")

username = ""
if len(sys.argv) > 1:
    hostname = sys.argv[1]
    if hostname.find("@") >= 0:
        username, hostname = hostname.split("@")
else:
    hostname = input("Hostname: ")
if len(hostname) == 0:
    print("*** Hostname required.")
    sys.exit(1)
port = 22
if hostname.find(":") >= 0:
    hostname, portstr = hostname.split(":")
    port = int(portstr)

# Resolve SSH config for the target host
resolved = resolve_ssh_config(hostname, port=port if port != 22 else None,
                              username=username if username else None)
config_hostname = resolved["hostname"]
# Use config port (always available since config now provides defaults)
if port == 22:
    port = resolved["port"]
if not username and resolved.get("user"):
    username = resolved["user"]
identity_files = resolved.get("identityfile")
if identity_files:
    print("*** SSH config identity files: %s" % ", ".join(identity_files))
if config_hostname != hostname:
    print("*** SSH config resolved %s -> %s" % (hostname, config_hostname))
    hostname = config_hostname

# now connect
try:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((hostname, port))
except Exception as e:
    print("*** Connect failed: " + str(e))
    traceback.print_exc()
    sys.exit(1)

try:
    t = paramiko.Transport(sock)
    try:
        t.start_client()
    except paramiko.SSHException:
        print("*** SSH negotiation failed.")
        sys.exit(1)

    try:
        keys = paramiko.util.load_host_keys(
            os.path.expanduser("~/.ssh/known_hosts")
        )
    except IOError:
        try:
            keys = paramiko.util.load_host_keys(
                os.path.expanduser("~/ssh/known_hosts")
            )
        except IOError:
            print("*** Unable to open host keys file")
            keys = {}

    # check server's host key -- this is important.
    key = t.get_remote_server_key()
    display_host_key_info(key, hostname)
    if hostname not in keys:
        print("*** WARNING: Unknown host key!")
    elif key.get_name() not in keys[hostname]:
        print("*** WARNING: Unknown host key!")
    elif keys[hostname][key.get_name()] != key:
        print("*** WARNING: Host key has changed!!!")
        sys.exit(1)
    else:
        print("*** Host key OK.")

    # get username
    if username == "":
        default_username = getpass.getuser()
        username = input("Username [%s]: " % default_username)
        if len(username) == 0:
            username = default_username

    agent_auth(t, username)
    if not t.is_authenticated():
        manual_auth(username, hostname)
    if not t.is_authenticated():
        print("*** Authentication failed. :(")
        t.close()
        sys.exit(1)

    chan = t.open_session()
    chan.get_pty()
    chan.invoke_shell()
    print("*** Here we go!\n")
    interactive.interactive_shell(chan)
    chan.close()
    t.close()

except Exception as e:
    print("*** Caught exception: " + str(e.__class__) + ": " + str(e))
    traceback.print_exc()
    try:
        t.close()
    except:
        pass
    sys.exit(1)
