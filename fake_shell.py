FAKE_RESPONSES = {
    "whoami": "root",
    "pwd": "/root",
    "id": "uid=0(root) gid=0(root) groups=0(root)",
    "uname -a": "Linux ubuntu-server 5.15.0-105-generic #115-Ubuntu SMP x86_64 GNU/Linux",
    "ls": "Desktop  Documents  Downloads",
    "hostname": "ubuntu-server",
    "cat /etc/passwd": (
        "root:x:0:0:root:/root:/bin/bash\n"
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin"
    ),
    "ps aux": (
        "USER  PID %CPU %MEM COMMAND\n"
        "root    1  0.0  0.1 /sbin/init\n"
        "root  842  0.0  0.3 /usr/sbin/sshd"
    ),
    "ifconfig": (
        "eth0: flags=4163  mtu 1500\n"
        "        inet 10.0.2.15  netmask 255.255.255.0"
    ),
    "netstat -an": (
        "Active Internet connections\n"
        "tcp   0   0 0.0.0.0:22   0.0.0.0:*   LISTEN"
    ),
}


def get_response(command):
    command = command.strip()

    if command in FAKE_RESPONSES:
        return FAKE_RESPONSES[command]

    if command.startswith("wget ") or command.startswith("curl "):
        # attacker trying to pull down a payload -- don't actually
        # let anything download, just log it (handled by log_command
        # in main.py) and pretend it failed
        return "bash: command not found"

    if command == "":
        return ""

    first_word = command.split()[0] if command.split() else command
    return f"-bash: {first_word}: command not found"
