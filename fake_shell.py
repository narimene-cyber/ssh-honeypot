FAKE_RESPONSES = {
    # Identity / privilege recon
    "whoami": "root",
    "id": "uid=0(root) gid=0(root) groups=0(root)",
    "sudo -l": "User root may run the following commands on ubuntu-server:\n    (ALL : ALL) ALL",
    "groups": "root",
    "who": "root     pts/0        2026-09-30 10:12 (192.168.1.50)",
    "w": " 10:12:01 up 14 days,  3:21,  1 user,  load average: 0.08, 0.03, 0.01\nUSER     TTY      FROM             LOGIN@   IDLE   WHAT\nroot     pts/0    192.168.1.50     10:12    0.00s  -bash",

    # System / environment recon
    "uname -a": "Linux ubuntu-server 5.15.0-105-generic #115-Ubuntu SMP x86_64 GNU/Linux",
    "hostname": "ubuntu-server",
    "pwd": "/root",
    "cat /etc/os-release": 'PRETTY_NAME="Ubuntu 22.04.3 LTS"\nNAME="Ubuntu"\nVERSION_ID="22.04"\nID=ubuntu',
    "env": "SHELL=/bin/bash\nPWD=/root\nLANG=en_US.UTF-8\nHOME=/root\nUSER=root",
    "history": "    1  apt update\n    2  apt upgrade -y\n    3  systemctl status ssh",
    "df -h": "Filesystem      Size  Used Avail Use% Mounted on\n/dev/sda1        50G   12G   36G  25% /",
    "free -m": "              total        used        free\nMem:          3942        1203        1890",
    "lscpu": "Architecture:        x86_64\nCPU(s):              2\nModel name:          Intel(R) Xeon(R) CPU",

    # Filesystem / file recon
    "ls": "Desktop  Documents  Downloads",
    "ls -la": "drwx------  5 root root 4096 Sep 30 10:00 .\ndrwxr-xr-x 22 root root 4096 Sep 20 08:12 ..\n-rw-------  1 root root  571 Sep 30 09:58 .bash_history",
    "cat /etc/passwd": (
        "root:x:0:0:root:/root:/bin/bash\n"
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin"
    ),
    "find / -perm -4000 2>/dev/null": "/usr/bin/sudo\n/usr/bin/passwd\n/usr/bin/su",
    "which python": "/usr/bin/python",
    "which python3": "/usr/bin/python3",
    "which curl": "/usr/bin/curl",
    "which wget": "/usr/bin/wget",
    "which gcc": "/usr/bin/gcc",
    "which perl": "/usr/bin/perl",

    # Process / network recon
    "ps aux": (
        "USER  PID %CPU %MEM COMMAND\n"
        "root    1  0.0  0.1 /sbin/init\n"
        "root  842  0.0  0.3 /usr/sbin/sshd"
    ),
    "ifconfig": (
        "eth0: flags=4163  mtu 1500\n"
        "        inet 10.0.2.15  netmask 255.255.255.0"
    ),
    "ip a": (
        "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536\n"
        "    inet 127.0.0.1/8 scope host lo\n"
        "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n"
        "    inet 10.0.2.15/24 brd 10.0.2.255 scope global eth0"
    ),
    "netstat -an": "Active Internet connections\ntcp   0   0 0.0.0.0:22   0.0.0.0:*   LISTEN",
    "netstat -tulpn": "Proto Local Address    State    PID/Program\ntcp   0.0.0.0:22       LISTEN   842/sshd",
    "arp -a": "? (10.0.2.1) at 52:54:00:12:35:02 [ether] on eth0",
    "cat /etc/resolv.conf": "nameserver 8.8.8.8\nnameserver 8.8.4.4",

    # Persistence / crontab checks (common after initial access)
    "crontab -l": "no crontab for root",
    "cat /etc/crontab": "# /etc/crontab: system-wide crontab\n17 *    * * *   root    cd / && run-parts --report /etc/cron.hourly",
    "systemctl list-units --type=service": "UNIT              LOAD   ACTIVE SUB     DESCRIPTION\nssh.service       loaded active running OpenBSD Secure Shell server",
    "service --status-all": " [ + ]  cron\n [ + ]  ssh\n [ + ]  rsyslog",

    # Package manager probing (attackers check what tools they can install)
    "apt list --installed": "Listing... Done\nopenssh-server/jammy,now 1:8.9p1 amd64 [installed]",
    "dpkg -l": "Desired=Unknown/Install/Remove/Purge/Hold\n ii  openssh-server 1:8.9p1    amd64   secure shell server",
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
