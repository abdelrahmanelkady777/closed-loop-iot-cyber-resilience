"""
service_port_map.py — Maps known vulnerable packages to their service names and ports.
Used by the Decision Engine to determine if a package runs a network service
and what port to block if needed.

Covers: web servers, databases, mail, file transfer, remote access,
        monitoring, messaging, IoT protocols, DNS, NTP, and more.
"""

# Format: package_name → { service: systemd service name, port: port number, protocol: tcp/udp }
SERVICE_PORT_MAP = {

    # ── REMOTE ACCESS ─────────────────────────────────────────────────────────
    "openssh-server":          {"service": "ssh",               "port": 22,    "protocol": "tcp"},
    "openssh-client":          {"service": "ssh",               "port": 22,    "protocol": "tcp"},
    "dropbear":                {"service": "dropbear",          "port": 22,    "protocol": "tcp"},
    "telnetd":                 {"service": "inetutils-inetd",   "port": 23,    "protocol": "tcp"},
    "inetutils-telnetd":       {"service": "inetutils-inetd",   "port": 23,    "protocol": "tcp"},
    "telnet":                  {"service": "inetutils-inetd",   "port": 23,    "protocol": "tcp"},
    "inetutils-inetd":         {"service": "inetutils-inetd",   "port": None,  "protocol": None},
    "inetutils-syslogd":       {"service": "inetutils-syslogd", "port": 514,   "protocol": "udp"},
    "rsh-server":              {"service": "rsh-server",        "port": 514,   "protocol": "tcp"},
    "rlogin":                  {"service": "rsh-server",        "port": 513,   "protocol": "tcp"},
    "vnc4server":              {"service": "vnc4server",        "port": 5900,  "protocol": "tcp"},
    "tigervnc-standalone-server": {"service": "tigervnc",       "port": 5900,  "protocol": "tcp"},
    "xrdp":                    {"service": "xrdp",              "port": 3389,  "protocol": "tcp"},

    # ── FILE TRANSFER ─────────────────────────────────────────────────────────
    "vsftpd":                  {"service": "vsftpd",            "port": 21,    "protocol": "tcp"},
    "proftpd":                 {"service": "proftpd",           "port": 21,    "protocol": "tcp"},
    "proftpd-basic":           {"service": "proftpd",           "port": 21,    "protocol": "tcp"},
    "pure-ftpd":               {"service": "pure-ftpd",         "port": 21,    "protocol": "tcp"},
    "ftpd":                    {"service": "ftpd",              "port": 21,    "protocol": "tcp"},
    "tftpd":                   {"service": "tftpd",             "port": 69,    "protocol": "udp"},
    "tftpd-hpa":               {"service": "tftpd-hpa",         "port": 69,    "protocol": "udp"},
    "atftpd":                  {"service": "atftpd",            "port": 69,    "protocol": "udp"},
    "samba":                   {"service": "smbd",              "port": 445,   "protocol": "tcp"},
    "samba-common":            {"service": "smbd",              "port": 445,   "protocol": "tcp"},
    "nfs-kernel-server":       {"service": "nfs-server",        "port": 2049,  "protocol": "tcp"},
    "nfs-common":              {"service": "nfs-common",        "port": 2049,  "protocol": "tcp"},
    "rpcbind":                 {"service": "rpcbind",           "port": 111,   "protocol": "tcp"},

    # ── WEB SERVERS ───────────────────────────────────────────────────────────
    "apache2":                 {"service": "apache2",           "port": 80,    "protocol": "tcp"},
    "nginx":                   {"service": "nginx",             "port": 80,    "protocol": "tcp"},
    "lighttpd":                {"service": "lighttpd",          "port": 80,    "protocol": "tcp"},
    "caddy":                   {"service": "caddy",             "port": 80,    "protocol": "tcp"},
    "cherokee":                {"service": "cherokee",          "port": 80,    "protocol": "tcp"},
    "thttpd":                  {"service": "thttpd",            "port": 80,    "protocol": "tcp"},
    "hiawatha":                {"service": "hiawatha",          "port": 80,    "protocol": "tcp"},

    # ── DATABASES ─────────────────────────────────────────────────────────────
    "mariadb-server":          {"service": "mariadb",           "port": 3306,  "protocol": "tcp"},
    "mariadb-server-core":     {"service": "mariadb",           "port": 3306,  "protocol": "tcp"},
    "mysql-server":            {"service": "mysql",             "port": 3306,  "protocol": "tcp"},
    "mysql-server-8.0":        {"service": "mysql",             "port": 3306,  "protocol": "tcp"},
    "postgresql":              {"service": "postgresql",        "port": 5432,  "protocol": "tcp"},
    "postgresql-15":           {"service": "postgresql",        "port": 5432,  "protocol": "tcp"},
    "postgresql-14":           {"service": "postgresql",        "port": 5432,  "protocol": "tcp"},
    "sqlite3":                 {"service": None,                "port": None,  "protocol": None},
    "mongodb":                 {"service": "mongod",            "port": 27017, "protocol": "tcp"},
    "mongodb-org":             {"service": "mongod",            "port": 27017, "protocol": "tcp"},
    "couchdb":                 {"service": "couchdb",           "port": 5984,  "protocol": "tcp"},
    "influxdb":                {"service": "influxdb",          "port": 8086,  "protocol": "tcp"},
    "influxdb2":               {"service": "influxdb",          "port": 8086,  "protocol": "tcp"},
    "cassandra":               {"service": "cassandra",         "port": 9042,  "protocol": "tcp"},

    # ── CACHE / MESSAGE BROKERS ───────────────────────────────────────────────
    "redis-server":            {"service": "redis-server",      "port": 6379,  "protocol": "tcp"},
    "redis-tools":             {"service": "redis-server",      "port": 6379,  "protocol": "tcp"},
    "memcached":               {"service": "memcached",         "port": 11211, "protocol": "tcp"},
    "rabbitmq-server":         {"service": "rabbitmq-server",   "port": 5672,  "protocol": "tcp"},
    "mosquitto":               {"service": "mosquitto",         "port": 1883,  "protocol": "tcp"},
    "kafka":                   {"service": "kafka",             "port": 9092,  "protocol": "tcp"},
    "zookeeper":               {"service": "zookeeper",         "port": 2181,  "protocol": "tcp"},

    # ── MAIL ──────────────────────────────────────────────────────────────────
    "postfix":                 {"service": "postfix",           "port": 25,    "protocol": "tcp"},
    "exim4":                   {"service": "exim4",             "port": 25,    "protocol": "tcp"},
    "exim4-daemon-light":      {"service": "exim4",             "port": 25,    "protocol": "tcp"},
    "sendmail":                {"service": "sendmail",          "port": 25,    "protocol": "tcp"},
    "dovecot-core":            {"service": "dovecot",           "port": 143,   "protocol": "tcp"},
    "dovecot-imapd":           {"service": "dovecot",           "port": 143,   "protocol": "tcp"},
    "dovecot-pop3d":           {"service": "dovecot",           "port": 110,   "protocol": "tcp"},
    "courier-imap":            {"service": "courier-imap",      "port": 143,   "protocol": "tcp"},
    "courier-pop":             {"service": "courier-pop",       "port": 110,   "protocol": "tcp"},

    # ── DNS ───────────────────────────────────────────────────────────────────
    "bind9":                   {"service": "named",             "port": 53,    "protocol": "udp"},
    "bind9-host":              {"service": "named",             "port": 53,    "protocol": "udp"},
    "dnsmasq":                 {"service": "dnsmasq",           "port": 53,    "protocol": "udp"},
    "dnsmasq-base":            {"service": "dnsmasq",           "port": 53,    "protocol": "udp"},
    "unbound":                 {"service": "unbound",           "port": 53,    "protocol": "udp"},
    "pdns-server":             {"service": "pdns",              "port": 53,    "protocol": "udp"},
    "knot":                    {"service": "knot",              "port": 53,    "protocol": "udp"},

    # ── NTP / TIME ────────────────────────────────────────────────────────────
    "ntp":                     {"service": "ntp",               "port": 123,   "protocol": "udp"},
    "ntpdate":                 {"service": "ntp",               "port": 123,   "protocol": "udp"},
    "chrony":                  {"service": "chrony",            "port": 123,   "protocol": "udp"},
    "systemd-timesyncd":       {"service": "systemd-timesyncd", "port": 123,   "protocol": "udp"},

    # ── MONITORING / METRICS ──────────────────────────────────────────────────
    "nagios3":                 {"service": "nagios3",           "port": 5666,  "protocol": "tcp"},
    "zabbix-agent":            {"service": "zabbix-agent",      "port": 10050, "protocol": "tcp"},
    "zabbix-server-mysql":     {"service": "zabbix-server",     "port": 10051, "protocol": "tcp"},
    "prometheus":              {"service": "prometheus",        "port": 9090,  "protocol": "tcp"},
    "grafana":                 {"service": "grafana-server",    "port": 3000,  "protocol": "tcp"},
    "collectd":                {"service": "collectd",          "port": 25826, "protocol": "udp"},
    "telegraf":                {"service": "telegraf",          "port": 8125,  "protocol": "udp"},
    "node-exporter":           {"service": "prometheus-node-exporter", "port": 9100, "protocol": "tcp"},
    "elasticsearch":           {"service": "elasticsearch",     "port": 9200,  "protocol": "tcp"},
    "kibana":                  {"service": "kibana",            "port": 5601,  "protocol": "tcp"},
    "logstash":                {"service": "logstash",          "port": 5044,  "protocol": "tcp"},

    # ── LDAP / DIRECTORY ──────────────────────────────────────────────────────
    "slapd":                   {"service": "slapd",             "port": 389,   "protocol": "tcp"},
    "ldap-utils":              {"service": "slapd",             "port": 389,   "protocol": "tcp"},

    # ── NETWORK / PROXY / VPN ─────────────────────────────────────────────────
    "squid":                   {"service": "squid",             "port": 3128,  "protocol": "tcp"},
    "squid3":                  {"service": "squid",             "port": 3128,  "protocol": "tcp"},
    "haproxy":                 {"service": "haproxy",           "port": 80,    "protocol": "tcp"},
    "openvpn":                 {"service": "openvpn",           "port": 1194,  "protocol": "udp"},
    "wireguard":               {"service": "wg-quick",          "port": 51820, "protocol": "udp"},
    "strongswan":              {"service": "strongswan",        "port": 500,   "protocol": "udp"},
    "xl2tpd":                  {"service": "xl2tpd",            "port": 1701,  "protocol": "udp"},
    "pptpd":                   {"service": "pptpd",             "port": 1723,  "protocol": "tcp"},
    "tor":                     {"service": "tor",               "port": 9050,  "protocol": "tcp"},
    "privoxy":                 {"service": "privoxy",           "port": 8118,  "protocol": "tcp"},
    "stunnel4":                {"service": "stunnel4",          "port": 443,   "protocol": "tcp"},

    # ── IOT PROTOCOLS ─────────────────────────────────────────────────────────
    "mosquitto":               {"service": "mosquitto",         "port": 1883,  "protocol": "tcp"},
    "coap-server":             {"service": "coap",              "port": 5683,  "protocol": "udp"},
    "node-red":                {"service": "nodered",           "port": 1880,  "protocol": "tcp"},
    "homeassistant":           {"service": "home-assistant",    "port": 8123,  "protocol": "tcp"},

    # ── PRINT / CUPS ──────────────────────────────────────────────────────────
    "cups":                    {"service": "cups",              "port": 631,   "protocol": "tcp"},
    "cups-browsed":            {"service": "cups-browsed",      "port": 631,   "protocol": "tcp"},

    # ── SNMP ──────────────────────────────────────────────────────────────────
    "snmpd":                   {"service": "snmpd",             "port": 161,   "protocol": "udp"},
    "snmptrapd":               {"service": "snmptrapd",         "port": 162,   "protocol": "udp"},

    # ── CONTAINER / ORCHESTRATION ─────────────────────────────────────────────
    "docker.io":               {"service": "docker",            "port": 2375,  "protocol": "tcp"},
    "docker-ce":               {"service": "docker",            "port": 2375,  "protocol": "tcp"},
    "containerd":              {"service": "containerd",        "port": None,  "protocol": None},
    "kubelet":                 {"service": "kubelet",           "port": 10250, "protocol": "tcp"},

    # ── MISC SERVICES ─────────────────────────────────────────────────────────
    "avahi-daemon":            {"service": "avahi-daemon",      "port": 5353,  "protocol": "udp"},
    "cups-pdf":                {"service": "cups",              "port": 631,   "protocol": "tcp"},
    "rsync":                   {"service": "rsync",             "port": 873,   "protocol": "tcp"},
    "syncthing":               {"service": "syncthing",         "port": 22000, "protocol": "tcp"},
    "minissdpd":               {"service": "minissdpd",         "port": 1900,  "protocol": "udp"},
    "upnp":                    {"service": "miniupnpd",         "port": 1900,  "protocol": "udp"},
}

# ─────────────────────────────────────────────────────────────────────────────
# PACKAGE CLASSIFICATION SETS

# Core system libraries — never block, never remove, manual review only
UNTOUCHABLE_PACKAGES = {
    "libc6", "libc-bin", "libc-dev-bin", "libc-devtools", "libc6-dev",
    "zlib1g", "zlib1g-dev",
    "libpython3.11", "libpython3.11-dev", "libpython3.11-minimal", "libpython3.11-stdlib",
    "python3.11", "python3.11-dev", "python3.11-minimal",
    "libmbedcrypto7", "libssl3", "libssl-dev",
    "libglib2.0-0", "libglib2.0-dev",
    "libsystemd0", "systemd", "systemd-sysv",
    "libgcc-s1", "libstdc++6",
    "coreutils", "bash", "dash", "login", "passwd",
    "apt", "dpkg", "apt-utils",
    "libpcre3", "libpcre2-8-0",
    "libdbus-1-3", "dbus",
}

# Kernel-level packages — ignore entirely in containerized environments
KERNEL_PACKAGES = {
    "linux-libc-dev", "linux-image", "linux-headers",
    "linux-kbuild", "linux-source", "linux-tools",
    "linux-image-amd64", "linux-image-arm64",
    "linux-headers-amd64", "linux-headers-arm64",
}

# Known library packages — flag with rdepends analysis, do not act directly
LIBRARY_PACKAGES = {
    "libaom3", "libdlt2", "libharfbuzz0b", "libheif1",
    "libjs-underscore", "libjxl0.7",
    "libldap-2.5-0", "libldap-common",
    "libmariadb3", "libmfx1",
    "libsqlite3-0", "libtiff6",
    "libzvbi-common", "libzvbi0",
    "libpam0g", "libpam-modules", "libpam-runtime", "libpam-modules-bin",
    "libncurses6", "libncursesw6", "libtinfo6",
    "libexpat1", "libexpat1-dev", "libxml2",
    "libfreetype6", "libopenjp2-7", "libsndfile1",
    "libcurl4", "libcurl3-gnutls",
    "libssh-gcrypt-4", "libssh2-1",
    "libtasn1-6", "libgnutls30",
    "libavcodec59", "libavdevice59", "libavfilter8",
    "libavformat59", "libavutil57", "libswresample4", "libswscale6",
    "libpostproc56",
    "libde265-0", "libopus0", "libvpx7",
    "libasound2", "libpulse0",
    "libsasl2-2", "libsasl2-modules",
    "libkrb5-3", "libk5crypto3", "libgssapi-krb5-2",
    "libpython3-stdlib", "python3-minimal",
    "libdav1d6", "libaom3",
    "python3-urllib3", "python3-requests",
    "libmbedtls14", "libmbedx509-1",
}
