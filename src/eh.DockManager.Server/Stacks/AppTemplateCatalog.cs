// File: src/eh.DockManager.Server/Stacks/AppTemplateCatalog.cs
using System.Security.Cryptography;
using System.Text.Json;
using eh.DockManager.Server.Data;

namespace eh.DockManager.Server.Stacks;

public sealed record AppTemplateVariable(
    string Key,
    string Label,
    string DefaultValue,
    bool IsSecret = false,
    string? Hint = null);

public sealed record AppTemplateItem(
    string Id,
    string Name,
    string Category,
    string Description,
    string DefaultStackName,
    List<AppTemplateVariable> Variables,
    string ComposeTemplate);

public sealed class AppTemplatesConfig
{
    public bool Enabled { get; set; } = true;
    public string? CustomCatalogUrl { get; set; }
}

/// <summary>
/// Built-in curated homelab &amp; infrastructure Compose templates with optional custom JSON catalog URL.
/// Always loads into the Stacks YAML editor for review before deploy.
/// </summary>
public static class AppTemplateCatalog
{
    public const string ConfigKey = "stacks.templates.config";

    public static readonly IReadOnlyList<AppTemplateItem> BuiltIn =
    [
        new(
            "uptime-kuma",
            "Uptime Kuma",
            "Monitoring",
            "Self-hosted status page and uptime monitoring dashboard.",
            "uptime-kuma",
            [new("PORT", "Host port", "3001"), new("SUBDOMAIN", "Portal route slug", "uptime")],
            """
            services:
              uptime-kuma:
                image: louislam/uptime-kuma:1
                restart: unless-stopped
                ports:
                  - "${PORT}:3001"
                volumes:
                  - uptime-kuma-data:/app/data
                labels:
                  eh.portal.enable: "true"
                  eh.portal.name: "Uptime Kuma"
                  eh.portal.subdomain: "${SUBDOMAIN}"
                  eh.portal.category: "Monitoring"
                  eh.portal.port: "3001"
            volumes:
              uptime-kuma-data:
            """),
        new(
            "vaultwarden",
            "Vaultwarden",
            "Security",
            "Lightweight Bitwarden-compatible password manager server.",
            "vaultwarden",
            [new("PORT", "Host port", "8222"), new("SUBDOMAIN", "Portal route slug", "passwords"), new("ADMIN_TOKEN", "Admin token", "", true, "Auto-generated if left blank")],
            """
            services:
              vaultwarden:
                image: vaultwarden/server:latest
                restart: unless-stopped
                ports:
                  - "${PORT}:80"
                environment:
                  SIGNUPS_ALLOWED: "false"
                  ADMIN_TOKEN: "${ADMIN_TOKEN}"
                volumes:
                  - vw-data:/data
                labels:
                  eh.portal.enable: "true"
                  eh.portal.name: "Vaultwarden"
                  eh.portal.subdomain: "${SUBDOMAIN}"
                  eh.portal.category: "Security"
                  eh.portal.port: "80"
            volumes:
              vw-data:
            """),
        new(
            "jellyfin",
            "Jellyfin Media Server",
            "Media",
            "Open-source media streaming server for movies, TV, and music.",
            "jellyfin",
            [new("PORT", "Host port", "8096"), new("MEDIA_DIR", "Host media directory", "/srv/media"), new("SUBDOMAIN", "Portal route slug", "jellyfin")],
            """
            services:
              jellyfin:
                image: jellyfin/jellyfin:latest
                restart: unless-stopped
                ports:
                  - "${PORT}:8096"
                volumes:
                  - jellyfin-config:/config
                  - jellyfin-cache:/cache
                  - "${MEDIA_DIR}:/media:ro"
                labels:
                  eh.portal.enable: "true"
                  eh.portal.name: "Jellyfin"
                  eh.portal.subdomain: "${SUBDOMAIN}"
                  eh.portal.category: "Media"
                  eh.portal.port: "8096"
            volumes:
              jellyfin-config:
              jellyfin-cache:
            """),
        new(
            "grafana-prometheus",
            "Grafana + Prometheus",
            "Observability",
            "Metrics collection with Prometheus and dashboards in Grafana.",
            "observability",
            [new("GRAFANA_PORT", "Grafana port", "3000"), new("PROM_PORT", "Prometheus port", "9090"), new("ADMIN_PASS", "Grafana admin password", "", true, "Auto-generated if left blank")],
            """
            services:
              prometheus:
                image: prom/prometheus:latest
                restart: unless-stopped
                ports:
                  - "${PROM_PORT}:9090"
                volumes:
                  - prom-data:/prometheus
              grafana:
                image: grafana/grafana-oss:latest
                restart: unless-stopped
                ports:
                  - "${GRAFANA_PORT}:3000"
                environment:
                  GF_SECURITY_ADMIN_PASSWORD: "${ADMIN_PASS}"
                volumes:
                  - grafana-data:/var/lib/grafana
                labels:
                  eh.portal.enable: "true"
                  eh.portal.name: "Grafana"
                  eh.portal.subdomain: "grafana"
                  eh.portal.category: "Observability"
                  eh.portal.port: "3000"
            volumes:
              prom-data:
              grafana-data:
            """),
        new(
            "postgres-redis",
            "PostgreSQL 17 + Redis",
            "Databases",
            "Production-ready PostgreSQL database paired with Redis cache.",
            "data-tier",
            [new("PG_PORT", "PostgreSQL port", "5432"), new("PG_DB", "Database name", "appdb"), new("PG_USER", "Database user", "app"), new("PG_PASS", "Database password", "", true, "Auto-generated if left blank")],
            """
            services:
              postgres:
                image: postgres:17-alpine
                restart: unless-stopped
                ports:
                  - "${PG_PORT}:5432"
                environment:
                  POSTGRES_DB: "${PG_DB}"
                  POSTGRES_USER: "${PG_USER}"
                  POSTGRES_PASSWORD: "${PG_PASS}"
                volumes:
                  - pg-data:/var/lib/postgresql/data
              redis:
                image: redis:7-alpine
                restart: unless-stopped
                command: ["redis-server", "--appendonly", "yes"]
                volumes:
                  - redis-data:/data
            volumes:
              pg-data:
              redis-data:
            """),
        new(
            "whoami",
            "Traefik Whoami (Test App)",
            "Utilities",
            "Tiny HTTP echo service for testing reverse proxy routes and headers.",
            "whoami",
            [new("PORT", "Host port", "8088"), new("SUBDOMAIN", "Portal route slug", "whoami")],
            """
            services:
              whoami:
                image: traefik/whoami:latest
                restart: unless-stopped
                ports:
                  - "${PORT}:80"
                labels:
                  eh.portal.enable: "true"
                  eh.portal.name: "Whoami"
                  eh.portal.subdomain: "${SUBDOMAIN}"
                  eh.portal.category: "Utilities"
                  eh.portal.port: "80"
            """),
        // ── Monitoring & Observability ─────────────────────────────────────────
        new(
            "dozzle",
            "Dozzle (Docker Logs)",
            "Monitoring",
            "Ultra-lightweight real-time web log viewer for Docker containers.",
            "dozzle",
            [new("PORT", "Host port", "8888"), new("SUBDOMAIN", "Portal route slug", "dozzle")],
            """
            services:
              dozzle:
                image: amir20/dozzle:latest
                restart: unless-stopped
                ports:
                  - "${PORT}:8080"
                volumes:
                  - /var/run/docker.sock:/var/run/docker.sock:ro
                labels:
                  eh.portal.enable: "true"
                  eh.portal.name: "Dozzle"
                  eh.portal.subdomain: "${SUBDOMAIN}"
                  eh.portal.category: "Monitoring"
                  eh.portal.port: "8080"
            """),
        new(
            "beszel",
            "Beszel Hub",
            "Monitoring",
            "Lightweight server monitoring hub with historical stats, Docker metrics, and alerts.",
            "beszel",
            [new("PORT", "Host port", "8090"), new("SUBDOMAIN", "Portal route slug", "beszel")],
            """
            services:
              beszel:
                image: henrygd/beszel:latest
                restart: unless-stopped
                ports:
                  - "${PORT}:8090"
                volumes:
                  - beszel-data:/beszel_data
                labels:
                  eh.portal.enable: "true"
                  eh.portal.name: "Beszel"
                  eh.portal.subdomain: "${SUBDOMAIN}"
                  eh.portal.category: "Monitoring"
                  eh.portal.port: "8090"
            volumes:
              beszel-data:
            """),
        new(
            "netdata",
            "Netdata",
            "Monitoring",
            "High-resolution per-second host & container infrastructure monitor.",
            "netdata",
            [new("PORT", "Host port", "19999"), new("SUBDOMAIN", "Portal route slug", "netdata")],
            """
            services:
              netdata:
                image: netdata/netdata:stable
                restart: unless-stopped
                ports:
                  - "${PORT}:19999"
                cap_add:
                  - SYS_PTRACE
                  - SYS_ADMIN
                security_opt:
                  - apparmor:unconfined
                volumes:
                  - netdata-config:/etc/netdata
                  - netdata-lib:/var/lib/netdata
                  - netdata-cache:/var/cache/netdata
                  - /proc:/host/proc:ro
                  - /sys:/host/sys:ro
                  - /etc/os-release:/host/etc/os-release:ro
                  - /var/run/docker.sock:/var/run/docker.sock:ro
                labels:
                  eh.portal.enable: "true"
                  eh.portal.name: "Netdata"
                  eh.portal.subdomain: "${SUBDOMAIN}"
                  eh.portal.category: "Monitoring"
                  eh.portal.port: "19999"
            volumes:
              netdata-config:
              netdata-lib:
              netdata-cache:
            """),
        new(
            "glances",
            "Glances Web Monitor",
            "Monitoring",
            "Cross-platform real-time system & container resource monitor with web UI.",
            "glances",
            [new("PORT", "Host port", "61208"), new("SUBDOMAIN", "Portal route slug", "glances")],
            """
            services:
              glances:
                image: nicolargo/glances:latest-full
                restart: unless-stopped
                pid: host
                ports:
                  - "${PORT}:61208"
                environment:
                  GLANCES_OPT: "-w"
                volumes:
                  - /var/run/docker.sock:/var/run/docker.sock:ro
                labels:
                  eh.portal.enable: "true"
                  eh.portal.name: "Glances"
                  eh.portal.subdomain: "${SUBDOMAIN}"
                  eh.portal.category: "Monitoring"
                  eh.portal.port: "61208"
            """),
        new(
            "loki-grafana",
            "Grafana + Loki (Logs)",
            "Observability",
            "Centralized log aggregation stack with Grafana Loki and Grafana UI.",
            "loki-stack",
            [new("GRAFANA_PORT", "Grafana port", "3002"), new("LOKI_PORT", "Loki HTTP port", "3100"), new("ADMIN_PASS", "Grafana admin password", "", true, "Auto-generated if left blank")],
            """
            services:
              loki:
                image: grafana/loki:3.3.2
                restart: unless-stopped
                command: ["-config.file=/etc/loki/local-config.yaml"]
                ports:
                  - "${LOKI_PORT}:3100"
                volumes:
                  - loki-data:/loki
              grafana:
                image: grafana/grafana-oss:latest
                restart: unless-stopped
                ports:
                  - "${GRAFANA_PORT}:3000"
                environment:
                  GF_SECURITY_ADMIN_PASSWORD: "${ADMIN_PASS}"
                volumes:
                  - loki-grafana-data:/var/lib/grafana
                labels:
                  eh.portal.enable: "true"
                  eh.portal.name: "Grafana Loki"
                  eh.portal.subdomain: "loki"
                  eh.portal.category: "Observability"
                  eh.portal.port: "3000"
            volumes:
              loki-data:
              loki-grafana-data:
            """),
        new(
            "zabbix",
            "Zabbix (Server + Web + PostgreSQL)",
            "Monitoring",
            "Enterprise-grade network, server, VM, and cloud monitoring with Zabbix Server, Nginx Web UI, and PostgreSQL.",
            "zabbix",
            [new("WEB_PORT", "Web UI port", "8086"), new("TRAPPER_PORT", "Zabbix server port", "10051"), new("DB_PASS", "PostgreSQL password", "", true, "Auto-generated if left blank"), new("SUBDOMAIN", "Portal route slug", "zabbix")],
            """
            services:
              zabbix-postgres:
                image: postgres:16-alpine
                restart: unless-stopped
                environment:
                  POSTGRES_USER: "zabbix"
                  POSTGRES_PASSWORD: "${DB_PASS}"
                  POSTGRES_DB: "zabbix"
                volumes:
                  - zabbix-pg-data:/var/lib/postgresql/data
              zabbix-server:
                image: zabbix/zabbix-server-pgsql:alpine-7.0-latest
                restart: unless-stopped
                depends_on:
                  - zabbix-postgres
                ports:
                  - "${TRAPPER_PORT}:10051"
                environment:
                  DB_SERVER_HOST: "zabbix-postgres"
                  POSTGRES_USER: "zabbix"
                  POSTGRES_PASSWORD: "${DB_PASS}"
                  POSTGRES_DB: "zabbix"
              zabbix-web:
                image: zabbix/zabbix-web-nginx-pgsql:alpine-7.0-latest
                restart: unless-stopped
                depends_on:
                  - zabbix-postgres
                  - zabbix-server
                ports:
                  - "${WEB_PORT}:8080"
                environment:
                  ZBX_SERVER_HOST: "zabbix-server"
                  DB_SERVER_HOST: "zabbix-postgres"
                  POSTGRES_USER: "zabbix"
                  POSTGRES_PASSWORD: "${DB_PASS}"
                  POSTGRES_DB: "zabbix"
                  PHP_TZ: "UTC"
                labels:
                  eh.portal.enable: "true"
                  eh.portal.name: "Zabbix"
                  eh.portal.subdomain: "${SUBDOMAIN}"
                  eh.portal.category: "Monitoring"
                  eh.portal.port: "8080"
            volumes:
              zabbix-pg-data:
            """),
        // ── Databases & Data Stores ────────────────────────────────────────────
        new(
            "mariadb-adminer",
            "MariaDB 11 + Adminer",
            "Databases",
            "MariaDB relational database paired with the lightweight Adminer web UI.",
            "mariadb",
            [new("DB_PORT", "MariaDB port", "3306"), new("ADMINER_PORT", "Adminer UI port", "8085"), new("DB_NAME", "Database name", "appdb"), new("DB_USER", "Database user", "app"), new("DB_PASS", "User password", "", true, "Auto-generated if left blank"), new("ROOT_PASS", "Root password", "", true, "Auto-generated if left blank")],
            """
            services:
              mariadb:
                image: mariadb:11
                restart: unless-stopped
                ports:
                  - "${DB_PORT}:3306"
                environment:
                  MARIADB_DATABASE: "${DB_NAME}"
                  MARIADB_USER: "${DB_USER}"
                  MARIADB_PASSWORD: "${DB_PASS}"
                  MARIADB_ROOT_PASSWORD: "${ROOT_PASS}"
                volumes:
                  - mariadb-data:/var/lib/mysql
              adminer:
                image: adminer:latest
                restart: unless-stopped
                ports:
                  - "${ADMINER_PORT}:8080"
                labels:
                  eh.portal.enable: "true"
                  eh.portal.name: "Adminer"
                  eh.portal.subdomain: "adminer"
                  eh.portal.category: "Databases"
                  eh.portal.port: "8080"
            volumes:
              mariadb-data:
            """),
        new(
            "mysql",
            "MySQL 8.4",
            "Databases",
            "MySQL 8.4 LTS relational database server with persistent storage.",
            "mysql",
            [new("PORT", "MySQL port", "3306"), new("DB_NAME", "Database name", "appdb"), new("DB_USER", "Database user", "app"), new("DB_PASS", "User password", "", true, "Auto-generated if left blank"), new("ROOT_PASS", "Root password", "", true, "Auto-generated if left blank")],
            """
            services:
              mysql:
                image: mysql:8.4
                restart: unless-stopped
                ports:
                  - "${PORT}:3306"
                environment:
                  MYSQL_DATABASE: "${DB_NAME}"
                  MYSQL_USER: "${DB_USER}"
                  MYSQL_PASSWORD: "${DB_PASS}"
                  MYSQL_ROOT_PASSWORD: "${ROOT_PASS}"
                volumes:
                  - mysql-data:/var/lib/mysql
            volumes:
              mysql-data:
            """),
        new(
            "mongodb-express",
            "MongoDB 7 + Mongo Express",
            "Databases",
            "MongoDB document database with the Mongo Express web admin console.",
            "mongodb",
            [new("MONGO_PORT", "MongoDB port", "27017"), new("UI_PORT", "Mongo Express port", "8081"), new("MONGO_USER", "Root username", "admin"), new("MONGO_PASS", "Root password", "", true, "Auto-generated if left blank")],
            """
            services:
              mongodb:
                image: mongo:7
                restart: unless-stopped
                ports:
                  - "${MONGO_PORT}:27017"
                environment:
                  MONGO_INITDB_ROOT_USERNAME: "${MONGO_USER}"
                  MONGO_INITDB_ROOT_PASSWORD: "${MONGO_PASS}"
                volumes:
                  - mongo-data:/data/db
              mongo-express:
                image: mongo-express:latest
                restart: unless-stopped
                depends_on:
                  - mongodb
                ports:
                  - "${UI_PORT}:8081"
                environment:
                  ME_CONFIG_MONGODB_ADMINUSERNAME: "${MONGO_USER}"
                  ME_CONFIG_MONGODB_ADMINPASSWORD: "${MONGO_PASS}"
                  ME_CONFIG_MONGODB_URL: "mongodb://${MONGO_USER}:${MONGO_PASS}@mongodb:27017/"
                  ME_CONFIG_BASICAUTH: "false"
                labels:
                  eh.portal.enable: "true"
                  eh.portal.name: "Mongo Express"
                  eh.portal.subdomain: "mongo"
                  eh.portal.category: "Databases"
                  eh.portal.port: "8081"
            volumes:
              mongo-data:
            """),
        new(
            "redis-insight",
            "Redis 7 + RedisInsight",
            "Databases",
            "In-memory Redis data store paired with the official RedisInsight GUI.",
            "redis",
            [new("REDIS_PORT", "Redis port", "6379"), new("UI_PORT", "RedisInsight port", "5540")],
            """
            services:
              redis:
                image: redis:7-alpine
                restart: unless-stopped
                command: ["redis-server", "--appendonly", "yes"]
                ports:
                  - "${REDIS_PORT}:6379"
                volumes:
                  - redis-data:/data
              redisinsight:
                image: redis/redisinsight:latest
                restart: unless-stopped
                ports:
                  - "${UI_PORT}:5540"
                volumes:
                  - redisinsight-data:/data
                labels:
                  eh.portal.enable: "true"
                  eh.portal.name: "RedisInsight"
                  eh.portal.subdomain: "redis"
                  eh.portal.category: "Databases"
                  eh.portal.port: "5540"
            volumes:
              redis-data:
              redisinsight-data:
            """),
        new(
            "pgadmin",
            "pgAdmin 4",
            "Databases",
            "Feature-rich web administration & SQL query console for PostgreSQL.",
            "pgadmin",
            [new("PORT", "Host port", "5050"), new("EMAIL", "Admin email", "admin@local.lan"), new("PASSWORD", "Admin password", "", true, "Auto-generated if left blank"), new("SUBDOMAIN", "Portal route slug", "pgadmin")],
            """
            services:
              pgadmin:
                image: dpage/pgadmin4:latest
                restart: unless-stopped
                ports:
                  - "${PORT}:80"
                environment:
                  PGADMIN_DEFAULT_EMAIL: "${EMAIL}"
                  PGADMIN_DEFAULT_PASSWORD: "${PASSWORD}"
                volumes:
                  - pgadmin-data:/var/lib/pgadmin
                labels:
                  eh.portal.enable: "true"
                  eh.portal.name: "pgAdmin 4"
                  eh.portal.subdomain: "${SUBDOMAIN}"
                  eh.portal.category: "Databases"
                  eh.portal.port: "80"
            volumes:
              pgadmin-data:
            """),
        new(
            "influxdb",
            "InfluxDB 2",
            "Databases",
            "High-performance time-series database for metrics, IoT, and telemetry.",
            "influxdb",
            [new("PORT", "Host port", "8086"), new("SUBDOMAIN", "Portal route slug", "influxdb")],
            """
            services:
              influxdb:
                image: influxdb:2-alpine
                restart: unless-stopped
                ports:
                  - "${PORT}:8086"
                volumes:
                  - influxdb-data:/var/lib/influxdb2
                  - influxdb-config:/etc/influxdb2
                labels:
                  eh.portal.enable: "true"
                  eh.portal.name: "InfluxDB"
                  eh.portal.subdomain: "${SUBDOMAIN}"
                  eh.portal.category: "Databases"
                  eh.portal.port: "8086"
            volumes:
              influxdb-data:
              influxdb-config:
            """),
        new(
            "minio",
            "MinIO (S3 Object Storage)",
            "Databases",
            "Self-hosted Amazon S3-compatible object storage with web console (ideal for backups).",
            "minio",
            [new("API_PORT", "S3 API port", "9000"), new("CONSOLE_PORT", "Web Console port", "9001"), new("ROOT_USER", "Root user", "minioadmin"), new("ROOT_PASS", "Root password", "", true, "Auto-generated if left blank")],
            """
            services:
              minio:
                image: minio/minio:latest
                restart: unless-stopped
                command: server /data --console-address ":9001"
                ports:
                  - "${API_PORT}:9000"
                  - "${CONSOLE_PORT}:9001"
                environment:
                  MINIO_ROOT_USER: "${ROOT_USER}"
                  MINIO_ROOT_PASSWORD: "${ROOT_PASS}"
                volumes:
                  - minio-data:/data
                labels:
                  eh.portal.enable: "true"
                  eh.portal.name: "MinIO Console"
                  eh.portal.subdomain: "minio"
                  eh.portal.category: "Databases"
                  eh.portal.port: "9001"
            volumes:
              minio-data:
            """),
        // ── Utilities & Self-Hosted Tools ──────────────────────────────────────
        new(
            "it-tools",
            "IT-Tools",
            "Utilities",
            "Collection of 80+ handy developer & sysadmin tools (JWT, cron, regex, hashes, QR, JSON/YAML).",
            "it-tools",
            [new("PORT", "Host port", "8082"), new("SUBDOMAIN", "Portal route slug", "tools")],
            """
            services:
              it-tools:
                image: corentinth/it-tools:latest
                restart: unless-stopped
                ports:
                  - "${PORT}:80"
                labels:
                  eh.portal.enable: "true"
                  eh.portal.name: "IT-Tools"
                  eh.portal.subdomain: "${SUBDOMAIN}"
                  eh.portal.category: "Utilities"
                  eh.portal.port: "80"
            """),
        new(
            "stirling-pdf",
            "Stirling-PDF",
            "Utilities",
            "Self-hosted PDF toolbox: merge, split, OCR, convert, compress, and sign PDFs locally.",
            "stirling-pdf",
            [new("PORT", "Host port", "8083"), new("SUBDOMAIN", "Portal route slug", "pdf")],
            """
            services:
              stirling-pdf:
                image: docker.stirlingpdf.com/stirlingtools/stirling-pdf:latest
                restart: unless-stopped
                ports:
                  - "${PORT}:8080"
                volumes:
                  - stirling-data:/usr/share/tessdata
                  - stirling-configs:/configs
                labels:
                  eh.portal.enable: "true"
                  eh.portal.name: "Stirling-PDF"
                  eh.portal.subdomain: "${SUBDOMAIN}"
                  eh.portal.category: "Utilities"
                  eh.portal.port: "8080"
            volumes:
              stirling-data:
              stirling-configs:
            """),
        new(
            "filebrowser",
            "File Browser",
            "Utilities",
            "Clean web file manager to browse, upload, edit, and share host directories.",
            "filebrowser",
            [new("PORT", "Host port", "8084"), new("DATA_DIR", "Host directory to browse", "/srv/files"), new("SUBDOMAIN", "Portal route slug", "files")],
            """
            services:
              filebrowser:
                image: filebrowser/filebrowser:latest
                restart: unless-stopped
                ports:
                  - "${PORT}:80"
                volumes:
                  - "${DATA_DIR}:/srv"
                  - fb-db:/database
                  - fb-config:/config
                labels:
                  eh.portal.enable: "true"
                  eh.portal.name: "File Browser"
                  eh.portal.subdomain: "${SUBDOMAIN}"
                  eh.portal.category: "Utilities"
                  eh.portal.port: "80"
            volumes:
              fb-db:
              fb-config:
            """),
        new(
            "homepage",
            "Homepage Dashboard",
            "Utilities",
            "Fast, customizable application dashboard with Docker & service widget integrations.",
            "homepage",
            [new("PORT", "Host port", "3005"), new("SUBDOMAIN", "Portal route slug", "home")],
            """
            services:
              homepage:
                image: ghcr.io/gethomepage/homepage:latest
                restart: unless-stopped
                ports:
                  - "${PORT}:3000"
                volumes:
                  - homepage-config:/app/config
                  - /var/run/docker.sock:/var/run/docker.sock:ro
                labels:
                  eh.portal.enable: "true"
                  eh.portal.name: "Homepage"
                  eh.portal.subdomain: "${SUBDOMAIN}"
                  eh.portal.category: "Utilities"
                  eh.portal.port: "3000"
            volumes:
              homepage-config:
            """),
        new(
            "openspeedtest",
            "OpenSpeedTest",
            "Utilities",
            "Self-hosted HTML5 LAN/WAN network speed test with zero client dependencies.",
            "openspeedtest",
            [new("PORT", "Host port", "3008"), new("SUBDOMAIN", "Portal route slug", "speedtest")],
            """
            services:
              openspeedtest:
                image: openspeedtest/latest:latest
                restart: unless-stopped
                ports:
                  - "${PORT}:3000"
                labels:
                  eh.portal.enable: "true"
                  eh.portal.name: "SpeedTest"
                  eh.portal.subdomain: "${SUBDOMAIN}"
                  eh.portal.category: "Utilities"
                  eh.portal.port: "3000"
            """),
        new(
            "ntfy",
            "ntfy Push Notifications",
            "Utilities",
            "Self-hosted HTTP pub-sub push notification server (pairs natively with DockManager webhooks).",
            "ntfy",
            [new("PORT", "Host port", "8087"), new("SUBDOMAIN", "Portal route slug", "ntfy")],
            """
            services:
              ntfy:
                image: binwiederhier/ntfy:latest
                restart: unless-stopped
                command: ["serve"]
                ports:
                  - "${PORT}:80"
                volumes:
                  - ntfy-cache:/var/cache/ntfy
                  - ntfy-etc:/etc/ntfy
                labels:
                  eh.portal.enable: "true"
                  eh.portal.name: "ntfy"
                  eh.portal.subdomain: "${SUBDOMAIN}"
                  eh.portal.category: "Utilities"
                  eh.portal.port: "80"
            volumes:
              ntfy-cache:
              ntfy-etc:
            """),
        // ── Networking & Security ──────────────────────────────────────────────
        new(
            "adguard-home",
            "AdGuard Home (DNS)",
            "Networking",
            "Network-wide DNS ad & tracker blocker with DNS-over-HTTPS and per-client rules.",
            "adguard-home",
            [new("DNS_PORT", "DNS port", "53"), new("SETUP_PORT", "Initial setup UI port", "3003"), new("WEB_PORT", "Admin UI port", "8089"), new("SUBDOMAIN", "Portal route slug", "adguard")],
            """
            services:
              adguardhome:
                image: adguard/adguardhome:latest
                restart: unless-stopped
                ports:
                  - "${DNS_PORT}:53/tcp"
                  - "${DNS_PORT}:53/udp"
                  - "${SETUP_PORT}:3000/tcp"
                  - "${WEB_PORT}:80/tcp"
                volumes:
                  - adguard-work:/opt/adguardhome/work
                  - adguard-conf:/opt/adguardhome/conf
                labels:
                  eh.portal.enable: "true"
                  eh.portal.name: "AdGuard Home"
                  eh.portal.subdomain: "${SUBDOMAIN}"
                  eh.portal.category: "Networking"
                  eh.portal.port: "80"
            volumes:
              adguard-work:
              adguard-conf:
            """),
        new(
            "wg-easy",
            "WireGuard Easy (VPN)",
            "Networking",
            "WireGuard VPN server with a clean web UI for QR codes and client management.",
            "wg-easy",
            [new("WG_HOST", "Public hostname or IP", "vpn.example.com"), new("WG_PORT", "WireGuard UDP port", "51820"), new("UI_PORT", "Web UI port", "51821"), new("SUBDOMAIN", "Portal route slug", "vpn")],
            """
            services:
              wg-easy:
                image: ghcr.io/wg-easy/wg-easy:latest
                restart: unless-stopped
                environment:
                  WG_HOST: "${WG_HOST}"
                  WG_PORT: "${WG_PORT}"
                ports:
                  - "${WG_PORT}:51820/udp"
                  - "${UI_PORT}:51821/tcp"
                cap_add:
                  - NET_ADMIN
                  - SYS_MODULE
                sysctls:
                  - net.ipv4.ip_forward=1
                  - net.ipv4.conf.all.src_valid_mark=1
                volumes:
                  - wg-easy-data:/etc/wireguard
                labels:
                  eh.portal.enable: "true"
                  eh.portal.name: "WireGuard"
                  eh.portal.subdomain: "${SUBDOMAIN}"
                  eh.portal.category: "Networking"
                  eh.portal.port: "51821"
            volumes:
              wg-easy-data:
            """),
        new(
            "cloudflared",
            "Cloudflare Tunnel",
            "Networking",
            "Outbound-only Cloudflare Tunnel connector for exposing apps without opening firewall ports.",
            "cloudflared",
            [new("TUNNEL_TOKEN", "Cloudflare Tunnel token", "", true, "Paste from Cloudflare Zero Trust dashboard")],
            """
            services:
              cloudflared:
                image: cloudflare/cloudflared:latest
                restart: unless-stopped
                command: tunnel --no-autoupdate run
                environment:
                  TUNNEL_TOKEN: "${TUNNEL_TOKEN}"
            """),
        // ── Media & Photos ─────────────────────────────────────────────────────
        new(
            "navidrome",
            "Navidrome Music Server",
            "Media",
            "Fast, modern Subsonic-compatible self-hosted music streaming server.",
            "navidrome",
            [new("PORT", "Host port", "4533"), new("MUSIC_DIR", "Host music directory", "/srv/music"), new("SUBDOMAIN", "Portal route slug", "music")],
            """
            services:
              navidrome:
                image: deluan/navidrome:latest
                restart: unless-stopped
                ports:
                  - "${PORT}:4533"
                volumes:
                  - navidrome-data:/data
                  - "${MUSIC_DIR}:/music:ro"
                labels:
                  eh.portal.enable: "true"
                  eh.portal.name: "Navidrome"
                  eh.portal.subdomain: "${SUBDOMAIN}"
                  eh.portal.category: "Media"
                  eh.portal.port: "4533"
            volumes:
              navidrome-data:
            """),
        new(
            "immich",
            "Immich (Photo & Video Backup)",
            "Media",
            "High-performance self-hosted photo and video management solution (Google Photos alternative).",
            "immich",
            [new("PORT", "Host port", "2283"), new("UPLOAD_DIR", "Host upload directory", "/srv/immich"), new("DB_PASS", "Postgres password", "", true, "Auto-generated if left blank"), new("SUBDOMAIN", "Portal route slug", "photos")],
            """
            services:
              immich-server:
                image: ghcr.io/immich-app/immich-server:release
                restart: unless-stopped
                ports:
                  - "${PORT}:2283"
                environment:
                  DB_HOSTNAME: "immich-postgres"
                  DB_USERNAME: "postgres"
                  DB_PASSWORD: "${DB_PASS}"
                  DB_DATABASE_NAME: "immich"
                  REDIS_HOSTNAME: "immich-redis"
                volumes:
                  - "${UPLOAD_DIR}:/usr/src/app/upload"
                depends_on:
                  - immich-redis
                  - immich-postgres
                labels:
                  eh.portal.enable: "true"
                  eh.portal.name: "Immich"
                  eh.portal.subdomain: "${SUBDOMAIN}"
                  eh.portal.category: "Media"
                  eh.portal.port: "2283"
              immich-redis:
                image: redis:7-alpine
                restart: unless-stopped
              immich-postgres:
                image: tensorchord/pgvecto-rs:pg14-v0.2.0
                restart: unless-stopped
                environment:
                  POSTGRES_PASSWORD: "${DB_PASS}"
                  POSTGRES_USER: "postgres"
                  POSTGRES_DB: "immich"
                volumes:
                  - immich-pgdata:/var/lib/postgresql/data
            volumes:
              immich-pgdata:
            """),
        // ── Developer & Productivity ───────────────────────────────────────────
        new(
            "gitea",
            "Gitea (Self-Hosted Git)",
            "Developer",
            "Lightweight, fast self-hosted Git service with Actions CI/CD and issue tracking.",
            "gitea",
            [new("HTTP_PORT", "Web UI port", "3006"), new("SSH_PORT", "Git SSH port", "2222"), new("SUBDOMAIN", "Portal route slug", "git")],
            """
            services:
              gitea:
                image: gitea/gitea:latest
                restart: unless-stopped
                ports:
                  - "${HTTP_PORT}:3000"
                  - "${SSH_PORT}:22"
                volumes:
                  - gitea-data:/data
                labels:
                  eh.portal.enable: "true"
                  eh.portal.name: "Gitea"
                  eh.portal.subdomain: "${SUBDOMAIN}"
                  eh.portal.category: "Developer"
                  eh.portal.port: "3000"
            volumes:
              gitea-data:
            """),
        new(
            "code-server",
            "VS Code Server",
            "Developer",
            "Run full VS Code on your server and access it cleanly from any browser.",
            "code-server",
            [new("PORT", "Host port", "8445"), new("PASSWORD", "Login password", "", true, "Auto-generated if left blank"), new("SUBDOMAIN", "Portal route slug", "code")],
            """
            services:
              code-server:
                image: lscr.io/linuxserver/code-server:latest
                restart: unless-stopped
                ports:
                  - "${PORT}:8443"
                environment:
                  PASSWORD: "${PASSWORD}"
                volumes:
                  - code-server-config:/config
                labels:
                  eh.portal.enable: "true"
                  eh.portal.name: "VS Code"
                  eh.portal.subdomain: "${SUBDOMAIN}"
                  eh.portal.category: "Developer"
                  eh.portal.port: "8443"
            volumes:
              code-server-config:
            """),
        new(
            "n8n",
            "n8n Workflow Automation",
            "Productivity",
            "Visual workflow automation platform with 400+ integrations, webhooks, and AI nodes.",
            "n8n",
            [new("PORT", "Host port", "5678"), new("SUBDOMAIN", "Portal route slug", "n8n")],
            """
            services:
              n8n:
                image: docker.n8n.io/n8nio/n8n:latest
                restart: unless-stopped
                ports:
                  - "${PORT}:5678"
                volumes:
                  - n8n-data:/home/node/.n8n
                labels:
                  eh.portal.enable: "true"
                  eh.portal.name: "n8n"
                  eh.portal.subdomain: "${SUBDOMAIN}"
                  eh.portal.category: "Productivity"
                  eh.portal.port: "5678"
            volumes:
              n8n-data:
            """),
        new(
            "paperless-ngx",
            "Paperless-ngx (Documents & OCR)",
            "Productivity",
            "Self-hosted document management system with full-text OCR, tagging, and search.",
            "paperless-ngx",
            [new("PORT", "Host port", "8000"), new("ADMIN_USER", "Admin username", "admin"), new("ADMIN_PASS", "Admin password", "", true, "Auto-generated if left blank"), new("SUBDOMAIN", "Portal route slug", "docs")],
            """
            services:
              broker:
                image: redis:7-alpine
                restart: unless-stopped
              webserver:
                image: ghcr.io/paperless-ngx/paperless-ngx:latest
                restart: unless-stopped
                depends_on:
                  - broker
                ports:
                  - "${PORT}:8000"
                environment:
                  PAPERLESS_REDIS: "redis://broker:6379"
                  PAPERLESS_ADMIN_USER: "${ADMIN_USER}"
                  PAPERLESS_ADMIN_PASSWORD: "${ADMIN_PASS}"
                volumes:
                  - paperless-data:/usr/src/paperless/data
                  - paperless-media:/usr/src/paperless/media
                  - paperless-export:/usr/src/paperless/export
                  - paperless-consume:/usr/src/paperless/consume
                labels:
                  eh.portal.enable: "true"
                  eh.portal.name: "Paperless-ngx"
                  eh.portal.subdomain: "${SUBDOMAIN}"
                  eh.portal.category: "Productivity"
                  eh.portal.port: "8000"
            volumes:
              paperless-data:
              paperless-media:
              paperless-export:
              paperless-consume:
            """),
        new(
            "memos",
            "Memos (Notes)",
            "Productivity",
            "Privacy-first, lightweight self-hosted note-taking and knowledge capture service.",
            "memos",
            [new("PORT", "Host port", "5230"), new("SUBDOMAIN", "Portal route slug", "memos")],
            """
            services:
              memos:
                image: neosmemo/memos:stable
                restart: unless-stopped
                ports:
                  - "${PORT}:5230"
                volumes:
                  - memos-data:/var/opt/memos
                labels:
                  eh.portal.enable: "true"
                  eh.portal.name: "Memos"
                  eh.portal.subdomain: "${SUBDOMAIN}"
                  eh.portal.category: "Productivity"
                  eh.portal.port: "5230"
            volumes:
              memos-data:
            """),
        new(
            "excalidraw",
            "Excalidraw Whiteboard",
            "Productivity",
            "Self-hosted hand-drawn style virtual whiteboard for diagrams and architecture sketches.",
            "excalidraw",
            [new("PORT", "Host port", "5001"), new("SUBDOMAIN", "Portal route slug", "draw")],
            """
            services:
              excalidraw:
                image: excalidraw/excalidraw:latest
                restart: unless-stopped
                ports:
                  - "${PORT}:80"
                labels:
                  eh.portal.enable: "true"
                  eh.portal.name: "Excalidraw"
                  eh.portal.subdomain: "${SUBDOMAIN}"
                  eh.portal.category: "Productivity"
                  eh.portal.port: "80"
            """)
    ];

    private static readonly JsonSerializerOptions CatalogJson = new() { PropertyNameCaseInsensitive = true };

    public static async Task<List<AppTemplateItem>> ListAllAsync(SqliteWalStore store, IHttpClientFactory http, CancellationToken ct)
    {
        var cfg = await store.GetConfigObjectAsync(ConfigKey, new AppTemplatesConfig(), ct).ConfigureAwait(false);
        var list = new List<AppTemplateItem>(BuiltIn);
        if (!string.IsNullOrWhiteSpace(cfg.CustomCatalogUrl)
            && Uri.TryCreate(cfg.CustomCatalogUrl.Trim(), UriKind.Absolute, out var uri)
            && (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp)
            && !uri.Host.Equals("169.254.169.254", StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                var client = http.CreateClient("gitops");
                using var resp = await client.GetAsync(uri, ct).ConfigureAwait(false);
                if (resp.IsSuccessStatusCode)
                {
                    var json = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                    var custom = JsonSerializer.Deserialize<List<AppTemplateItem>>(json, CatalogJson);
                    if (custom is not null) list.AddRange(custom);
                }
            }
            catch { /* keep built-in catalog resilient if custom URL is offline */ }
        }
        return list;
    }

    public static string Render(AppTemplateItem template, Dictionary<string, string>? values)
    {
        var yaml = template.ComposeTemplate;
        foreach (var v in template.Variables)
        {
            var val = values is not null && values.TryGetValue(v.Key, out var provided) && !string.IsNullOrWhiteSpace(provided)
                ? provided.Trim()
                : (!string.IsNullOrWhiteSpace(v.DefaultValue) ? v.DefaultValue : (v.IsSecret ? GenerateRandomSecret() : ""));
            yaml = yaml.Replace("${" + v.Key + "}", val, StringComparison.Ordinal);
        }
        return yaml;
    }

    private static string GenerateRandomSecret()
        => Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
}
