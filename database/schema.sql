SET NAMES utf8mb4;
SET FOREIGN_KEY_CHECKS = 0;

CREATE TABLE IF NOT EXISTS tenants (
    id              INT AUTO_INCREMENT PRIMARY KEY,
    slug            VARCHAR(64)  NOT NULL,
    name            VARCHAR(191) NOT NULL,
    is_default      TINYINT(1)   NOT NULL DEFAULT 0,
    status          VARCHAR(16)  NOT NULL DEFAULT 'active',
    scan_any_target TINYINT(1)   NOT NULL DEFAULT 0,
    created_by      INT          NULL,
    created_at      DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    uuid            CHAR(36)     NOT NULL,
    UNIQUE KEY uniq_tenant_slug (slug),
    UNIQUE KEY uniq_tenants_uuid (uuid)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS tenant_settings (
    tenant_id INT          NOT NULL,
    `key`     VARCHAR(191) NOT NULL,
    value     TEXT         NOT NULL,
    PRIMARY KEY (tenant_id, `key`),
    CONSTRAINT fk_tsettings_tenant FOREIGN KEY (tenant_id)
        REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS ip_groups (
    id          INT AUTO_INCREMENT PRIMARY KEY,
    tenant_id   INT NOT NULL,
    name        VARCHAR(191) NOT NULL,
    color       VARCHAR(32)  DEFAULT '#6c63ff',
    description TEXT,
    created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uniq_group_tenant_name (tenant_id, name),
    UNIQUE KEY uniq_ip_groups_tenant_id (tenant_id, id),
    CONSTRAINT fk_ip_groups_tenant FOREIGN KEY (tenant_id)
        REFERENCES tenants(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS users (
    id            INT AUTO_INCREMENT PRIMARY KEY,
    tenant_id     INT NOT NULL,
    username      VARCHAR(191) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    role          VARCHAR(64)  NOT NULL DEFAULT 'viewer',
    is_super_admin TINYINT(1) NOT NULL DEFAULT 0,
    email         VARCHAR(191) NULL,
    group_id      INT NULL,
    created_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_login_at DATETIME NULL,
    email_verified_at DATETIME NULL,
    email_2fa     TINYINT(1) NOT NULL DEFAULT 0,
    sessions_revoked_at DATETIME NULL,
    uuid          CHAR(36) NOT NULL,
    UNIQUE KEY uniq_users_tenant_id (tenant_id, id),
    UNIQUE KEY uniq_users_uuid (uuid),
    CONSTRAINT fk_users_tenant FOREIGN KEY (tenant_id)
        REFERENCES tenants(id),
    CONSTRAINT fk_users_group FOREIGN KEY (group_id)
        REFERENCES ip_groups(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS subnets (
    id           INT AUTO_INCREMENT PRIMARY KEY,
    tenant_id    INT NOT NULL,
    name         VARCHAR(191) NOT NULL,
    cidr         VARCHAR(191) NOT NULL,
    description  TEXT,
    vlan_id      INT NULL,
    created_at   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_scan_at DATETIME NULL,
    auto_scan_nodes       TEXT NULL,
    auto_scan_external    TINYINT(1) NOT NULL DEFAULT 0,
    last_external_scan_at DATETIME NULL,
    auto_scan_mode        VARCHAR(16) NOT NULL DEFAULT 'inherit',
    auto_scan_interval    VARCHAR(16) NULL,
    auto_scan_time        VARCHAR(5) NULL,
    auto_scan_type        VARCHAR(32) NULL,
    client_requests       TINYINT(1) NOT NULL DEFAULT 0,
    UNIQUE KEY uniq_subnet_tenant_cidr (tenant_id, cidr),
    UNIQUE KEY uniq_subnets_tenant_id (tenant_id, id),
    CONSTRAINT fk_subnets_tenant FOREIGN KEY (tenant_id)
        REFERENCES tenants(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS ip_addresses (
    id               INT AUTO_INCREMENT PRIMARY KEY,
    tenant_id        INT NOT NULL,
    subnet_id        INT NOT NULL,
    ip               VARCHAR(45) NOT NULL,
    hostname         VARCHAR(255) DEFAULT '',
    status           VARCHAR(32)  NOT NULL DEFAULT 'free',
    os               VARCHAR(64)  NOT NULL DEFAULT 'unknown',
    last_seen        DATETIME NULL,
    notes            TEXT,
    open_ports       TEXT,
    latency          INT NULL,
    scan_reason      VARCHAR(191) NULL,
    virtualizor_link VARCHAR(512) NULL,
    vmid             VARCHAR(32)  NULL,
    vname            VARCHAR(255) NULL,
    vserver          VARCHAR(191) NULL,
    UNIQUE KEY uniq_subnet_ip (subnet_id, ip),
    UNIQUE KEY uniq_ip_addresses_tenant_id (tenant_id, id),
    KEY idx_ip_t_subnet (tenant_id, subnet_id),
    KEY idx_ip_tenant_ip (tenant_id, ip),
    CONSTRAINT fk_ip_subnet_t FOREIGN KEY (tenant_id, subnet_id)
        REFERENCES subnets(tenant_id, id) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS scan_jobs (
    id            INT AUTO_INCREMENT PRIMARY KEY,
    tenant_id     INT NOT NULL,
    target        VARCHAR(191) NOT NULL,
    scan_type     VARCHAR(32)  NOT NULL DEFAULT 'quick',
    status        VARCHAR(32)  NOT NULL DEFAULT 'pending',
    progress      INT NOT NULL DEFAULT 0,
    progress_text VARCHAR(255) DEFAULT '',
    started_at    DATETIME NULL,
    completed_at  DATETIME NULL,
    created_by    INT NULL,
    error_message TEXT,
    scan_params    TEXT NULL,
    result_summary MEDIUMTEXT NULL,
    UNIQUE KEY uniq_scan_jobs_tenant_id (tenant_id, id),
    KEY idx_scan_tenant_status (tenant_id, status),
    CONSTRAINT fk_scan_jobs_tenant FOREIGN KEY (tenant_id)
        REFERENCES tenants(id),
    CONSTRAINT fk_scan_user FOREIGN KEY (created_by)
        REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS settings (
    `key`  VARCHAR(191) PRIMARY KEY,
    value  TEXT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS ip_group_members (
    id       INT AUTO_INCREMENT PRIMARY KEY,
    tenant_id INT NOT NULL,
    group_id INT NOT NULL,
    ip_id    INT NOT NULL,
    from_request TINYINT(1) NOT NULL DEFAULT 0,
    UNIQUE KEY uniq_group_ip (group_id, ip_id),
    KEY idx_igm_t_group (tenant_id, group_id),
    KEY idx_igm_t_ip (tenant_id, ip_id),
    CONSTRAINT fk_igm_group_t FOREIGN KEY (tenant_id, group_id)
        REFERENCES ip_groups(tenant_id, id) ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT fk_igm_ip_t FOREIGN KEY (tenant_id, ip_id)
        REFERENCES ip_addresses(tenant_id, id) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS audit_log (
    id         INT AUTO_INCREMENT PRIMARY KEY,
    tenant_id  INT NULL,
    user_id    INT NULL,
    username   VARCHAR(191) NOT NULL DEFAULT 'system',
    action     VARCHAR(128) NOT NULL,
    target     VARCHAR(255) NOT NULL DEFAULT '',
    details    TEXT,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_audit_tenant_created (tenant_id, created_at),
    CONSTRAINT fk_audit_log_tenant FOREIGN KEY (tenant_id)
        REFERENCES tenants(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS ip_history (
    id         INT AUTO_INCREMENT PRIMARY KEY,
    tenant_id  INT NOT NULL,
    ip_id      INT NOT NULL,
    old_status VARCHAR(32) NULL,
    new_status VARCHAR(32) NOT NULL,
    old_os     VARCHAR(64) NULL,
    new_os     VARCHAR(64) NULL,
    changed_by VARCHAR(191) DEFAULT 'scanner',
    details    TEXT,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_history_t_ip (tenant_id, ip_id),
    KEY idx_history_tenant_created (tenant_id, created_at),
    CONSTRAINT fk_history_ip_t FOREIGN KEY (tenant_id, ip_id)
        REFERENCES ip_addresses(tenant_id, id) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS notifications (
    id         INT AUTO_INCREMENT PRIMARY KEY,
    tenant_id  INT NOT NULL,
    type       VARCHAR(64)  NOT NULL,
    title      VARCHAR(255) NOT NULL,
    message    TEXT,
    severity   VARCHAR(32)  NOT NULL DEFAULT 'info',
    `read`     TINYINT NOT NULL DEFAULT 0,
    target_url VARCHAR(512) DEFAULT '',
    group_key  VARCHAR(191) NULL,
    subject    VARCHAR(191) NULL,
    state      VARCHAR(16)  NULL,
    occurrence_id INT NULL,
    repeats    INT NOT NULL DEFAULT 0,
    flaps      INT NOT NULL DEFAULT 0,
    dismissed  TINYINT NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_event_at DATETIME NULL,
    guest      VARCHAR(191) NULL,
    guest_power VARCHAR(16) NULL,
    KEY idx_notif_tenant_group (tenant_id, group_key),
    KEY idx_notif_tenant_occ (tenant_id, occurrence_id, last_event_at),
    CONSTRAINT fk_notifications_tenant FOREIGN KEY (tenant_id)
        REFERENCES tenants(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS notification_groups (
    occurrence_id INT PRIMARY KEY,
    tenant_id   INT NOT NULL,
    group_key   VARCHAR(191) NOT NULL,
    head_id     INT NOT NULL,
    items       INT NOT NULL,
    events      INT NOT NULL,
    unread      INT NOT NULL,
    visible     INT NOT NULL,
    first_at    DATETIME NOT NULL,
    last_at     DATETIME NOT NULL,
    max_rank    TINYINT NOT NULL,
    unread_rank TINYINT NULL,
    flaps       INT NOT NULL,
    subjects    INT NOT NULL,
    subject_min VARCHAR(191) NULL,
    subject_max VARCHAR(191) NULL,
    INDEX idx_ngroups_last (last_at, head_id),
    INDEX idx_ngroups_unread (unread, unread_rank),
    KEY idx_ngroups_tenant_last (tenant_id, last_at, head_id),
    KEY idx_ngroups_tenant_unread (tenant_id, unread, unread_rank),
    CONSTRAINT fk_notification_groups_tenant FOREIGN KEY (tenant_id)
        REFERENCES tenants(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Notifications waiting to leave the app, one row per channel (App\Notify\Outbox).
CREATE TABLE IF NOT EXISTS notification_outbox (
    id              BIGINT AUTO_INCREMENT PRIMARY KEY,
    tenant_id       INT NOT NULL,
    channel         VARCHAR(16)  NOT NULL,
    notification_id INT NULL,
    type            VARCHAR(64)  NOT NULL,
    severity        VARCHAR(32)  NOT NULL,
    title           VARCHAR(255) NOT NULL,
    message         TEXT,
    target_url      VARCHAR(512) NOT NULL DEFAULT '',
    subject         VARCHAR(191) NULL,
    guest_name      VARCHAR(191) NULL,
    created_at      DATETIME NOT NULL,
    KEY idx_notif_outbox_t_due (tenant_id, channel, created_at),
    CONSTRAINT fk_notif_outbox_tenant FOREIGN KEY (tenant_id)
        REFERENCES tenants(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- The delivery log: one row per mail recipient or webhook request. The payload is kept only until
-- the delivery ends; the webhook's URL is never stored here, only its scheme and host. tries: the
-- unix time of each attempt, comma-separated, for the hourly webhook cap.
CREATE TABLE IF NOT EXISTS notification_deliveries (
    id              BIGINT AUTO_INCREMENT PRIMARY KEY,
    tenant_id       INT NOT NULL,
    batch           CHAR(16)     NOT NULL,
    channel         VARCHAR(16)  NOT NULL,
    kind            VARCHAR(16)  NOT NULL,
    target          VARCHAR(255) NOT NULL,
    summary         VARCHAR(255) NOT NULL,
    events          INT NOT NULL,
    types           VARCHAR(255) NOT NULL,
    format          VARCHAR(16)  NULL,
    status          VARCHAR(16)  NOT NULL,
    attempts        INT NOT NULL DEFAULT 0,
    tries           VARCHAR(255) NULL,
    http_status     INT NULL,
    error           VARCHAR(500) NULL,
    payload         MEDIUMTEXT NULL,
    next_attempt_at DATETIME NULL,
    created_at      DATETIME NOT NULL,
    finished_at     DATETIME NULL,
    KEY idx_notif_deliv_t_status (tenant_id, status, next_attempt_at),
    KEY idx_notif_deliv_t_channel (tenant_id, channel, created_at),
    CONSTRAINT fk_notif_deliv_tenant FOREIGN KEY (tenant_id)
        REFERENCES tenants(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS api_keys (
    id         INT AUTO_INCREMENT PRIMARY KEY,
    tenant_id  INT NOT NULL,
    name       VARCHAR(191) NOT NULL,
    key_hash   VARCHAR(191) NOT NULL UNIQUE,
    prefix     VARCHAR(64)  NOT NULL,
    user_id    INT NOT NULL,
    last_used  DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    revoked_at DATETIME NULL,
    revoked_by VARCHAR(191) NULL,
    KEY idx_apikey_t_user (tenant_id, user_id),
    KEY fk_apikey_user (user_id),
    CONSTRAINT fk_apikey_user_t FOREIGN KEY (tenant_id, user_id)
        REFERENCES users(tenant_id, id) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS tags (
    id    INT AUTO_INCREMENT PRIMARY KEY,
    tenant_id INT NOT NULL,
    name  VARCHAR(191) NOT NULL,
    color VARCHAR(32) DEFAULT '#6c63ff',
    UNIQUE KEY uniq_tag_tenant_name (tenant_id, name),
    UNIQUE KEY uniq_tags_tenant_id (tenant_id, id),
    CONSTRAINT fk_tags_tenant FOREIGN KEY (tenant_id)
        REFERENCES tenants(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS ip_tags (
    id     INT AUTO_INCREMENT PRIMARY KEY,
    tenant_id INT NOT NULL,
    ip_id  INT NOT NULL,
    tag_id INT NOT NULL,
    UNIQUE KEY uniq_ip_tag (ip_id, tag_id),
    KEY idx_iptag_t_ip (tenant_id, ip_id),
    KEY idx_iptag_t_tag (tenant_id, tag_id),
    CONSTRAINT fk_iptag_ip_t FOREIGN KEY (tenant_id, ip_id)
        REFERENCES ip_addresses(tenant_id, id) ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT fk_iptag_tag_t FOREIGN KEY (tenant_id, tag_id)
        REFERENCES tags(tenant_id, id) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS ping_targets (
    id          INT AUTO_INCREMENT PRIMARY KEY,
    tenant_id   INT NOT NULL,
    ip_id       INT NOT NULL UNIQUE,
    enabled     TINYINT NOT NULL DEFAULT 1,
    interval_ms INT NOT NULL DEFAULT 60000,
    created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_pingtarget_t_ip (tenant_id, ip_id),
    CONSTRAINT fk_pingtarget_ip_t FOREIGN KEY (tenant_id, ip_id)
        REFERENCES ip_addresses(tenant_id, id) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS ping_history (
    id         INT AUTO_INCREMENT PRIMARY KEY,
    tenant_id  INT NOT NULL,
    ip_id      INT NOT NULL,
    latency    INT NULL,
    reachable  TINYINT NOT NULL DEFAULT 0,
    checked_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_pinghist_t_ip (tenant_id, ip_id),
    KEY idx_pinghist_tenant_time (tenant_id, checked_at),
    CONSTRAINT fk_pinghist_ip_t FOREIGN KEY (tenant_id, ip_id)
        REFERENCES ip_addresses(tenant_id, id) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS custom_ports (
    id         INT AUTO_INCREMENT PRIMARY KEY,
    tenant_id  INT NOT NULL,
    port       VARCHAR(32) NOT NULL,
    service    VARCHAR(128) NOT NULL,
    product    VARCHAR(191) NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uniq_port_tenant_port (tenant_id, port),
    CONSTRAINT fk_custom_ports_tenant FOREIGN KEY (tenant_id)
        REFERENCES tenants(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS virtualizor_servers (
    id                INT AUTO_INCREMENT PRIMARY KEY,
    tenant_id         INT NOT NULL,
    source            VARCHAR(8)   NOT NULL DEFAULT 'ui',
    name              VARCHAR(191) NOT NULL,
    host              VARCHAR(255) NOT NULL,
    credentials       TEXT         NULL,
    created_by        INT          NULL,
    created_at        DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at        DATETIME     NULL,
    last_sync_at      DATETIME     NULL,
    last_sync_status  VARCHAR(16)  NULL,
    last_sync_error   VARCHAR(255) NULL,
    last_sync_summary TEXT         NULL,
    last_success_at   DATETIME     NULL,
    failing_since     DATETIME     NULL,
    vps_count         INT          NULL,
    provider          VARCHAR(16)  NOT NULL DEFAULT 'virtualizor',
    api_port          INT          NULL,
    token_name        VARCHAR(191) NULL,
    verify_tls        TINYINT(1)   NULL,
    power_enabled     TINYINT(1)   NOT NULL DEFAULT 0,
    console_enabled   TINYINT(1)   NOT NULL DEFAULT 0,
    UNIQUE KEY uniq_virtualizor_servers_tenant_id (tenant_id, id),
    CONSTRAINT fk_virtualizor_servers_tenant FOREIGN KEY (tenant_id)
        REFERENCES tenants(id),
    CONSTRAINT chk_virt_source CHECK (source = 'ui')
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS virtualizor_vps (
    id                 INT AUTO_INCREMENT PRIMARY KEY,
    tenant_id          INT NOT NULL,
    server_id          INT          NOT NULL,
    vpsid              VARCHAR(32)  NOT NULL,
    vps_name           VARCHAR(64)  NULL,
    hostname           VARCHAR(255) NULL,
    state              VARCHAR(24)  NOT NULL DEFAULT 'unknown',
    suspend_reason     VARCHAR(255) NULL,
    virt               VARCHAR(16)  NULL,
    os_name            VARCHAR(128) NULL,
    os_distro          VARCHAR(64)  NULL,
    plan_id            VARCHAR(16)  NULL,
    plan_name          VARCHAR(191) NULL,
    ram_mb             INT          NULL,
    cores              INT          NULL,
    cpu_units          INT          NULL,
    disk_gb            DECIMAL(12,2) NULL,
    bandwidth_limit_gb DECIMAL(12,2) NULL,
    bandwidth_used_gb  DECIMAL(12,2) NULL,
    owner_uid          VARCHAR(16)  NULL,
    owner_email        VARCHAR(191) NULL,
    mac                VARCHAR(64)  NULL,
    ipv4               TEXT         NULL,
    ipv6               TEXT         NULL,
    cpu_percent        DECIMAL(7,2) NULL,
    ram_used_mb        INT          NULL,
    disk_used_gb       DECIMAL(12,2) NULL,
    net_in             BIGINT       NULL,
    net_out            BIGINT       NULL,
    usage_at           DATETIME     NULL,
    first_seen_at      DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_synced_at     DATETIME     NULL,
    removed_at         DATETIME     NULL,
    node               VARCHAR(64)  NULL,
    tags               VARCHAR(255) NULL,
    pool               VARCHAR(64)  NULL,
    ip_source          VARCHAR(16)  NULL,
    ip_override        TEXT         NULL,
    notes              TEXT         NULL,
    stats_cache        MEDIUMTEXT   NULL,
    stats_at           DATETIME     NULL,
    ip_read_at         DATETIME     NULL,
    ip_complete        TINYINT(1)   NOT NULL DEFAULT 0,
    UNIQUE KEY uniq_virt_vps (server_id, vpsid),
    KEY idx_virt_vps_state (state),
    KEY idx_virt_vps_t_server (tenant_id, server_id),
    CONSTRAINT fk_virt_vps_server_t FOREIGN KEY (tenant_id, server_id)
        REFERENCES virtualizor_servers(tenant_id, id) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE INDEX idx_ip_subnet          ON ip_addresses(subnet_id);
CREATE INDEX idx_ip_status          ON ip_addresses(status);
CREATE INDEX idx_scan_status        ON scan_jobs(status);
CREATE INDEX idx_scan_started       ON scan_jobs(started_at);
CREATE INDEX idx_scan_completed     ON scan_jobs(completed_at);
CREATE INDEX idx_group_members_grp  ON ip_group_members(group_id);
CREATE INDEX idx_group_members_ip   ON ip_group_members(ip_id);
CREATE INDEX idx_audit_created      ON audit_log(created_at);
CREATE INDEX idx_audit_action       ON audit_log(action);
CREATE INDEX idx_audit_username     ON audit_log(username);
CREATE INDEX idx_ip_history_ip      ON ip_history(ip_id);
CREATE INDEX idx_ip_history_created ON ip_history(created_at);
CREATE INDEX idx_ip_history_status  ON ip_history(new_status);
CREATE INDEX idx_notif_read         ON notifications(`read`);
CREATE INDEX idx_notif_severity     ON notifications(severity);
CREATE INDEX idx_notif_type         ON notifications(type);
CREATE INDEX idx_ping_history_ip    ON ping_history(ip_id);
CREATE INDEX idx_ping_history_time  ON ping_history(checked_at);
CREATE INDEX idx_ip_tags_ip         ON ip_tags(ip_id);
CREATE INDEX idx_ip_tags_tag        ON ip_tags(tag_id);

CREATE TABLE IF NOT EXISTS domains (
    id          INT AUTO_INCREMENT PRIMARY KEY,
    tenant_id   INT NOT NULL,
    domain      VARCHAR(191) NOT NULL,
    is_primary  TINYINT(1) NOT NULL DEFAULT 0,
    created_at  DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uniq_domain (domain),
    KEY idx_domain_tenant (tenant_id),
    CONSTRAINT fk_domains_tenant FOREIGN KEY (tenant_id)
        REFERENCES tenants(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS roles (
    id          INT AUTO_INCREMENT PRIMARY KEY,
    tenant_id   INT NOT NULL,
    name        VARCHAR(64) NOT NULL,
    label       VARCHAR(128) NOT NULL,
    is_system   TINYINT(1) NOT NULL DEFAULT 0,
    created_at  DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uniq_role_tenant_name (tenant_id, name),
    CONSTRAINT fk_roles_tenant FOREIGN KEY (tenant_id)
        REFERENCES tenants(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS role_permissions (
    id          INT AUTO_INCREMENT PRIMARY KEY,
    tenant_id   INT NOT NULL,
    role        VARCHAR(64) NOT NULL,
    resource    VARCHAR(64) NOT NULL,
    action      VARCHAR(16) NOT NULL,
    allowed     TINYINT(1) NOT NULL DEFAULT 0,
    UNIQUE KEY uniq_roleperm_tenant (tenant_id, role, resource, action),
    CONSTRAINT fk_role_permissions_tenant FOREIGN KEY (tenant_id)
        REFERENCES tenants(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS scanner_nodes (
    id                INT AUTO_INCREMENT PRIMARY KEY,
    tenant_id         INT NOT NULL,
    name              VARCHAR(64)  NOT NULL,
    is_local          TINYINT(1)   NOT NULL DEFAULT 0,
    token_hash        CHAR(64)     NULL,
    enabled           TINYINT(1)   NOT NULL DEFAULT 1,
    kind              VARCHAR(16)  NOT NULL DEFAULT 'internal',
    allowed_subnets   TEXT         NULL,
    capabilities      TEXT         NULL,
    version           VARCHAR(32)  NULL,
    last_heartbeat_at DATETIME     NULL,
    last_ip           VARCHAR(45)  NULL,
    created_at        DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    deleted_at        DATETIME     NULL,
    pending_token_hash CHAR(64)    NULL,
    transport         VARCHAR(16)  NOT NULL DEFAULT 'public',
    server_url        VARCHAR(255) NULL,
    reported_url      VARCHAR(255) NULL,
    url_error         VARCHAR(255) NULL,
    update_error      VARCHAR(255) NULL,
    host_key_target   VARCHAR(270) NULL,
    host_key_type     VARCHAR(64)  NULL,
    host_key_fingerprint VARCHAR(128) NULL,
    deploy_method     VARCHAR(16)  NULL,
    deploy_host       VARCHAR(255) NULL,
    deploy_port       INT          NULL,
    deploy_user       VARCHAR(64)  NULL,
    deploy_credentials TEXT        NULL,
    privileged_desired TINYINT(1)  NOT NULL DEFAULT 0,
    network           TEXT         NULL,
    network_at        DATETIME     NULL,
    public_addresses  TEXT         NULL,
    is_shared         TINYINT(1)   NOT NULL DEFAULT 0,
    UNIQUE KEY uniq_scanner_tenant_name (tenant_id, name),
    UNIQUE KEY uniq_scanner_token (token_hash),
    UNIQUE KEY uniq_scanner_pending_token (pending_token_hash),
    UNIQUE KEY uniq_scanner_nodes_tenant_id (tenant_id, id),
    CONSTRAINT fk_scanner_nodes_tenant FOREIGN KEY (tenant_id)
        REFERENCES tenants(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS scan_assignments (
    id           INT AUTO_INCREMENT PRIMARY KEY,
    tenant_id    INT NOT NULL,
    job_id       INT NOT NULL,
    node_id      INT NOT NULL,
    status       VARCHAR(16)  NOT NULL DEFAULT 'pending',
    progress     INT          NOT NULL DEFAULT 0,
    progress_text VARCHAR(255) NOT NULL DEFAULT '',
    ips_done     INT          NOT NULL DEFAULT 0,
    ips_total    INT          NOT NULL DEFAULT 0,
    started_at   DATETIME NULL,
    completed_at DATETIME NULL,
    updated_at   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    error        TEXT NULL,
    nmap_output  MEDIUMTEXT NULL,
    created_at   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uniq_assignment_job_node (job_id, node_id),
    KEY idx_assignment_node_status (node_id, status),
    KEY idx_assignment_status (status),
    UNIQUE KEY uniq_scan_assignments_tenant_id (tenant_id, id),
    KEY idx_assignment_t_job (tenant_id, job_id),
    CONSTRAINT fk_assignment_job_t FOREIGN KEY (tenant_id, job_id)
        REFERENCES scan_jobs(tenant_id, id) ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT fk_assignment_node FOREIGN KEY (node_id)
        REFERENCES scanner_nodes(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS scan_observations (
    id            INT AUTO_INCREMENT PRIMARY KEY,
    tenant_id     INT NOT NULL,
    job_id        INT NOT NULL,
    assignment_id INT NOT NULL,
    node_id       INT NOT NULL,
    ip            VARCHAR(45) NOT NULL,
    status        VARCHAR(8)  NOT NULL,
    hostname      VARCHAR(255) NOT NULL DEFAULT '',
    ports         TEXT NULL,
    latency       INT NULL,
    os            VARCHAR(64) NOT NULL DEFAULT 'unknown',
    reason        VARCHAR(191) NULL,
    confidence    TEXT NULL,
    observed_at   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uniq_observation (assignment_id, ip),
    KEY idx_observation_job_ip (job_id, ip),
    KEY idx_observation_t_assignment (tenant_id, assignment_id),
    KEY idx_observation_t_job (tenant_id, job_id),
    CONSTRAINT fk_observation_job_t FOREIGN KEY (tenant_id, job_id)
        REFERENCES scan_jobs(tenant_id, id) ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT fk_observation_assignment_t FOREIGN KEY (tenant_id, assignment_id)
        REFERENCES scan_assignments(tenant_id, id) ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT fk_observation_node FOREIGN KEY (node_id)
        REFERENCES scanner_nodes(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS scanner_deploys (
    id            INT AUTO_INCREMENT PRIMARY KEY,
    tenant_id     INT NOT NULL,
    node_id       INT NOT NULL,
    method        VARCHAR(16)  NOT NULL,
    host          VARCHAR(255) NOT NULL,
    port          INT          NOT NULL DEFAULT 22,
    username      VARCHAR(64)  NOT NULL,
    server_url    VARCHAR(255) NOT NULL,
    status        VARCHAR(16)  NOT NULL DEFAULT 'pending',
    step          VARCHAR(191) NOT NULL DEFAULT '',
    progress      INT          NOT NULL DEFAULT 0,
    log           MEDIUMTEXT   NULL,
    host_key_type VARCHAR(64)  NULL,
    host_key_fingerprint VARCHAR(128) NULL,
    error         TEXT         NULL,
    error_code    VARCHAR(32)  NULL,
    remember      TINYINT(1)   NOT NULL DEFAULT 0,
    privileged    TINYINT(1)   NULL,
    pid           INT          NULL,
    created_by    INT          NULL,
    created_by_name VARCHAR(191) NULL,
    created_at    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    started_at    DATETIME     NULL,
    finished_at   DATETIME     NULL,
    updated_at    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_deploy_node (node_id, id),
    KEY idx_deploy_status (status),
    KEY idx_deploy_t_node (tenant_id, node_id),
    CONSTRAINT fk_deploy_node_t FOREIGN KEY (tenant_id, node_id)
        REFERENCES scanner_nodes(tenant_id, id) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

SET FOREIGN_KEY_CHECKS = 1;

CREATE TABLE IF NOT EXISTS scanner_perspectives (
    tenant_id   INT NOT NULL,
    node_id     INT NOT NULL,
    subnet_id   INT NOT NULL,
    perspective VARCHAR(8) NOT NULL,
    updated_by  INT NULL,
    updated_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (node_id, subnet_id),
    KEY idx_perspective_t_subnet (tenant_id, subnet_id),
    KEY fk_perspective_subnet (subnet_id),
    CONSTRAINT fk_perspective_node FOREIGN KEY (node_id)
        REFERENCES scanner_nodes(id) ON DELETE CASCADE,
    CONSTRAINT fk_perspective_subnet_t FOREIGN KEY (tenant_id, subnet_id)
        REFERENCES subnets(tenant_id, id) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS scanner_ip_perspectives (
    tenant_id   INT NOT NULL,
    node_id     INT NOT NULL,
    ip          VARCHAR(45) NOT NULL,
    perspective VARCHAR(8) NOT NULL,
    updated_by  INT NULL,
    updated_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (tenant_id, node_id, ip),
    KEY idx_ip_perspective_ip (ip),
    KEY idx_ip_perspective_node (node_id),
    CONSTRAINT fk_scanner_ip_perspectives_tenant FOREIGN KEY (tenant_id)
        REFERENCES tenants(id),
    CONSTRAINT fk_ip_perspective_node FOREIGN KEY (node_id)
        REFERENCES scanner_nodes(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS exposure_rules (
    id         INT AUTO_INCREMENT PRIMARY KEY,
    tenant_id  INT NOT NULL,
    scope      VARCHAR(8)   NOT NULL DEFAULT 'global',
    subnet_id  INT          NULL,
    ip         VARCHAR(45)  NULL,
    port_from  INT          NOT NULL,
    port_to    INT          NOT NULL,
    action     VARCHAR(12)  NOT NULL DEFAULT 'sensitive',
    severity   VARCHAR(8)   NOT NULL DEFAULT 'alert',
    label      VARCHAR(128) NOT NULL DEFAULT '',
    note       VARCHAR(255) NOT NULL DEFAULT '',
    created_by INT          NULL,
    created_at DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_rule_scope (scope, subnet_id),
    KEY idx_rule_ip (ip),
    KEY idx_rule_t_subnet (tenant_id, subnet_id),
    KEY fk_rule_subnet (subnet_id),
    CONSTRAINT fk_exposure_rules_tenant FOREIGN KEY (tenant_id)
        REFERENCES tenants(id),
    CONSTRAINT fk_rule_subnet_t FOREIGN KEY (tenant_id, subnet_id)
        REFERENCES subnets(tenant_id, id) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS exposure_findings (
    id            INT AUTO_INCREMENT PRIMARY KEY,
    tenant_id     INT NOT NULL,
    ip            VARCHAR(45)  NOT NULL,
    proto         VARCHAR(4)   NOT NULL DEFAULT 'tcp',
    port          INT          NOT NULL,
    kind          VARCHAR(20)  NOT NULL,
    subnet_id     INT          NULL,
    state         VARCHAR(12)  NOT NULL DEFAULT 'open',
    severity      VARCHAR(8)   NOT NULL,
    confidence    VARCHAR(12)  NOT NULL DEFAULT 'service',
    label         VARCHAR(128) NOT NULL DEFAULT '',
    service       VARCHAR(255) NOT NULL DEFAULT '',
    banner        VARCHAR(512) NOT NULL DEFAULT '',
    service_fps   TEXT         NULL,
    evidence      MEDIUMTEXT   NULL,
    first_seen    DATETIME     NOT NULL,
    last_seen     DATETIME     NOT NULL,
    opened_at     DATETIME     NOT NULL,
    resolved_at   DATETIME     NULL,
    last_job_id   INT          NULL,
    acked_by      INT          NULL,
    acked_at      DATETIME     NULL,
    ack_note      VARCHAR(500) NULL,
    accepted_by   INT          NULL,
    accepted_at   DATETIME     NULL,
    accept_reason VARCHAR(500) NULL,
    accepted_fps  TEXT         NULL,
    notified_at   DATETIME     NULL,
    UNIQUE KEY uniq_finding_tenant (tenant_id, ip, proto, port, kind),
    KEY idx_finding_state (state, severity),
    KEY idx_finding_subnet (subnet_id),
    KEY idx_finding_tenant_state (tenant_id, state, severity),
    CONSTRAINT fk_exposure_findings_tenant FOREIGN KEY (tenant_id)
        REFERENCES tenants(id),
    CONSTRAINT fk_finding_subnet FOREIGN KEY (subnet_id)
        REFERENCES subnets(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS exposure_ports (
    tenant_id  INT NOT NULL,
    ip         VARCHAR(45) NOT NULL,
    proto      VARCHAR(4)  NOT NULL DEFAULT 'tcp',
    port       INT         NOT NULL,
    ext_open   TINYINT(1)  NOT NULL DEFAULT 0,
    ext_nodes  TEXT        NULL,
    checked_at DATETIME    NOT NULL,
    job_id     INT         NULL,
    PRIMARY KEY (tenant_id, ip, proto, port),
    CONSTRAINT fk_exposure_ports_tenant FOREIGN KEY (tenant_id)
        REFERENCES tenants(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS exposure_hosts (
    tenant_id        INT NOT NULL,
    ip               VARCHAR(45) NOT NULL,
    covered          TEXT        NULL,
    last_external_at DATETIME    NULL,
    last_job_id      INT         NULL,
    PRIMARY KEY (tenant_id, ip),
    CONSTRAINT fk_exposure_hosts_tenant FOREIGN KEY (tenant_id)
        REFERENCES tenants(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- What scans know about each address's services, one row per open port. Unlike
-- ip_addresses.open_ports (the last scan's answer, emptied when a host is silent or a Quick scan
-- covers fewer ports), a row stays until a scan that covers the port finds it closed. It is the
-- state change detection compares against, and the source of the Inventory and Certificates pages.
CREATE TABLE IF NOT EXISTS ip_services (
    id              INT AUTO_INCREMENT PRIMARY KEY,
    tenant_id       INT NOT NULL,
    ip_id           INT NOT NULL,
    proto           VARCHAR(4)   NOT NULL DEFAULT 'tcp',
    port            INT          NOT NULL,
    service         VARCHAR(64)  NOT NULL DEFAULT '',
    product         VARCHAR(191) NOT NULL DEFAULT '',
    version         VARCHAR(128) NOT NULL DEFAULT '',
    extrainfo       VARCHAR(255) NOT NULL DEFAULT '',
    cpe             TEXT         NULL,
    probed          TINYINT(1)   NOT NULL DEFAULT 0,
    tls             TINYINT(1)   NOT NULL DEFAULT 0,
    title           VARCHAR(512) NULL,
    banner          VARCHAR(512) NULL,
    cert_subject    VARCHAR(512) NULL,
    cert_issuer     VARCHAR(512) NULL,
    cert_san        TEXT         NULL,
    cert_not_before DATETIME     NULL,
    cert_not_after  DATETIME     NULL,
    cert_key        VARCHAR(64)  NULL,
    cert_sig        VARCHAR(128) NULL,
    cert_fp         VARCHAR(128) NULL,
    cert_alerted    SMALLINT     NULL,
    nodes           MEDIUMTEXT   NULL,
    misses          TINYINT      NOT NULL DEFAULT 0,
    first_seen      DATETIME     NOT NULL,
    last_seen       DATETIME     NOT NULL,
    UNIQUE KEY uniq_ip_service (ip_id, proto, port),
    KEY idx_ipsvc_t_ip (tenant_id, ip_id),
    KEY idx_ipsvc_t_service (tenant_id, service),
    KEY idx_ipsvc_t_cert (tenant_id, cert_not_after),
    CONSTRAINT fk_ipsvc_ip_t FOREIGN KEY (tenant_id, ip_id)
        REFERENCES ip_addresses(tenant_id, id) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Per address: which ports each scanner node has looked at, so a port no earlier scan covered is a
-- discovery and not a change. No row: no scan has recorded this address's services yet.
CREATE TABLE IF NOT EXISTS ip_service_hosts (
    ip_id        INT NOT NULL PRIMARY KEY,
    tenant_id    INT NOT NULL,
    covered      MEDIUMTEXT NULL,
    first_at     DATETIME NOT NULL,
    last_at      DATETIME NOT NULL,
    KEY idx_ipsvchost_t_ip (tenant_id, ip_id),
    CONSTRAINT fk_ipsvchost_ip_t FOREIGN KEY (tenant_id, ip_id)
        REFERENCES ip_addresses(tenant_id, id) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Sign-in factors (schema version 4). Each row belongs to a user and carries the user's tenant,
-- tied to users(tenant_id, id) like api_keys, so moving a user moves its factors with it.
CREATE TABLE IF NOT EXISTS user_totp (
    user_id     INT NOT NULL PRIMARY KEY,
    tenant_id   INT NOT NULL,
    secret_enc  VARCHAR(255) NOT NULL,
    enabled_at  DATETIME NULL,
    last_step   BIGINT NULL,
    created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_totp_t_user (tenant_id, user_id),
    CONSTRAINT fk_totp_user_t FOREIGN KEY (tenant_id, user_id)
        REFERENCES users(tenant_id, id) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS user_recovery_codes (
    id          INT AUTO_INCREMENT PRIMARY KEY,
    tenant_id   INT NOT NULL,
    user_id     INT NOT NULL,
    code_hash   CHAR(64) NOT NULL,
    used_at     DATETIME NULL,
    created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_recovery_t_user (tenant_id, user_id),
    CONSTRAINT fk_recovery_user_t FOREIGN KEY (tenant_id, user_id)
        REFERENCES users(tenant_id, id) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS email_verifications (
    id          INT AUTO_INCREMENT PRIMARY KEY,
    tenant_id   INT NOT NULL,
    user_id     INT NOT NULL,
    address     VARCHAR(191) NOT NULL,
    token_hash  CHAR(64) NOT NULL,
    expires_at  DATETIME NOT NULL,
    used_at     DATETIME NULL,
    created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uniq_email_verification_token (token_hash),
    KEY idx_email_verification_t_user (tenant_id, user_id),
    CONSTRAINT fk_email_verification_user_t FOREIGN KEY (tenant_id, user_id)
        REFERENCES users(tenant_id, id) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS email_login_codes (
    id          INT AUTO_INCREMENT PRIMARY KEY,
    tenant_id   INT NOT NULL,
    user_id     INT NOT NULL,
    binding     CHAR(64) NOT NULL,
    code_hash   CHAR(64) NOT NULL,
    salt        CHAR(32) NOT NULL,
    attempts    INT NOT NULL DEFAULT 0,
    expires_at  DATETIME NOT NULL,
    used_at     DATETIME NULL,
    created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_email_login_code_t_user (tenant_id, user_id),
    CONSTRAINT fk_email_login_code_user_t FOREIGN KEY (tenant_id, user_id)
        REFERENCES users(tenant_id, id) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Signed-in browser sessions. PHP keeps the session itself; this row is what makes it listable and
-- revocable: a session whose row is missing or revoked is signed out at its next request. Only a
-- SHA-256 of the session's random key is stored.
CREATE TABLE IF NOT EXISTS user_sessions (
    id           INT AUTO_INCREMENT PRIMARY KEY,
    tenant_id    INT NOT NULL,
    user_id      INT NOT NULL,
    key_hash     CHAR(64) NOT NULL,
    method       VARCHAR(32) NOT NULL,
    ip           VARCHAR(45) NULL,
    user_agent   VARCHAR(255) NULL,
    created_at   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    revoked_at   DATETIME NULL,
    UNIQUE KEY uniq_user_session_key (key_hash),
    KEY idx_user_session_t_user (tenant_id, user_id),
    CONSTRAINT fk_user_session_user_t FOREIGN KEY (tenant_id, user_id)
        REFERENCES users(tenant_id, id) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS webauthn_credentials (
    id             INT AUTO_INCREMENT PRIMARY KEY,
    tenant_id      INT NOT NULL,
    user_id        INT NOT NULL,
    credential_id  VARCHAR(255) NOT NULL,
    user_handle    VARCHAR(64)  NOT NULL,
    rp_id          VARCHAR(191) NOT NULL,
    name           VARCHAR(100) NOT NULL,
    public_key     TEXT NOT NULL,
    sign_count     BIGINT UNSIGNED NOT NULL DEFAULT 0,
    aaguid         VARCHAR(36) NULL,
    backed_up      TINYINT(1) NOT NULL DEFAULT 0,
    clone_warning_at DATETIME NULL,
    created_at     DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_used_at   DATETIME NULL,
    UNIQUE KEY uniq_webauthn_credential (credential_id),
    KEY idx_webauthn_t_user (tenant_id, user_id),
    CONSTRAINT fk_webauthn_user_t FOREIGN KEY (tenant_id, user_id)
        REFERENCES users(tenant_id, id) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Single sign-on: a tenant's identity providers (client_secret sealed with DEPLOY_SECRET_KEY), and
-- which user signs in with which of a provider's subjects (subject_hash: SHA-256 of issuer and subject).
CREATE TABLE IF NOT EXISTS oidc_providers (
    id             INT AUTO_INCREMENT PRIMARY KEY,
    tenant_id      INT NOT NULL,
    slug           VARCHAR(32)  NOT NULL,
    type           VARCHAR(16)  NOT NULL,
    label          VARCHAR(60)  NOT NULL,
    issuer         VARCHAR(255) NOT NULL,
    client_id      VARCHAR(255) NOT NULL,
    client_secret  TEXT NULL,
    scopes         VARCHAR(255) NOT NULL,
    enabled        TINYINT(1) NOT NULL DEFAULT 0,
    require_verified_email TINYINT(1) NOT NULL DEFAULT 1,
    trust_email    TINYINT(1) NOT NULL DEFAULT 0,
    link_policy    VARCHAR(16) NOT NULL DEFAULT 'verified',
    auto_provision TINYINT(1) NOT NULL DEFAULT 0,
    default_role   VARCHAR(32) NOT NULL DEFAULT 'viewer',
    allowed_domains TEXT NULL,
    require_2fa    TINYINT(1) NOT NULL DEFAULT 0,
    created_at     DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uniq_oidc_provider_slug (tenant_id, slug),
    UNIQUE KEY uniq_oidc_provider_t (tenant_id, id),
    CONSTRAINT fk_oidc_provider_tenant FOREIGN KEY (tenant_id)
        REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS user_identities (
    id            INT AUTO_INCREMENT PRIMARY KEY,
    tenant_id     INT NOT NULL,
    provider_id   INT NOT NULL,
    user_id       INT NOT NULL,
    subject       VARCHAR(255) NOT NULL,
    subject_hash  CHAR(64) NOT NULL,
    email         VARCHAR(191) NULL,
    name          VARCHAR(191) NOT NULL DEFAULT '',
    created_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_login_at DATETIME NULL,
    UNIQUE KEY uniq_identity_subject (tenant_id, provider_id, subject_hash),
    UNIQUE KEY uniq_identity_user (tenant_id, user_id, provider_id),
    CONSTRAINT fk_identity_provider_t FOREIGN KEY (tenant_id, provider_id)
        REFERENCES oidc_providers(tenant_id, id) ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT fk_identity_user_t FOREIGN KEY (tenant_id, user_id)
        REFERENCES users(tenant_id, id) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Failed sign-in attempts per bucket (a username, a user's second factor, a client address).
-- Global: it is consulted before anyone is signed in, and an address is not tied to a tenant.
-- The bucket is a SHA-256 of "kind:value", so no username or address is stored in clear.
CREATE TABLE IF NOT EXISTS auth_throttle (
    bucket        CHAR(64)    NOT NULL PRIMARY KEY,
    kind          VARCHAR(32) NOT NULL,
    failures      INT NOT NULL DEFAULT 0,
    window_start  DATETIME NOT NULL,
    locked_until  DATETIME NULL,
    KEY idx_throttle_window (window_start)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS daemon_heartbeats (
    daemon      VARCHAR(32) NOT NULL PRIMARY KEY,
    last_run_at DATETIME    NOT NULL,
    details     TEXT        NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Address requests of client users (schema version 12). The address handed out is kept as text, so
-- the record outlives the ip_addresses row; staff names are kept as text for the same reason.
CREATE TABLE IF NOT EXISTS ip_requests (
    id              INT AUTO_INCREMENT PRIMARY KEY,
    tenant_id       INT NOT NULL,
    user_id         INT NOT NULL,
    subnet_id       INT NOT NULL,
    hostname        VARCHAR(255) NOT NULL DEFAULT '',
    note            TEXT NULL,
    status          VARCHAR(16)  NOT NULL DEFAULT 'pending',
    ip              VARCHAR(45)  NULL,
    decided_by      VARCHAR(191) NULL,
    decided_at      DATETIME NULL,
    decision_reason TEXT NULL,
    created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_ip_requests_t_status (tenant_id, status, id),
    KEY idx_ip_requests_t_user (tenant_id, user_id),
    KEY idx_ip_requests_t_subnet (tenant_id, subnet_id),
    CONSTRAINT fk_ip_requests_user_t FOREIGN KEY (tenant_id, user_id)
        REFERENCES users(tenant_id, id) ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT fk_ip_requests_subnet_t FOREIGN KEY (tenant_id, subnet_id)
        REFERENCES subnets(tenant_id, id) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS schema_meta (
    name       VARCHAR(64)  PRIMARY KEY,
    value      VARCHAR(255) NOT NULL,
    updated_at DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
