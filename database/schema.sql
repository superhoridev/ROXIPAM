SET NAMES utf8mb4;
SET FOREIGN_KEY_CHECKS = 0;

CREATE TABLE IF NOT EXISTS ip_groups (
    id          INT AUTO_INCREMENT PRIMARY KEY,
    name        VARCHAR(191) NOT NULL UNIQUE,
    color       VARCHAR(32)  DEFAULT '#6c63ff',
    description TEXT,
    created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS users (
    id            INT AUTO_INCREMENT PRIMARY KEY,
    username      VARCHAR(191) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    role          VARCHAR(32)  NOT NULL DEFAULT 'viewer',
    email         VARCHAR(191) NULL,
    group_id      INT NULL,
    created_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_login_at DATETIME NULL,
    CONSTRAINT fk_users_group FOREIGN KEY (group_id)
        REFERENCES ip_groups(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS subnets (
    id           INT AUTO_INCREMENT PRIMARY KEY,
    name         VARCHAR(191) NOT NULL,
    cidr         VARCHAR(191) NOT NULL UNIQUE,
    description  TEXT,
    vlan_id      INT NULL,
    created_at   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_scan_at DATETIME NULL,
    auto_scan_nodes       TEXT NULL,
    auto_scan_external    TINYINT(1) NOT NULL DEFAULT 0,
    last_external_scan_at DATETIME NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS ip_addresses (
    id               INT AUTO_INCREMENT PRIMARY KEY,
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
    CONSTRAINT fk_ip_subnet FOREIGN KEY (subnet_id)
        REFERENCES subnets(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS scan_jobs (
    id            INT AUTO_INCREMENT PRIMARY KEY,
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
    CONSTRAINT fk_scan_user FOREIGN KEY (created_by)
        REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS settings (
    `key`  VARCHAR(191) PRIMARY KEY,
    value  TEXT NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS ip_group_members (
    id       INT AUTO_INCREMENT PRIMARY KEY,
    group_id INT NOT NULL,
    ip_id    INT NOT NULL,
    UNIQUE KEY uniq_group_ip (group_id, ip_id),
    CONSTRAINT fk_igm_group FOREIGN KEY (group_id)
        REFERENCES ip_groups(id) ON DELETE CASCADE,
    CONSTRAINT fk_igm_ip FOREIGN KEY (ip_id)
        REFERENCES ip_addresses(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS audit_log (
    id         INT AUTO_INCREMENT PRIMARY KEY,
    user_id    INT NULL,
    username   VARCHAR(191) NOT NULL DEFAULT 'system',
    action     VARCHAR(128) NOT NULL,
    target     VARCHAR(255) NOT NULL DEFAULT '',
    details    TEXT,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS ip_history (
    id         INT AUTO_INCREMENT PRIMARY KEY,
    ip_id      INT NOT NULL,
    old_status VARCHAR(32) NULL,
    new_status VARCHAR(32) NOT NULL,
    old_os     VARCHAR(64) NULL,
    new_os     VARCHAR(64) NULL,
    changed_by VARCHAR(191) DEFAULT 'scanner',
    details    TEXT,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_history_ip FOREIGN KEY (ip_id)
        REFERENCES ip_addresses(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS notifications (
    id         INT AUTO_INCREMENT PRIMARY KEY,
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
    last_event_at DATETIME NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS notification_groups (
    occurrence_id INT PRIMARY KEY,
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
    INDEX idx_ngroups_unread (unread, unread_rank)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS api_keys (
    id         INT AUTO_INCREMENT PRIMARY KEY,
    name       VARCHAR(191) NOT NULL,
    key_hash   VARCHAR(191) NOT NULL UNIQUE,
    prefix     VARCHAR(64)  NOT NULL,
    user_id    INT NOT NULL,
    last_used  DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_apikey_user FOREIGN KEY (user_id)
        REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS tags (
    id    INT AUTO_INCREMENT PRIMARY KEY,
    name  VARCHAR(191) NOT NULL UNIQUE,
    color VARCHAR(32) DEFAULT '#6c63ff'
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS ip_tags (
    id     INT AUTO_INCREMENT PRIMARY KEY,
    ip_id  INT NOT NULL,
    tag_id INT NOT NULL,
    UNIQUE KEY uniq_ip_tag (ip_id, tag_id),
    CONSTRAINT fk_iptag_ip FOREIGN KEY (ip_id)
        REFERENCES ip_addresses(id) ON DELETE CASCADE,
    CONSTRAINT fk_iptag_tag FOREIGN KEY (tag_id)
        REFERENCES tags(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS ping_targets (
    id          INT AUTO_INCREMENT PRIMARY KEY,
    ip_id       INT NOT NULL UNIQUE,
    enabled     TINYINT NOT NULL DEFAULT 1,
    interval_ms INT NOT NULL DEFAULT 60000,
    created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_pingtarget_ip FOREIGN KEY (ip_id)
        REFERENCES ip_addresses(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS ping_history (
    id         INT AUTO_INCREMENT PRIMARY KEY,
    ip_id      INT NOT NULL,
    latency    INT NULL,
    reachable  TINYINT NOT NULL DEFAULT 0,
    checked_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_pinghist_ip FOREIGN KEY (ip_id)
        REFERENCES ip_addresses(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS custom_ports (
    id         INT AUTO_INCREMENT PRIMARY KEY,
    port       VARCHAR(32) NOT NULL UNIQUE,
    service    VARCHAR(128) NOT NULL,
    product    VARCHAR(191) NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS virtualizor_servers (
    id                INT AUTO_INCREMENT PRIMARY KEY,
    source            VARCHAR(8)   NOT NULL DEFAULT 'ui',
    env_slot          INT          NULL,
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
    UNIQUE KEY uniq_virt_env_slot (env_slot)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS virtualizor_vps (
    id                 INT AUTO_INCREMENT PRIMARY KEY,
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
    UNIQUE KEY uniq_virt_vps (server_id, vpsid),
    KEY idx_virt_vps_state (state),
    CONSTRAINT fk_virt_vps_server FOREIGN KEY (server_id)
        REFERENCES virtualizor_servers(id) ON DELETE CASCADE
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
    domain      VARCHAR(191) NOT NULL,
    is_primary  TINYINT(1) NOT NULL DEFAULT 0,
    created_at  DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uniq_domain (domain)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS roles (
    id          INT AUTO_INCREMENT PRIMARY KEY,
    name        VARCHAR(64) NOT NULL,
    label       VARCHAR(128) NOT NULL,
    is_system   TINYINT(1) NOT NULL DEFAULT 0,
    created_at  DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uniq_role_name (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS role_permissions (
    id          INT AUTO_INCREMENT PRIMARY KEY,
    role        VARCHAR(64) NOT NULL,
    resource    VARCHAR(64) NOT NULL,
    action      VARCHAR(16) NOT NULL,
    allowed     TINYINT(1) NOT NULL DEFAULT 0,
    UNIQUE KEY uniq_role_res_act (role, resource, action)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS scanner_nodes (
    id                INT AUTO_INCREMENT PRIMARY KEY,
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
    UNIQUE KEY uniq_scanner_name (name),
    UNIQUE KEY uniq_scanner_token (token_hash),
    UNIQUE KEY uniq_scanner_pending_token (pending_token_hash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT IGNORE INTO scanner_nodes (name, is_local, kind) VALUES ('local', 1, 'internal');

CREATE TABLE IF NOT EXISTS scan_assignments (
    id           INT AUTO_INCREMENT PRIMARY KEY,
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
    CONSTRAINT fk_assignment_job FOREIGN KEY (job_id)
        REFERENCES scan_jobs(id) ON DELETE CASCADE,
    CONSTRAINT fk_assignment_node FOREIGN KEY (node_id)
        REFERENCES scanner_nodes(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS scan_observations (
    id            INT AUTO_INCREMENT PRIMARY KEY,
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
    CONSTRAINT fk_observation_job FOREIGN KEY (job_id)
        REFERENCES scan_jobs(id) ON DELETE CASCADE,
    CONSTRAINT fk_observation_assignment FOREIGN KEY (assignment_id)
        REFERENCES scan_assignments(id) ON DELETE CASCADE,
    CONSTRAINT fk_observation_node FOREIGN KEY (node_id)
        REFERENCES scanner_nodes(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS scanner_deploys (
    id            INT AUTO_INCREMENT PRIMARY KEY,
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
    CONSTRAINT fk_deploy_node FOREIGN KEY (node_id)
        REFERENCES scanner_nodes(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

SET FOREIGN_KEY_CHECKS = 1;

CREATE TABLE IF NOT EXISTS scanner_perspectives (
    node_id     INT NOT NULL,
    subnet_id   INT NOT NULL,
    perspective VARCHAR(8) NOT NULL,
    updated_by  INT NULL,
    updated_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (node_id, subnet_id),
    CONSTRAINT fk_perspective_node FOREIGN KEY (node_id)
        REFERENCES scanner_nodes(id) ON DELETE CASCADE,
    CONSTRAINT fk_perspective_subnet FOREIGN KEY (subnet_id)
        REFERENCES subnets(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS scanner_ip_perspectives (
    node_id     INT NOT NULL,
    ip          VARCHAR(45) NOT NULL,
    perspective VARCHAR(8) NOT NULL,
    updated_by  INT NULL,
    updated_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (node_id, ip),
    KEY idx_ip_perspective_ip (ip),
    CONSTRAINT fk_ip_perspective_node FOREIGN KEY (node_id)
        REFERENCES scanner_nodes(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS exposure_rules (
    id         INT AUTO_INCREMENT PRIMARY KEY,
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
    CONSTRAINT fk_rule_subnet FOREIGN KEY (subnet_id)
        REFERENCES subnets(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS exposure_findings (
    id            INT AUTO_INCREMENT PRIMARY KEY,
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
    UNIQUE KEY uniq_finding (ip, proto, port, kind),
    KEY idx_finding_state (state, severity),
    KEY idx_finding_subnet (subnet_id),
    CONSTRAINT fk_finding_subnet FOREIGN KEY (subnet_id)
        REFERENCES subnets(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS exposure_ports (
    ip         VARCHAR(45) NOT NULL,
    proto      VARCHAR(4)  NOT NULL DEFAULT 'tcp',
    port       INT         NOT NULL,
    ext_open   TINYINT(1)  NOT NULL DEFAULT 0,
    ext_nodes  TEXT        NULL,
    checked_at DATETIME    NOT NULL,
    job_id     INT         NULL,
    PRIMARY KEY (ip, proto, port)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS exposure_hosts (
    ip               VARCHAR(45) NOT NULL PRIMARY KEY,
    covered          TEXT        NULL,
    last_external_at DATETIME    NULL,
    last_job_id      INT         NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS schema_meta (
    name       VARCHAR(64)  PRIMARY KEY,
    value      VARCHAR(255) NOT NULL,
    updated_at DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
