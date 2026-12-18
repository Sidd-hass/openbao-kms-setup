# OpenBao Agent: runs on the ERPNext server, keeps site_config.json in sync.
# BAO_ADDR and SSO_ENV come from the environment (see docker-compose.yml).

pid_file = "/tmp/agent.pid"

auto_auth {
  method "approle" {
    config = {
      role_id_file_path                   = "/agent/creds/role_id"
      secret_id_file_path                 = "/agent/creds/secret_id"
      remove_secret_id_file_after_reading = false  # production: true + response-wrapped secret_id
    }
  }

  sink "file" {
    config = {
      path = "/tmp/agent-token"
      mode = 0600
    }
  }
}

template_config {
  # How often static (KV) secrets are re-read: a rotation reaches the server within this window.
  static_secret_render_interval = "15s"
  exit_on_retry_failure         = true
}

template {
  source               = "/agent/templates/site_config.json.ctmpl"
  destination          = "/render/site_config.json"
  perms                = "0600"
  error_on_missing_key = true

  # Runs only when the rendered file actually changes.
  # Production: reload ERPNext, e.g. ["bench", "restart"] or supervisorctl.
  exec {
    command = ["/bin/sh", "-c", "echo \"$(date -u +%Y-%m-%dT%H:%M:%SZ) site_config.json re-rendered -> reload ERPNext here (bench restart)\" >> /render/reload.log"]
    timeout = "30s"
  }
}
