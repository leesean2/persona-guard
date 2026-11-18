# Address plan. Every IP is computed here, so no VM has to exist before another one's
# configuration can be rendered.
locals {
  cidr = {
    dmz = "172.16.1.0/24"
    app = "172.16.2.0/24"
    db  = "172.16.3.0/24"
  }

  ip = {
    edge_dmz = cidrhost(local.cidr.dmz, 10)
    edge_app = cidrhost(local.cidr.app, 10)
    app_app  = [cidrhost(local.cidr.app, 11), cidrhost(local.cidr.app, 12)]
    app_db   = [cidrhost(local.cidr.db, 21), cidrhost(local.cidr.db, 22)]
    ops_app  = cidrhost(local.cidr.app, 20)
    ops_db   = cidrhost(local.cidr.db, 20)
    db1      = cidrhost(local.cidr.db, 10)
    db2      = cidrhost(local.cidr.db, 11)
  }

  image       = "ghcr.io/${var.ghcr_owner}/persona-guard:${var.image_tag}"
  relay_image = "ghcr.io/${var.ghcr_owner}/persona-guard-relay:${var.image_tag}"

  # Shared by every cloud-init template.
  common = {
    ssh_public_key = trimspace(var.ssh_public_key)
    ghcr_user      = var.ghcr_user
    ghcr_token     = var.ghcr_token
  }
}
