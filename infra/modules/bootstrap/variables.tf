variable "public_ip" {
  type        = string
  description = "Source NAT IP of the dmz network (the public entry point; goes into the edge certificate)."
}
variable "admin_cidr" { type = string }
variable "ssh_public_key" { type = string }
variable "ghcr_user" { type = string }
variable "ghcr_token" {
  type      = string
  sensitive = true
}
variable "image" { type = string }
variable "relay_image" { type = string }
variable "slack_webhook_url" {
  type      = string
  sensitive = true
}
variable "alert_detail" { type = string }
variable "db_password" {
  type      = string
  sensitive = true
}
variable "replication_password" {
  type      = string
  sensitive = true
}
variable "jwt_secret" {
  type      = string
  sensitive = true
}
variable "grafana_password" {
  type      = string
  sensitive = true
}
