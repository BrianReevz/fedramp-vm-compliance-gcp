# ==============================================================================
# HashiCorp Packer Configuration: Downstream Application Image on FedRAMP Base
# Architecture: Rocky Linux 9 FedRAMP High Golden Base -> Application Layer
# Controls Addressed: CM-2, CM-6, CM-7, CM-8, IA-5, SC-28, SI-2
# Builder: googlecompute
# ==============================================================================

packer {
  required_version = ">= 1.9.0"
  required_plugins {
    googlecompute = {
      version = ">= 1.1.4"
      source  = "github.com/hashicorp/googlecompute"
    }
  }
}

variable "project_id" {
  type        = string
  description = "The Google Cloud Project ID where the Application Image will be built and stored."
  default     = env("GOOGLE_CLOUD_PROJECT")
}

variable "zone" {
  type        = string
  description = "The Google Cloud Compute Engine zone for the build VM."
  default     = "us-central1-a"
}

# The parent base image family created by the Core DevOps Golden Image pipeline
variable "source_image_family" {
  type        = string
  description = "The FedRAMP High Hardened Rocky Linux 9 Golden Base Image Family."
  default     = "rocky-9-fedramp-hardened"
}

variable "app_name" {
  type        = string
  description = "Application or workload name."
  default     = "payment-gateway"
}

variable "app_version" {
  type        = string
  description = "Application version string or release tag."
  default     = "2.4.1"
}

variable "app_owner" {
  type        = string
  description = "Application owner team or point of contact."
  default     = "app-team-payments"
}

variable "machine_type" {
  type        = string
  description = "Machine type for the temporary Packer builder instance."
  default     = "e2-standard-4"
}

variable "disk_size" {
  type        = number
  description = "Root disk size in GB (inherits GCP CMEK or Google default AES-256)."
  default     = 50
}

variable "ssh_username" {
  type        = string
  description = "Temporary SSH user provisioned for Packer automation."
  default     = "packer-app-builder"
}

variable "network" {
  type        = string
  description = "VPC Network name for the build VM."
  default     = "default"
}

variable "subnetwork" {
  type        = string
  description = "Subnetwork name for the build VM."
  default     = ""
}

locals {
  timestamp  = formatdate("YYYYMMDDhhmmss", timestamp())
  image_name = "${var.app_name}-${var.app_version}-${local.timestamp}"
}

source "googlecompute" "app_image" {
  project_id              = var.project_id
  zone                    = var.zone
  source_image_family     = var.source_image_family
  image_name              = local.image_name
  image_family            = "${var.app_name}-hardened"
  image_description       = "FedRAMP High Application Image for ${var.app_name} v${var.app_version}. Built from ${var.source_image_family} on ${local.timestamp}"
  
  machine_type            = var.machine_type
  disk_size               = var.disk_size
  disk_type               = "pd-ssd"
  ssh_username            = var.ssh_username
  ssh_timeout             = "10m"
  
  network                 = var.network
  subnetwork              = var.subnetwork
  use_internal_ip         = false
  omit_external_ip        = false

  # Traceability & Lineage Labels for 3PAO Auditors & Wiz CSPM
  image_labels = {
    compliance_framework       = "fedramp-high"
    parent_base_image_family   = var.source_image_family
    application_name           = var.app_name
    application_version        = replace(var.app_version, ".", "-")
    system_owner               = var.app_owner
    pipeline_build_time        = local.timestamp
    fips_platform_inherited    = "true"
  }

  tags = ["packer-builder", "fedramp-app-pipeline"]
}

build {
  name    = "application-image-build"
  sources = ["source.googlecompute.app_image"]

  # Stage 1: Validate Base Image Compliance Attestation Manifest
  provisioner "shell" {
    inline = [
      "echo '==> Verifying parent Base Image compliance attestation...'",
      "if [ ! -f /etc/fedramp-compliance/base-manifest.json ]; then",
      "  echo 'ERROR: Parent image does not contain /etc/fedramp-compliance/base-manifest.json!' >&2",
      "  echo 'Application images MUST be derived from the authorized FedRAMP High Golden Base Image.' >&2",
      "  exit 1",
      "fi",
      "echo '==> Parent Base Image Manifest Verified:'",
      "cat /etc/fedramp-compliance/base-manifest.json | grep -E '\"base_image_name\"|\"assessment_date\"|\"compliance_framework\"'"
    ]
  }

  # Stage 2: Application Provisioning (Example)
  provisioner "shell" {
    inline = [
      "echo '==> Creating isolated application service account (CM-7 Least Privilege)...'",
      "sudo useradd -r -s /sbin/nologin -d /opt/application appuser || true",
      "sudo mkdir -p /opt/application/bin /opt/application/lib /opt/application/config",
      "sudo chown -R appuser:appuser /opt/application",
      "sudo chmod 0750 /opt/application",
      "echo '==> Application directory structure configured.'"
    ]
  }

  # Stage 3: Stamp Application Attestation Metadata
  provisioner "shell" {
    inline = [
      "echo '==> Stamping application layer compliance metadata...'",
      "sudo mkdir -p /etc/fedramp-compliance/application",
      "sudo bash -c 'cat <<EOF > /etc/fedramp-compliance/application/app-manifest.json\n{\n  \"app_name\": \"${var.app_name}\",\n  \"app_version\": \"${var.app_version}\",\n  \"app_owner\": \"${var.app_owner}\",\n  \"build_timestamp\": \"${local.timestamp}\",\n  \"parent_base_image_family\": \"${var.source_image_family}\"\n}\nEOF'",
      "sudo chmod 0644 /etc/fedramp-compliance/application/app-manifest.json"
    ]
  }
}
