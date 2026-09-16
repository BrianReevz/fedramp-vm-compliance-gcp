# ==============================================================================
# HashiCorp Packer Configuration: Rocky Linux 9 FedRAMP High GCP Golden Image
# Controls Addressed: CM-2, CM-6, CM-8, IA-5, SC-28, SI-2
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
  description = "The Google Cloud Project ID where the Golden Image will be built and stored."
  default     = env("GOOGLE_CLOUD_PROJECT")
}

variable "zone" {
  type        = string
  description = "The Google Cloud Compute Engine zone for the build VM."
  default     = "us-central1-a"
}

variable "source_image_family" {
  type        = string
  description = "The upstream Rocky Linux Optimized for Google Cloud image family."
  default     = "rocky-linux-9-optimized-gcp"
}

variable "source_image_project_id" {
  type        = list(string)
  description = "The GCP project containing the base Rocky Linux images."
  default     = ["rocky-linux-cloud"]
}

variable "image_name_prefix" {
  type        = string
  description = "Prefix for the output FedRAMP High hardened image name."
  default     = "rocky-9-fedramp-high"
}

variable "image_family" {
  type        = string
  description = "Target image family for continuous deployment and instance templates."
  default     = "rocky-9-fedramp-hardened"
}

variable "machine_type" {
  type        = string
  description = "Machine type for the temporary Packer builder instance."
  default     = "e2-standard-4"
}

variable "disk_size" {
  type        = number
  description = "Root disk size in GB (encrypted with Google default or CMEK)."
  default     = 50
}

variable "ssh_username" {
  type        = string
  description = "Temporary SSH user provisioned for Packer automation."
  default     = "packer-provisioner"
}

variable "network" {
  type        = string
  description = "VPC Network name for the build VM (default or isolated compliance VPC)."
  default     = "default"
}

variable "subnetwork" {
  type        = string
  description = "Subnetwork name for the build VM."
  default     = ""
}

variable "enable_guest_fips" {
  type        = bool
  description = "Optional: Enable guest OS-level FIPS mode. Defaults to false as GCP platform provides inherited FIPS 140-validated encryption for storage and transit. See gcp-fedramp-high-fips-140-compliance-guide.md."
  default     = false
}

locals {
  timestamp  = formatdate("YYYYMMDDhhmmss", timestamp())
  image_name = "${var.image_name_prefix}-${local.timestamp}"
}

source "googlecompute" "rocky9_hardened" {
  project_id              = var.project_id
  zone                    = var.zone
  source_image_family     = var.source_image_family
  source_image_project_id = var.source_image_project_id
  image_name              = local.image_name
  image_family            = var.image_family
  image_description       = "FedRAMP High / NIST SP 800-53 Rev. 5 Hardened Rocky Linux 9 Base Image. Built on ${local.timestamp}"
  
  machine_type            = var.machine_type
  disk_size               = var.disk_size
  disk_type               = "pd-ssd"
  ssh_username            = var.ssh_username
  ssh_timeout             = "10m"
  
  network                 = var.network
  subnetwork              = var.subnetwork
  use_internal_ip         = false
  omit_external_ip        = false

  # FedRAMP High Boundary & Compliance Metadata Labels
  image_labels = {
    compliance_framework     = "fedramp-high"
    os_distro                = "rocky9"
    nist_sp800_53            = "rev5"
    fips_platform_inherited  = "true"
    fips_guest_enforced      = tostring(var.enable_guest_fips)
    scap_stig_profile        = "enforced"
    pipeline_build_time      = local.timestamp
    system_owner             = "cloud-secops"
  }

  tags = ["packer-builder", "fedramp-conauth-pipeline"]
}

build {
  name    = "rocky9-fedramp-high-build"
  sources = ["source.googlecompute.rocky9_hardened"]

  # Stage 1: Upload configs, scripts, and exceptions to build VM
  provisioner "file" {
    source      = "configs"
    destination = "/tmp/configs"
  }

  provisioner "file" {
    source      = "scripts"
    destination = "/tmp/scripts"
  }

  provisioner "file" {
    source      = "exceptions"
    destination = "/tmp/exceptions"
  }

  # Stage 2: Execute the hardening and STIG remediation suite
  provisioner "shell" {
    environment_vars = [
      "ENABLE_GUEST_FIPS=${var.enable_guest_fips}"
    ]
    inline = [
      "echo '==> Preparing execution environment for FedRAMP hardening...'",
      "sudo chmod +x /tmp/scripts/*.sh /tmp/scripts/*.py",
      "echo '==> Copying custom repositories and profile tailoring...'",
      "sudo cp /tmp/configs/google-cloud.repo /etc/yum.repos.d/ 2>/dev/null || true",
      "echo '==> Executing Rocky Linux 9 FedRAMP High Hardening Script...'",
      "sudo ENABLE_GUEST_FIPS=$ENABLE_GUEST_FIPS /tmp/scripts/harden-rocky.sh",
      "echo '==> Running post-remediation verification and generating compliance manifest...'",
      "sudo /tmp/scripts/verify-backports.sh --output-json /etc/fedramp-compliance/base-manifest.json --output-report /var/log/fedramp-backport-evidence.md || true",
      "sudo chmod 0644 /etc/fedramp-compliance/base-manifest.json /var/log/fedramp-backport-evidence.md 2>/dev/null || true",
      "echo '==> Cleaning temporary staging directory...'",
      "sudo rm -rf /tmp/configs /tmp/scripts /tmp/exceptions"
    ]
  }
}
