variable "project_id" {
  description = "Target GCP project ID (use a synthetic/sandbox project)."
  type        = string
}

variable "region" {
  description = "Primary GCP region for Cloud Run, Artifact Registry, and Cloud SQL."
  type        = string
  default     = "us-central1"
}

variable "environment" {
  description = "Deployment environment label (dev, staging, prod)."
  type        = string
  default     = "dev"

  validation {
    condition     = contains(["dev", "staging", "prod"], var.environment)
    error_message = "environment must be one of: dev, staging, prod."
  }
}

variable "service_name" {
  description = "Base name for the Acme Shop Incident Triage agent resources."
  type        = string
  default     = "acme-incident-triage"
}

variable "container_image" {
  description = "Container image URI stored in Artifact Registry for the Cloud Run service."
  type        = string
  default     = "us-central1-docker.pkg.dev/acme-shop-sandbox-001/acme-incident-triage/agent:latest"
}

variable "fast_model" {
  description = "Fast Gemini model ID used for routing, telemetry, and compaction."
  type        = string
  default     = "gemini-2.5-flash"
}

variable "reasoning_model" {
  description = "High-reasoning Gemini model ID used for RCA planning and self-eval critique."
  type        = string
  default     = "gemini-2.5-pro"
}

variable "cloud_sql_tier" {
  description = "Cloud SQL PostgreSQL machine tier for persistent ADK session storage."
  type        = string
  default     = "db-f1-micro"
}

variable "deletion_protection" {
  description = "Enable deletion protection on stateful Cloud SQL resources."
  type        = bool
  default     = false
}

variable "enable_cloud_dlp" {
  description = "Enable Google Cloud DLP (Sensitive Data Protection) PII redaction."
  type        = bool
  default     = true
}

variable "enable_model_armor" {
  description = "Enable Google Cloud Model Armor prompt screening."
  type        = bool
  default     = false
}

variable "model_armor_template_id" {
  description = "Optional Model Armor template resource name when enable_model_armor is true."
  type        = string
  default     = ""
}
