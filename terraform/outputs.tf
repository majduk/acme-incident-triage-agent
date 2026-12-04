output "cloud_run_service_url" {
  description = "HTTPS endpoint of the deployed Cloud Run agent service."
  value       = google_cloud_run_v2_service.agent.uri
}

output "runtime_service_account_email" {
  description = "Least-privilege service account attached to the agent runtime."
  value       = google_service_account.agent_runtime.email
}

output "artifact_registry_repository" {
  description = "Artifact Registry repository path for container images."
  value       = "${var.region}-docker.pkg.dev/${var.project_id}/${google_artifact_registry_repository.agent_images.repository_id}"
}

output "artifacts_bucket_name" {
  description = "Cloud Storage bucket holding synthetic runbooks, artifacts, and eval results."
  value       = google_storage_bucket.artifacts.name
}

output "cloud_sql_connection_name" {
  description = "Cloud SQL PostgreSQL instance connection name for ADK DatabaseSessionService."
  value       = google_sql_database_instance.sessions.connection_name
}

output "vertex_search_data_store_id" {
  description = "Vertex AI Search data store ID for runbook retrieval."
  value       = google_discovery_engine_data_store.runbooks.data_store_id
}

output "secret_manager_secret_ids" {
  description = "Secret Manager resource IDs (populate versions out-of-band)."
  value = {
    gemini_api_key = google_secret_manager_secret.gemini_api_key.secret_id
    session_db_url = google_secret_manager_secret.session_db_url.secret_id
  }
}
